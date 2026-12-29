#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic P1-2 packing hook for Wave O2-A / O3-B / O4 daemons & init configs.

Stages or verifies:
  - vendor/bin/dijun_ota_daemon
  - vendor/etc/init/init.dijun.ota_daemon.cfg
  - vendor/bin/dijun_local_backup
  - vendor/bin/dijun_euicc_bridge
  - optional vendor/lib64/libeuiccnapi.so (validated for HAP libs/arm64-v8a embedding too)
  - SELinux DELTA_CILS.json & file_contexts registration parity
  - Dual-repo sota_format.h byte-exact cmp check when --sota-header-peer is provided

Security invariants:
  - Strict openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) dir_fd traversal.
  - Rejects '..' traversal, NUL bytes, backslashes, and symlink components.
  - Atomic O_CREAT|O_EXCL|O_NOFOLLOW write + fchmod + fsync + os.replace + dir fsync.
  - Fail-Closed ELF64 AArch64 hardening checks (RELRO, BIND_NOW, non-exec stack,
    zero TEXTREL, zero RWE, zero DT_AARCH64_PAC_PLT, zero forbidden undef dynamic
    symbols, BTI/PAC GNU property note, and zero host home path leaks).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import struct
import sys
from pathlib import Path
from typing import Any

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

FS_V2_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = FS_V2_ROOT.parents[1]
DEFAULT_MANIFEST = FS_V2_ROOT / "configs" / "p1_2_daemons_init_manifest.json"

EM_AARCH64 = 183
PT_LOAD = 1
PT_DYNAMIC = 2
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PT_GNU_PROPERTY = 0x6474E553
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11
DT_TEXTREL = 22
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DT_AARCH64_PAC_PLT = 0x70000003
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
SHT_STRTAB = 3
SHT_DYNSYM = 11
SHN_UNDEF = 0
GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
GNU_PROPERTY_AARCH64_FEATURE_1_BTI = 0x1
GNU_PROPERTY_AARCH64_FEATURE_1_PAC = 0x2


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_rel_path(rel: str) -> list[str]:
    if not rel or "\x00" in rel or "\\" in rel or rel.startswith("/"):
        raise ValueError(f"Unsafe relative path rejected: {rel!r}")
    parts = rel.split("/")
    for seg in parts:
        if seg in ("", ".", ".."):
            raise ValueError(f"Invalid segment {seg!r} in relative path: {rel!r}")
    return parts


def split_validated_path(path: Path) -> tuple[list[str], str]:
    raw = os.fspath(path)
    if not raw or "\x00" in raw or "\\" in raw:
        raise ValueError(f"Invalid path rejected: {raw!r}")
    raw_parts = raw.split(os.sep)
    if ".." in raw_parts:
        raise ValueError(f"Parent traversal '..' rejected in path: {raw}")
    if os.path.isabs(raw):
        segs = [p for p in raw_parts if p and p != "."]
    else:
        cwd_parts = os.getcwd().split(os.sep)
        if ".." in cwd_parts:
            raise ValueError("Parent traversal '..' rejected in cwd")
        segs = [p for p in (*cwd_parts, *raw_parts) if p and p != "."]
    if not segs:
        raise ValueError(f"Path must not be root '/': {raw}")
    return segs[:-1], segs[-1]


def open_dir_chain_nofollow(
    segs: list[str], *, create: bool = False, dir_mode: int = 0o755, stop_if_missing: bool = False
) -> int | None:
    o_dir = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    dfd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    for seg in segs:
        if seg in ("", ".", ".."):
            os.close(dfd)
            raise ValueError(f"Invalid directory segment rejected: {seg!r}")
        if create:
            try:
                os.mkdir(seg, mode=dir_mode, dir_fd=dfd)
            except FileExistsError:
                pass
        try:
            nfd = os.open(seg, o_dir, dir_fd=dfd)
        except FileNotFoundError:
            os.close(dfd)
            if stop_if_missing:
                return None
            raise
        except OSError as exc:
            os.close(dfd)
            raise ValueError(f"Symlink or non-directory rejected at {seg!r}: {exc.strerror}") from exc
        os.close(dfd)
        dfd = nfd
    return dfd


def read_regular_host_file(path: Path) -> bytes:
    p_segs, leaf = split_validated_path(path)
    dfd = open_dir_chain_nofollow(p_segs, create=False)
    assert dfd is not None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(leaf, flags, dir_fd=dfd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Non-regular file rejected: {path}")
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def read_regular_under_part(part_dir: Path, rel_path: str) -> tuple[bytes, int]:
    p_segs, p_leaf = split_validated_path(part_dir)
    r_segs = validate_rel_path(rel_path)
    dfd = open_dir_chain_nofollow([*p_segs, p_leaf, *r_segs[:-1]], create=False)
    assert dfd is not None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(r_segs[-1], flags, dir_fd=dfd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Non-regular file rejected: {rel_path}")
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks), stat.S_IMODE(st.st_mode)
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def atomic_write_under_part(part_dir: Path, rel_path: str, data: bytes, mode: int) -> None:
    p_segs, p_leaf = split_validated_path(part_dir)
    r_segs = validate_rel_path(rel_path)
    _atomic_write_in_dir_chain([*p_segs, p_leaf, *r_segs[:-1]], r_segs[-1], data, mode, rel_path)


def atomic_write_host_file(path: Path, data: bytes, mode: int = 0o644) -> None:
    ps, lf = split_validated_path(path)
    _atomic_write_in_dir_chain(ps, lf, data, mode, os.fspath(path))


def _atomic_write_in_dir_chain(dir_segs: list[str], leaf: str, data: bytes, mode: int, label: str) -> None:
    dfd = open_dir_chain_nofollow(dir_segs, create=True)
    assert dfd is not None
    tmp_name = f".{leaf}.{secrets.token_hex(6)}.tmp"
    created = False
    try:
        try:
            dst_st = os.lstat(leaf, dir_fd=dfd)
        except FileNotFoundError:
            dst_st = None
        if dst_st is not None and not stat.S_ISREG(dst_st.st_mode):
            raise ValueError(f"Refusing to overwrite symlink or non-regular file: {label}")
        tflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        tfd = os.open(tmp_name, tflags, mode=mode, dir_fd=dfd)
        created = True
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(tfd, view[written:])
                if n <= 0:
                    raise OSError(f"Short write on {label}")
                written += n
            os.fchmod(tfd, mode)
            os.fsync(tfd)
        finally:
            os.close(tfd)
        try:
            dst_st2 = os.lstat(leaf, dir_fd=dfd)
        except FileNotFoundError:
            dst_st2 = None
        if dst_st2 is not None and not stat.S_ISREG(dst_st2.st_mode):
            raise ValueError(f"Destination turned non-regular before replace: {label}")
        os.replace(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
        created = False
        os.fsync(dfd)
    except BaseException:
        if created:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
        raise
    finally:
        os.close(dfd)


def _read_cstr(buf: bytes, start: int, end: int) -> str:
    if start < 0 or start >= end or end > len(buf):
        raise ValueError("ELF64 string offset out of bounds")
    nul = buf.find(b"\x00", start, end)
    if nul < 0:
        raise ValueError("ELF64 string missing NUL")
    return buf[start:nul].decode("utf-8", errors="strict")


def _parse_gnu_bti_pac(data: bytes, offset: int, size: int) -> tuple[bool, bool]:
    bti = False
    pac = False
    pos = offset
    end = min(offset + size, len(data))
    while pos + 12 <= end:
        namesz, descsz, ntype = struct.unpack_from("<III", data, pos)
        pos += 12
        name_end = pos + namesz
        pos = (name_end + 3) & ~3
        desc_end = pos + descsz
        if desc_end > end:
            break
        name = data[name_end - namesz : name_end].rstrip(b"\x00")
        if name == b"GNU" and ntype == 5:  # NT_GNU_PROPERTY_TYPE_0
            dpos = pos
            while dpos + 8 <= desc_end:
                pr_type, pr_datasz = struct.unpack_from("<II", data, dpos)
                dpos += 8
                if pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND and pr_datasz >= 4 and dpos + 4 <= desc_end:
                    feat = struct.unpack_from("<I", data, dpos)[0]
                    bti = bool(feat & GNU_PROPERTY_AARCH64_FEATURE_1_BTI)
                    pac = bool(feat & GNU_PROPERTY_AARCH64_FEATURE_1_PAC)
                dpos += (pr_datasz + 7) & ~7
        pos = (desc_end + 7) & ~7
    return bti, pac


def validate_arm64_elf(
    data: bytes,
    label: str,
    *,
    require_ohos_musl: bool = False,
    require_bionic: bool = False,
    expected_interp: str | None = None,
    require_hardening: bool = True,
    forbid_dyn_undef: list[str] | None = None,
    required_needed: list[str] | None = None,
    required_markers: list[str] | None = None,
) -> dict[str, Any]:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"{label}: invalid ELF64 LSB header")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_machine != EM_AARCH64:
        raise ValueError(f"{label}: expected AArch64 (183), got {e_machine}")
    if e_type != 3:  # ET_DYN (PIE or shared object)
        raise ValueError(f"{label}: expected ET_DYN (PIE/DSO), got e_type={e_type}")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)
    if e_phoff + e_phnum * e_phentsize > len(data):
        raise ValueError(f"{label}: truncated program header table")

    has_relro = False
    has_bind_now = False
    stack_exec = False
    has_rwe = False
    has_textrel = False
    has_pac_plt = False
    has_bti = False
    has_pac = False
    interp = ""
    needed_offsets: list[int] = []
    strtab_va = None
    strsz = None
    loads: list[tuple[int, int, int]] = []

    for i in range(e_phnum):
        poff = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _pp, p_filesz = struct.unpack_from("<IIQQQQ", data, poff)
        if p_offset + p_filesz > len(data):
            raise ValueError(f"{label}: truncated segment {i}")
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
            if (p_flags & (PF_R | PF_W | PF_X)) == (PF_R | PF_W | PF_X):
                has_rwe = True
        elif p_type == 3:  # PT_INTERP
            interp = data[p_offset : p_offset + p_filesz].rstrip(b"\x00").decode("utf-8", errors="strict")
        elif p_type == PT_GNU_RELRO:
            has_relro = True
        elif p_type == PT_GNU_STACK and (p_flags & PF_X):
            stack_exec = True
        elif p_type in (PT_GNU_PROPERTY, PT_NOTE):
            nb, np = _parse_gnu_bti_pac(data, p_offset, p_filesz)
            has_bti = has_bti or nb
            has_pac = has_pac or np
        elif p_type == PT_DYNAMIC:
            for doff in range(p_offset, p_offset + p_filesz - (p_filesz % 16), 16):
                d_tag, d_val = struct.unpack_from("<qQ", data, doff)
                if d_tag == DT_NULL:
                    break
                if d_tag == DT_NEEDED:
                    needed_offsets.append(d_val)
                elif d_tag == DT_STRTAB:
                    strtab_va = d_val
                elif d_tag == DT_STRSZ:
                    strsz = d_val
                elif d_tag == DT_TEXTREL:
                    has_textrel = True
                elif d_tag == DT_AARCH64_PAC_PLT:
                    has_pac_plt = True
                elif d_tag == DT_FLAGS and (d_val & DF_BIND_NOW):
                    has_bind_now = True
                elif d_tag == DT_FLAGS_1 and (d_val & DF_1_NOW):
                    has_bind_now = True

    def va_to_off(va: int) -> int:
        for lv, lo, lsz in loads:
            if lv <= va < lv + lsz:
                return lo + (va - lv)
        raise ValueError(f"{label}: unmapped vaddr 0x{va:x}")

    needed: list[str] = []
    if strtab_va is not None and strsz is not None:
        so = va_to_off(strtab_va)
        needed = [_read_cstr(data, so + off, so + strsz) for off in needed_offsets]

    if require_ohos_musl and interp != "/lib/ld-musl-aarch64.so.1":
        raise ValueError(f"{label}: expected OHOS musl interpreter, got {interp!r}")
    if require_bionic and interp != "/system/bin/linker64":
        raise ValueError(f"{label}: expected Android Bionic interpreter /system/bin/linker64, got {interp!r}")
    if expected_interp is not None and interp != expected_interp:
        raise ValueError(f"{label}: expected interpreter {expected_interp!r}, got {interp!r}")
    if require_hardening:
        if not (has_relro and has_bind_now and not stack_exec and not has_rwe and not has_textrel and not has_pac_plt and has_bti and has_pac):
            raise ValueError(
                f"{label}: hardening failed relro={has_relro} bind_now={has_bind_now} "
                f"stack_exec={stack_exec} rwe={has_rwe} textrel={has_textrel} "
                f"pac_plt={has_pac_plt} bti={has_bti} pac={has_pac}"
            )

    home_bytes = str(Path.home().resolve()).encode("utf-8")
    if home_bytes in data or re.search(rb"/(?:home|Users)/[A-Za-z0-9_.-]+/", data):
        raise ValueError(f"{label}: host home path leak detected")

    for req_n in required_needed or []:
        if req_n not in needed:
            raise ValueError(f"{label}: missing DT_NEEDED {req_n!r} (got {needed})")
    for mk in required_markers or []:
        if mk.encode("utf-8") not in data:
            raise ValueError(f"{label}: missing required symbol/string marker {mk!r}")

    undef_syms: set[str] = set()
    if e_shoff != 0 and e_shnum > 0:
        if e_shentsize < 64 or e_shoff + e_shnum * e_shentsize > len(data):
            raise ValueError(f"{label}: truncated section headers")
        shdrs = []
        for idx in range(e_shnum):
            soff = e_shoff + idx * e_shentsize
            _n, sh_type, _f, _a, sh_offset, sh_size, sh_link, _i, _al, sh_entsize = struct.unpack_from("<IIQQQQIIQQ", data, soff)
            shdrs.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
        for stype, sy_off, sy_sz, sy_link, sy_ent in shdrs:
            if stype != SHT_DYNSYM:
                continue
            if sy_ent != 24 or sy_sz % 24 != 0 or sy_link >= len(shdrs):
                raise ValueError(f"{label}: malformed SHT_DYNSYM")
            str_type, st_off, st_sz, _sl, _se = shdrs[sy_link]
            if str_type != SHT_STRTAB or st_off + st_sz > len(data):
                raise ValueError(f"{label}: invalid linked SHT_STRTAB")
            for pos in range(sy_off, sy_off + sy_sz, 24):
                st_name, _si, _so, st_shndx, _sv, _ss = struct.unpack_from("<IBBHQQ", data, pos)
                if st_shndx == SHN_UNDEF and st_name != 0:
                    undef_syms.add(_read_cstr(data, st_off + st_name, st_off + st_sz).split("@", 1)[0])

    hits = sorted(s for s in (forbid_dyn_undef or []) if s in undef_syms)
    if hits:
        raise ValueError(f"{label}: forbidden dynamic undef symbols: {hits}")

    return {
        "bytes": len(data),
        "sha256": sha256_bytes(data),
        "interp": interp,
        "needed": needed,
        "bti": has_bti,
        "pac": has_pac,
        "pac_plt": has_pac_plt,
        "textrel": has_textrel,
        "rwe": has_rwe,
        "relro": has_relro,
        "bind_now": has_bind_now,
        "undef_dyn_count": len(undef_syms),
    }


def validate_ota_init_cfg(raw: bytes) -> dict[str, Any]:
    doc = json.loads(raw.decode("utf-8"))
    jobs = doc.get("jobs", [])
    cmds = [c for j in jobs if j.get("name") == "post-fs-data" for c in j.get("cmds", [])]
    if "mkdir /dev/unix/socket/dijun 0775 root system" not in cmds:
        raise ValueError("init.dijun.ota_daemon.cfg must create /dev/unix/socket/dijun 0775 root system")
    if "restorecon /data/vendor/dijun_ota" not in cmds:
        raise ValueError("init.dijun.ota_daemon.cfg missing restorecon /data/vendor/dijun_ota")
    if any("symlink " in c for c in cmds):
        raise ValueError("init.dijun.ota_daemon.cfg must not use symlink (hap_domain lnk_file neverallow)")
    svcs = doc.get("services", [])
    if len(svcs) != 1 or svcs[0].get("name") != "dijun_ota_daemon":
        raise ValueError("init.dijun.ota_daemon.cfg must define exactly dijun_ota_daemon")
    svc = svcs[0]
    if svc.get("disabled") != 0 or svc.get("ondemand") is not False:
        raise ValueError("dijun_ota_daemon must have disabled=0 and ondemand=false (real sock_file bind)")
    if svc.get("secon") != "u:r:dijun_ota_daemon:s0":
        raise ValueError(f"Unexpected secon: {svc.get('secon')!r}")
    if "socket" in svc:
        raise ValueError("dijun_ota_daemon must bind real /dev/unix/socket/dijun/ota.v1 directly without init symlink")
    caps = svc.get("caps", [])
    if caps != ["SYS_BOOT"]:
        raise ValueError(f"dijun_ota_daemon caps must be strictly ['SYS_BOOT'], got {caps!r}")
    raw_txt = raw.decode("utf-8")
    if "SOCK_SEQPACKET" in raw_txt:
        raise ValueError("init.dijun.ota_daemon.cfg must not reference SOCK_SEQPACKET (OtaBridge uses SOCK_STREAM)")
    path_args = svc.get("path", [])
    if "--require-peersec" not in path_args or "--socket-mode-0666" not in path_args:
        raise ValueError("dijun_ota_daemon path must pass --socket-mode-0666 and --require-peersec")
    return {"service": svc["name"], "socket_mode": "0666", "secon": svc["secon"], "caps": caps}


def verify_selinux_hooks(manifest: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    sc = manifest["selinux_policy_contract"]
    delta_p = repo_root / sc["delta_cil"]
    reg_p = repo_root / sc["registry_json"]
    fc_p = repo_root / sc["file_contexts"]
    delta_bytes = read_regular_host_file(delta_p)
    reg_doc = json.loads(read_regular_host_file(reg_p).decode("utf-8"))
    rel_cil = "src/xiaomi-dijun-bsp/" + sc["delta_cil"]
    hits = [e for e in reg_doc.get("repo_deltas", []) if e.get("repo_relpath") == rel_cil]
    if len(hits) != 1:
        raise ValueError(f"Expected 1 DELTA_CILS.json entry for {rel_cil}, got {len(hits)}")
    if hits[0]["bytes"] != len(delta_bytes) or hits[0]["sha256"] != sha256_bytes(delta_bytes):
        raise ValueError("DELTA_CILS.json hash/size mismatch for dijun_ota_daemon CIL")
    if reg_doc["repo_deltas_count"] != len(reg_doc["repo_deltas"]):
        raise ValueError("DELTA_CILS.json repo_deltas_count mismatch")
    if reg_doc["delta_cils_total"] != len(reg_doc["repo_deltas"]) + len(reg_doc.get("inline_deltas", [])):
        raise ValueError("DELTA_CILS.json delta_cils_total mismatch")

    fc_map: dict[str, str] = {}
    for ln in read_regular_host_file(fc_p).decode("utf-8").splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) >= 2:
            fc_map[parts[0]] = parts[-1]
    for req in sc["required_file_contexts"]:
        got = fc_map.get(req["pattern"])
        if got != req["context"]:
            raise ValueError(f"file_contexts mismatch for {req['pattern']}: got={got!r} exp={req['context']!r}")
    return {
        "delta_cil_sha256": sha256_bytes(delta_bytes),
        "repo_deltas_count": reg_doc["repo_deltas_count"],
        "delta_cils_total": reg_doc["delta_cils_total"],
        "file_contexts_checked": len(sc["required_file_contexts"]),
    }


def verify_sota_header(manifest: dict[str, Any], repo_root: Path, peer_path: Path | None) -> dict[str, Any]:
    sh = manifest["sota_format_header"]
    bsp_hdr = read_regular_host_file(repo_root / sh["bsp_relpath"])
    bsp_sha = sha256_bytes(bsp_hdr)
    if bsp_sha != sh["expected_sha256"]:
        raise ValueError(f"BSP sota_format.h sha256 drift: got={bsp_sha} exp={sh['expected_sha256']}")
    peer_checked = False
    if peer_path is not None:
        peer_hdr = read_regular_host_file(peer_path)
        if peer_hdr != bsp_hdr:
            raise ValueError("Dual-repo sota_format.h mismatch against --sota-header-peer")
        peer_checked = True
    return {"bsp_sha256": bsp_sha, "peer_byte_equal": peer_checked}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    ap.add_argument("--artifact-dir", type=Path, required=True)
    ap.add_argument("--vendor-dir", type=Path, required=True)
    ap.add_argument("--sota-header-peer", type=Path, default=None)
    ap.add_argument("--mode", choices=("dry-run", "apply", "verify-only"), default="apply")
    ap.add_argument("--include-napi-in-vendor", action="store_true")
    ap.add_argument("--skip-selinux-registry", action="store_true")
    ap.add_argument("--report-json", type=Path, default=None)
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    manifest = json.loads(read_regular_host_file(args.manifest).decode("utf-8"))
    if manifest.get("schema_version") != "dijun.fs_v2.p1_2_daemons_init_manifest.v1":
        raise ValueError(f"Unsupported manifest schema: {manifest.get('schema_version')!r}")

    # Validate vendor_dir and artifact_dir strictly (no traversal, no symlinks)
    for label, p in (("vendor_dir", args.vendor_dir), ("artifact_dir", args.artifact_dir)):
        segs, leaf = split_validated_path(p)
        dfd = open_dir_chain_nofollow([*segs, leaf], create=False)
        assert dfd is not None
        os.close(dfd)

    report: dict[str, Any] = {
        "schema": "dijun.fs_v2.p1_2_daemons_init_report.v1",
        "mode": args.mode,
        "targets": {},
        "sota_header": verify_sota_header(manifest, args.repo_root, args.sota_header_peer),
        "selinux": None if args.skip_selinux_registry else verify_selinux_hooks(manifest, args.repo_root),
    }

    for t in manifest["targets"]:
        tid = t["id"]
        kind = t["kind"]
        mode_int = int(t["mode"], 8)
        if kind == "init_cfg":
            src_data = read_regular_host_file(args.repo_root / t["source_relpath"])
            meta = validate_ota_init_cfg(src_data)
        else:
            src_data = read_regular_host_file(args.artifact_dir / t["artifact_name"])
            meta = validate_arm64_elf(
                src_data,
                t["artifact_name"],
                require_ohos_musl=bool(t.get("require_ohos_musl", False)),
                require_bionic=bool(t.get("require_bionic", False)),
                expected_interp=t.get("expected_interp"),
                require_hardening=bool(t.get("require_hardening", True)),
                forbid_dyn_undef=t.get("forbid_dyn_undef_symbols"),
                required_needed=t.get("required_needed"),
                required_markers=t.get("required_markers"),
            )

        stage_to_vendor = (tid != "euicc_napi_so") or args.include_napi_in_vendor
        if stage_to_vendor:
            if args.mode == "apply":
                atomic_write_under_part(args.vendor_dir, t["rel_path"], src_data, mode_int)
            elif args.mode == "verify-only":
                got_data, got_mode = read_regular_under_part(args.vendor_dir, t["rel_path"])
                if got_data != src_data:
                    raise ValueError(f"[{tid}] staged vendor/{t['rel_path']} content mismatch")
                if got_mode != mode_int:
                    raise ValueError(f"[{tid}] staged vendor/{t['rel_path']} mode=0{got_mode:o} != 0{mode_int:o}")
        report["targets"][tid] = {"status": "PASS", "staged": stage_to_vendor, "mode": t["mode"], **meta}

    report["status"] = "PASS"
    out_txt = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.report_json is not None:
        atomic_write_host_file(args.report_json, out_txt.encode("utf-8"), 0o644)
    print(out_txt, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
