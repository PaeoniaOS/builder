#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
dijun (Xiaomi 15S Pro / XRING O1) HarmonyOS NEXT 7.0
Storage 2x Capacity Fix & Non-HMFS MetaData Noise Suppression Patcher.

Root Cause (verified by ARM64 disassembly of system_b.img):
  Both libstorage_manager.z.so::StorageTotalStatusService::GetTotalSize (0xbe82c)
  and libstorage_space_manager.z.so::StorageTotalStatusService::GetTotalSize (0x475b8)
  compute rawSize = statvfs("/data").total + statvfs("/").total and compare against
  decimal 0x000000ee6b280001 (1,024,000,000,001 B):
    - 512GB dijun (0.14% F2FS OP, rawSize ~ 518..537 GB < 1024 GB + 1):
      falls into decimal GetRoundSize() -> rounds up 2x to 1,024,000,000,000 B (1 TB).
    - 1TB dijun (MT001TAYAX8U4001, rawSize = 1,047.05 GB >= 1024 GB + 1):
      previous M4-r8b patch read hardcoded /sys/block/sdc/size (violating FS P0-4
      anti-LUN-drift rule) and reported 1,058,000,000,000 B (> 1,024 GB), causing
      third-party power-of-2 ROM detectors (e.g. DeviceInfoX) to round up 2x to 2 TB.
    - Lowering GetTotalSize() to nominal 512 GB / 1024 GB without guarding
      GetSystemSize() and GetFreeSize() breaks low-OP devices where D = statvfs("/data")
      exceeds nominal N (GetSystemSize logs ERROR and returns 0; TotalSize - FreeSize < 0).
    - Additionally, StorageStatusManager::GetMetaDataSize (0xbd300) queries HMFS-only
      sysfs paths (/sys/fs/hmfs/userdata/{main_blkaddr,ovp_chunks}), emitting 658+
      ret=13600408 (0x00cf8698) error logs on F2FS/ext4.

Fix (zero /sys/block/sdc/size reads, 100% FS P0-4 LUN-drift immune, all SKUs):
  1. Replace GetRoundSize() in both libraries with binary-GiB (2^30) tiering for
     sizes > 1,000,000,000 B -> Huawei/OHOS decimal nominal bytes (tier_gb * 10^9 B),
     keeping exact stock decimal rounding for <= 1,000,000,000 B.
     (256GB -> 256e9, 512GB -> 512e9, 1TB -> 1024e9, 2TB -> 2048e9.)
  2. Bypass the >= 1,024,000,000,001 B /sys/block/sdc/size branch in both
     GetTotalSize() implementations so all SKUs use rawSize = D + R via GetRoundSize().
  3. Conserve GetSystemSize() and GetFreeSize() when D > N using P = D + R (statvfs
     only, zero LUN reads, zero mutable globals), clamping val <= D in GetFreeSize()
     (so HMFS metaSize over-addition can never violate FreeSize <= N) and using
     overflow-safe umulh wide-path fallback for P > 256 TiB:
       fast (<=256 TiB): (((val >> 12) * (N >> 20)) // ((P + 0xfffff) >> 20)) << 12
       wide (>256 TiB):  (((val >> 32) * (N >> 32)) // ((P + 0xffffffff) >> 32)) << 32
     Guarantees SystemSize > 0 (zero ERROR log), 0 <= FreeSize <= F, and
     SystemSize + FreeSize <= N (Settings "Used" never negative) across all int64_t.
     When D <= N (stock Huawei / normal-OP devices), behavior is 100% untouched.
  4. In libstorage_manager.z.so::GetMetaDataSize / GetFreeSize / GetSystemDataSize:
     treat ret == 13600408 (0x00cf8698) on non-HMFS as clean E_OK with metaDataSize = 0
     (zero new syscalls, zero SELinux AVC risk under Day-0 Enforcing=1), preserving
     real IPC error logging and full HMFS behavior.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import struct
import sys
from typing import Dict, List, Optional, Tuple


@dataclasses.dataclass(frozen=True)
class PatchHunk:
    name: str
    va: int
    foff: int
    size: int
    orig_sha256: str
    patched_hex: str

    @property
    def patched_bytes(self) -> bytes:
        b = bytes.fromhex(self.patched_hex)
        if len(b) != self.size:
            raise ValueError(f"Hunk {self.name} length mismatch: {len(b)} != {self.size}")
        return b


@dataclasses.dataclass(frozen=True)
class LibraryPatchSpec:
    filename: str
    build_id_hex: str
    file_size: int
    orig_file_sha256: str
    patched_file_sha256: str
    text_vaddr_to_foff_delta: int
    hunks: Tuple[PatchHunk, ...]


LIBSTORAGE_MANAGER_SPEC = LibraryPatchSpec(
    filename="libstorage_manager.z.so",
    build_id_hex="b72725930c18834ab40d049555f97ce8",
    file_size=991280,
    orig_file_sha256="6e14dc4f0494862617e49f2379cde8368b6c94ca8d422c94f74aa7740a7e8614",
    patched_file_sha256="aa9b5b08b4249dbce14777648d75b56277097e82bd74ef0f6b80e59f516561c5",
    text_vaddr_to_foff_delta=0x1000,
    hunks=(
        PatchHunk(
            name="M1_GetRoundSize",
            va=0x8EF78,
            foff=0x8DF78,
            size=136,
            orig_sha256="8ee8689fdf13279d16d499cfd3ae915e42920460e0d61f98dec48fcf8237b587",
            patched_hex=(
                "7f2303d5fd7bbfa9fd030091087d80521fa40ff12b0300540a4099524a73a772"
                "1f000aebac0100542b008052097d80520c7d80526bf97fd37f0508f16b000054"
                "8c7d099b2b008052687d0c9b1f0100eb2bffff5409000014080400d108fd5ed3"
                "0911c0da0b088052690109cb280080d20821c99a087d0a9be00308aafd7bc1a8"
                "ff2303d5c0035fd6"
            ),
        ),
        PatchHunk(
            name="M2_GetTotalSize_bypass_sdc",
            va=0xBE920,
            foff=0xBD920,
            size=24,
            orig_sha256="f8046de42859bfa0f4ac98dd674170f40e099776b6f07eb96d1915acc26a18b9",
            patched_hex="f303002ae00315aa9441ff97e80300aa7a0000141f2003d5",
        ),
        PatchHunk(
            name="M3_GetSystemSize_conserved",
            va=0xBE798,
            foff=0xBD798,
            size=92,
            orig_sha256="c66d8990f479cab57d4b5c6385b3694a9a15ea724fa6e1e6ba33caf695cf0344",
            patched_hex=(
                "ff1700f9e00315aac1fbfff021742291e2031f2ae3a3009198950094e81340f9"
                "a9035ff8ea1740f9000100355f0100f1cd0000540b010aab86000054f8000094"
                "e0031f2a6effff17ea031faae0031f2a6bffff171f2003d51f2003d5"
            ),
        ),
        PatchHunk(
            name="M4_DeadBlock_helpers",
            va=0xBEBB4,
            foff=0xBDBB4,
            size=296,
            orig_sha256="774bd90645760cc2ed917246c11f4385f4717a77a6b5860c05733f5fc855c422",
            patched_hex=(
                "4cfd4cd32dfd54d3ee4f40b26e010eab82020054cefd54d34e0200b48f7dcd9b"
                "af0000b58c7d0d9b8a09ce9a4acd74d3c0035fd64cfd60d32dfd60d3ee7f40b2"
                "6e010eabe2000054cefd60d3ae0000b48c7d0d9b8a09ce9a4a7d60d3c0035fd6"
                "ea031faac0035fd608d39052e819a0729f02086b214dff54f4031f2a7bfaff17"
                "13050035880240f91f0100f1ad040054ff4300d1ff7f00a9e00315aac1fbffd0"
                "21ac1d91e2031f2ae30300916c94009460030035e00315aac1fbfff021742291"
                "e2031f2ae32300916594009440000034ff0700f9f62b40a9df0200f10d020054"
                "5f0100f1eab38a9ad7020aab86010054e00317aab440ff97df0200eb0d010054"
                "8a0240f95f0116ebcac28a9ae90300aaeb0317aabbffff978a0200f9ff430091"
                "680100f039020014"
            ),
        ),
        PatchHunk(
            name="M5a_GetMetaDataSize_nonhmfs_hook",
            va=0xBD400,
            foff=0xBC400,
            size=4,
            orig_sha256="509cd33d62ff11bb9d6f520e174f30912e15dbc1705d54426a524764df3e70dd",
            patched_hex="e0c00035",
        ),
        PatchHunk(
            name="M5b_GetSystemDataSize_skip_nonhmfs_err",
            va=0xBD948,
            foff=0xBC948,
            size=4,
            orig_sha256="7b05911aa6f2b53b76ba353731a160dd3b7d0e2f5f961510589dc1b053b8f2af",
            patched_hex="cd0c0054",
        ),
        PatchHunk(
            name="M5c_GetFreeSize_skip_nonhmfs_err",
            va=0xBF47C,
            foff=0xBE47C,
            size=4,
            orig_sha256="7b264221983f487b151dd10c20721f23810c6272f7611d6ae2c10e5148e69882",
            patched_hex="ed090054",
        ),
        PatchHunk(
            name="M5d_GetFreeSize_conserved_hook",
            va=0xBF5B8,
            foff=0xBE5B8,
            size=4,
            orig_sha256="a9554c5fd1d6db44fe2a7d0c4e327acfd6d75bc8a72120390991e1b3813ba901",
            patched_hex="9ffdff17",
        ),
    ),
)

LIBSTORAGE_SPACE_MANAGER_SPEC = LibraryPatchSpec(
    filename="libstorage_space_manager.z.so",
    build_id_hex="64ced851ada0ac966494eb0117dd0c39",
    file_size=354040,
    orig_file_sha256="457dacd06c98b818f3063425d6c14fc9e0807ff824f8f9b7241e617f3846a10c",
    patched_file_sha256="9ab0460c155cf6029251d2ebd77bf026a458691c7161a6d8f648d64d4cd07a03",
    text_vaddr_to_foff_delta=0x1000,
    hunks=(
        PatchHunk(
            name="S1_GetRoundSize",
            va=0x46F64,
            foff=0x45F64,
            size=120,
            orig_sha256="2df2e8af979f3d2c009375538ab5c2234444464b874bdc1b6a6148d4a72da179",
            patched_hex=(
                "7f2303d5e0031faa2103f8b70a4099524a73a7723f000aebac0100542b008052"
                "097d80520c7d8052607d0c9b1f0001ebea0100546bf97fd37f0508f16bffff54"
                "8c7d099b2b008052f8ffff17280400d108fd5ed30911c0da0b088052690109cb"
                "280080d20821c99a007d0a9bff2303d5c0035fd61f2003d5"
            ),
        ),
        PatchHunk(
            name="S2_GetTotalSize_bypass_sdc",
            va=0x47670,
            foff=0x46670,
            size=4,
            orig_sha256="9a054cb721f6c800a54785e6e441fd90610931995ca50e4e9c7fe1e85ace0827",
            patched_hex="1f2003d5",
        ),
        PatchHunk(
            name="S3_GetSystemSize_conserved",
            va=0x47C84,
            foff=0x46C84,
            size=84,
            orig_sha256="f503f36eb4f27a5834ee5a9ac390cdf369e5b1f7b22110a1994a9ba3d29e93b5",
            patched_hex=(
                "ff1f00f9e00315aa81feff9021740991e2031f2ae3e30091ed140094ea1f40f9"
                "400100355f0100f10d010054cb020aabc6000054e90317aac7feff97e8030aaa"
                "e0031f2aa2ffff17e8031faae0031f2a9fffff17"
            ),
        ),
        PatchHunk(
            name="S4_DeadBlock_helpers",
            va=0x477D8,
            foff=0x467D8,
            size=312,
            orig_sha256="ebf90753355ab4e8d9d1839e129df4b8f3b4d0b6a6db8ce83bf7214d678998af",
            patched_hex=(
                "4cfd4cd32dfd54d3ee4f40b26e010eab82020054cefd54d34e0200b48f7dcd9b"
                "af0000b58c7d0d9b8a09ce9a4acd74d3c0035fd64cfd60d32dfd60d3ee7f40b2"
                "6e010eabe2000054cefd60d3ae0000b48c7d0d9b8a09ce9a4a7d60d3c0035fd6"
                "ea031faac0035fd67f2303d5fd7bbda9fd030091f35301a9ff7f02a9f30300aa"
                "f40303aafd15009400050035880240f91f0100f18d040054e00313aa61fefff0"
                "21982091e2031f2ae3830091f3150094a0030035e00313aa81feff9021740991"
                "e2031f2ae3a30091ec15009440000034ff1700f9e82b42a91f0100f14d020054"
                "5f0100f1eab38a9a0b010aabc6010054e82f02a9e00313aae1030baaa4fdff97"
                "e82f42a91f0100ebed0000548a0240f95f0108eb0ac18a9ae90300aab9ffff97"
                "8a0200f9e0031f2af35341a9fd7bc3a8ff2303d5c0035fd6"
            ),
        ),
        PatchHunk(
            name="S5_GetFreeSize_conserved_hook",
            va=0x479F4,
            foff=0x469F4,
            size=4,
            orig_sha256="fce8a6667ffd4c27440f280681c58daa986e50bef7eb6f4a387c6280e127b32f",
            patched_hex="93ffff97",
        ),
    ),
)

SPECS: Dict[str, LibraryPatchSpec] = {
    LIBSTORAGE_MANAGER_SPEC.filename: LIBSTORAGE_MANAGER_SPEC,
    LIBSTORAGE_SPACE_MANAGER_SPEC.filename: LIBSTORAGE_SPACE_MANAGER_SPEC,
}


# ---- Reference Mathematical Models (for offline verification & comparison) ----

def round_size_gib_decimal(size: int, negative_returns_zero: bool = False) -> int:
    """
    Exact Python model of patched GetRoundSize():
      - For size < 0: 0 (space_manager) or 1000 (storage_manager)
      - For 0 <= size <= 1,000,000,000: stock OHOS decimal power-of-2 rounding
      - For size > 1,000,000,000: binary-GiB (2^30) power-of-2 tier -> tier_gb * 10^9 B
    """
    if size < 0:
        return 0 if negative_returns_zero else 1000
    if size <= 1000:
        return 1000
    if size <= 1_000_000_000:
        unit = 1000
        mult = 1
        while mult * unit < size:
            mult <<= 1
            if mult >= 513:
                unit *= 1000
                mult = 1
        return mult * unit
    q = (size - 1) >> 30
    shift = q.bit_length()
    tier_gb = 1 << shift
    return tier_gb * 1_000_000_000


def round_size_gib_binary(size: int) -> int:
    """Comparison model: binary-GiB tier expressed in 1024^3 bytes (NOT recommended for Huawei UI/3rd-party ROM apps)."""
    if size <= 1_000_000_000:
        return round_size_gib_decimal(size, negative_returns_zero=True)
    q = (size - 1) >> 30
    tier_gb = 1 << q.bit_length()
    return tier_gb * (1 << 30)


def third_party_rom_tier_gb(reported_total_bytes: int) -> int:
    """Typical third-party ROM detector (e.g. DeviceInfoX): decimal GB rounded up to next power-of-2 tier."""
    gb = reported_total_bytes / 1_000_000_000.0
    tier = 1
    while tier < gb:
        tier *= 2
    return tier


def conserved_scale(val: int, nominal_n: int, phys_p: int) -> int:
    """
    Exact Python model of ARM64 scale_bytes(val, N, P):
      - Fast path (when (val>>12)*(N>>20) < 2^64, covers all devices <= 256 TiB):
          (((val >> 12) * (N >> 20)) // ((P + 0xfffff) >> 20)) << 12
      - Wide path (umulh != 0, covers > 256 TiB up to INT64_MAX = 8 EiB):
          (((val >> 32) * (N >> 32)) // ((P + 0xffffffff) >> 32)) << 32
    """
    if val <= 0 or nominal_n <= 0 or phys_p <= 0:
        return 0
    if phys_p + 0xFFFFF >= (1 << 64):
        return 0
    p_1m = (phys_p + 0xFFFFF) >> 20
    if p_1m == 0:
        return 0
    val_4k = val >> 12
    n_1m = nominal_n >> 20
    prod = val_4k * n_1m
    if prod < (1 << 64):
        return (prod // p_1m) << 12
    if phys_p + 0xFFFFFFFF >= (1 << 64):
        return 0
    p_4g = (phys_p + 0xFFFFFFFF) >> 32
    if p_4g == 0:
        return 0
    return (((val >> 32) * (nominal_n >> 32)) // p_4g) << 32


# ---- ELF Sanity & Patch Engine ----

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_elf64_aarch64_header(data: bytes) -> None:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Not an ELF file")
    ei_class, ei_data = data[4], data[5]
    if ei_class != 2 or ei_data != 1:
        raise ValueError(f"Expected ELF64 little-endian, got class={ei_class} data={ei_data}")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type != 3 or e_machine != 183:
        raise ValueError(f"Expected ET_DYN EM_AARCH64, got type={e_type} machine={e_machine}")


def _atomic_write_preserve_mode(src_path: pathlib.Path, target: pathlib.Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f"{target.name}.tmp_storage2x.{os.getpid()}")
    try:
        tmp_path.write_bytes(data)
        try:
            st_mode = src_path.stat().st_mode & 0o777
            os.chmod(tmp_path, st_mode)
        except OSError:
            pass
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def inspect_library(path: pathlib.Path, spec: LibraryPatchSpec) -> Dict[str, object]:
    data = path.read_bytes()
    file_hash = _sha256(data)
    try:
        verify_elf64_aarch64_header(data)
    except ValueError as exc:
        return {
            "file": str(path),
            "spec": spec.filename,
            "status": "MISMATCH_UNSUPPORTED",
            "error": str(exc),
            "file_size": len(data),
            "file_sha256": file_hash,
            "hunks": [],
        }
    size_ok = len(data) == spec.file_size

    hunk_states: List[Dict[str, object]] = []
    all_orig = True
    all_patched = True
    for h in spec.hunks:
        if h.va - h.foff != spec.text_vaddr_to_foff_delta:
            raise ValueError(f"Internal spec mismatch for {h.name}")
        if h.foff + h.size > len(data):
            all_orig = False
            all_patched = False
            hunk_states.append({"name": h.name, "state": "OUT_OF_RANGE"})
            continue
        cur = data[h.foff : h.foff + h.size]
        cur_sha = _sha256(cur)
        if cur == h.patched_bytes:
            st = "PATCHED"
            all_orig = False
        elif cur_sha == h.orig_sha256:
            st = "ORIGINAL"
            all_patched = False
        else:
            st = "MISMATCH"
            all_orig = False
            all_patched = False
        hunk_states.append({"name": h.name, "va": hex(h.va), "size": h.size, "state": st})

    if size_ok and all_patched and file_hash == spec.patched_file_sha256:
        overall = "ALREADY_PATCHED"
    elif size_ok and all_orig and file_hash == spec.orig_file_sha256:
        overall = "UNPATCHED_ELIGIBLE"
    else:
        overall = "MISMATCH_UNSUPPORTED"

    return {
        "file": str(path),
        "spec": spec.filename,
        "status": overall,
        "file_size": len(data),
        "file_sha256": file_hash,
        "hunks": hunk_states,
    }


def apply_library_patch(
    src_path: pathlib.Path,
    spec: LibraryPatchSpec,
    dst_path: Optional[pathlib.Path] = None,
) -> Dict[str, object]:
    info = inspect_library(src_path, spec)
    status = info["status"]
    target = dst_path if dst_path is not None else src_path

    if status == "ALREADY_PATCHED":
        same_file = False
        try:
            same_file = src_path.resolve() == target.resolve()
        except OSError:
            same_file = target == src_path
        if not same_file:
            _atomic_write_preserve_mode(src_path, target, src_path.read_bytes())
        info["action"] = "NOOP_ALREADY_PATCHED"
        info["output"] = str(target)
        return info

    if status != "UNPATCHED_ELIGIBLE":
        raise RuntimeError(
            f"Fail-closed refusal: {src_path} status={status} "
            f"(sha256={info['file_sha256']}, expected orig={spec.orig_file_sha256})"
        )

    buf = bytearray(src_path.read_bytes())
    for h in spec.hunks:
        cur = bytes(buf[h.foff : h.foff + h.size])
        if _sha256(cur) != h.orig_sha256:
            raise RuntimeError(f"Anchor mismatch at {h.name}")
        buf[h.foff : h.foff + h.size] = h.patched_bytes

    out_bytes = bytes(buf)
    out_sha = _sha256(out_bytes)
    if out_sha != spec.patched_file_sha256:
        raise RuntimeError(
            f"Post-patch SHA-256 verification failed for {spec.filename}: "
            f"got {out_sha}, expected {spec.patched_file_sha256}"
        )

    _atomic_write_preserve_mode(src_path, target, out_bytes)

    post = inspect_library(target, spec)
    if post["status"] != "ALREADY_PATCHED":
        raise RuntimeError(f"Post-write verification failed for {target}")
    post["action"] = "PATCHED"
    post["output"] = str(target)
    return post


def resolve_targets(
    path: pathlib.Path, *, allow_partial: bool = False
) -> List[Tuple[pathlib.Path, LibraryPatchSpec]]:
    if path.is_file():
        spec = SPECS.get(path.name)
        if spec is None:
            raise ValueError(f"Unsupported library filename: {path.name} (expected one of {sorted(SPECS)})")
        return [(path, spec)]
    if path.is_dir():
        found: List[Tuple[pathlib.Path, LibraryPatchSpec]] = []
        missing: List[str] = []
        for fname, spec in SPECS.items():
            cand = path / fname
            if cand.is_file():
                found.append((cand, spec))
            else:
                missing.append(fname)
        if not found:
            raise FileNotFoundError(f"No supported storage libraries found under {path}")
        if missing and not allow_partial:
            raise FileNotFoundError(
                f"Incomplete storage library directory {path}: missing {missing} "
                f"(pass --allow-partial or target a single .so file explicitly)"
            )
        return found
    raise FileNotFoundError(f"Path does not exist: {path}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="dijun HarmonyOS NEXT 7.0 Storage 2x Capacity Fix & Non-HMFS MetaData Patcher"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Inspect binary status without modifying")
    mode.add_argument("--apply", action="store_true", help="Apply binary patch (idempotent, fail-closed)")
    mode.add_argument("--verify", action="store_true", help="Assert target binaries are patched and match exact SHA-256")
    parser.add_argument("target", type=pathlib.Path, help="Path to .so file or directory containing both .so files")
    parser.add_argument("--out-dir", type=pathlib.Path, default=None, help="Optional output directory (keeps source untouched)")
    parser.add_argument("--allow-partial", action="store_true", help="Allow directory containing only 1 of the 2 libraries")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    targets = resolve_targets(args.target, allow_partial=args.allow_partial)
    results: List[Dict[str, object]] = []
    exit_code = 0

    for src, spec in targets:
        if args.check:
            res = inspect_library(src, spec)
            if res["status"] == "MISMATCH_UNSUPPORTED":
                exit_code = 2
        elif args.verify:
            res = inspect_library(src, spec)
            if res["status"] != "ALREADY_PATCHED":
                exit_code = 1
        else:
            dst = (args.out_dir / spec.filename) if args.out_dir is not None else None
            res = apply_library_patch(src, spec, dst)
        results.append(res)

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            act = r.get("action", "CHECK")
            print(f"[{r['status']}] ({act}) {r['spec']} -> sha256={str(r['file_sha256'])[:16]}...")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
