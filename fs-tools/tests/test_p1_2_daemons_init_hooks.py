#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit & adversarial tests for bsp/fs-v2/tools/apply_p1_2_daemons_init_hooks.py."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

FS_V2_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = FS_V2_ROOT.parents[1]
HOOK_PY = FS_V2_ROOT / "tools" / "apply_p1_2_daemons_init_hooks.py"
MANIFEST_PATH = FS_V2_ROOT / "configs" / "p1_2_daemons_init_manifest.json"
INIT_CFG = REPO_ROOT / "bsp/recovery-updater/daemon/configs/init.dijun.ota_daemon.cfg"
SOTA_HDR = REPO_ROOT / "bsp/recovery-updater/common/sota_format.h"


def _make_synth_arm64_elf(
    *,
    e_machine: int = 183,
    interp: bytes = b"/lib/ld-musl-aarch64.so.1\x00",
    with_bti_pac: bool = True,
    with_bind_now: bool = True,
    with_pac_plt: bool = False,
    needed_names: list[str] | None = None,
    markers: bytes = b"",
    undef_names: list[str] | None = None,
) -> bytes:
    """Build a minimal valid ELF64 ET_DYN image strictly for offline hook gate testing."""
    needed = needed_names if needed_names is not None else ["libc.so"]
    undefs = undef_names or []
    dynstr = bytearray(b"\x00")
    needed_offs = []
    for nm in needed:
        needed_offs.append(len(dynstr))
        dynstr.extend(nm.encode("utf-8") + b"\x00")
    undef_offs = []
    for nm in undefs:
        undef_offs.append(len(dynstr))
        dynstr.extend(nm.encode("utf-8") + b"\x00")

    dynsym = bytearray(24)  # STN_UNDEF
    for off in undef_offs:
        dynsym.extend(struct.pack("<IBBHQQ", off, 0x10, 0, 0, 0, 0))

    # GNU property note: BTI | PAC
    feat = (0x1 | 0x2) if with_bti_pac else 0x0
    prop_desc = struct.pack("<IIII", 0xC0000000, 4, feat, 0)
    note = struct.pack("<III", 4, len(prop_desc), 5) + b"GNU\x00" + prop_desc

    ph_count = 6
    eh_sz = 64
    ph_sz = 56
    cur = eh_sz + ph_count * ph_sz

    def align(pos: int, a: int = 16) -> int:
        return (pos + a - 1) & ~(a - 1)

    cur = align(cur)
    interp_off = cur
    cur += len(interp)

    cur = align(cur)
    note_off = cur
    cur += len(note)

    cur = align(cur)
    dynstr_off = cur
    cur += len(dynstr)

    cur = align(cur)
    dynsym_off = cur
    cur += len(dynsym)

    cur = align(cur)
    marker_off = cur
    cur += len(markers)

    dyn_entries = [(1, off) for off in needed_offs]  # DT_NEEDED
    dyn_entries += [(5, dynstr_off), (10, len(dynstr))]
    if with_bind_now:
        dyn_entries.append((30, 0x8))  # DT_FLAGS DF_BIND_NOW
    if with_pac_plt:
        dyn_entries.append((0x70000003, 0))  # DT_AARCH64_PAC_PLT
    dyn_entries.append((0, 0))
    dyn_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)

    cur = align(cur)
    dyn_off = cur
    cur += len(dyn_bytes)

    shstr = b"\x00.dynstr\x00.dynsym\x00.shstrtab\x00"
    cur = align(cur)
    shstr_off = cur
    cur += len(shstr)

    cur = align(cur, 8)
    sh_off = cur
    shdrs = [
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", 1, 3, 2, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", 9, 11, 2, dynsym_off, dynsym_off, len(dynsym), 1, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", 17, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    total = sh_off + len(shdrs) * 64
    buf = bytearray(total)
    buf[interp_off : interp_off + len(interp)] = interp
    buf[note_off : note_off + len(note)] = note
    buf[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    buf[dynsym_off : dynsym_off + len(dynsym)] = dynsym
    buf[marker_off : marker_off + len(markers)] = markers
    buf[dyn_off : dyn_off + len(dyn_bytes)] = dyn_bytes
    buf[shstr_off : shstr_off + len(shstr)] = shstr
    for i, sh in enumerate(shdrs):
        buf[sh_off + i * 64 : sh_off + (i + 1) * 64] = sh

    # ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH", 3, e_machine, 1, 0, eh_sz, sh_off, 0, eh_sz, ph_sz, ph_count, 64, len(shdrs), 3
    )
    buf[0:64] = ehdr

    phdrs = [
        struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000),              # PT_LOAD RX
        struct.pack("<IIQQQQQQ", 3, 4, interp_off, interp_off, interp_off, len(interp), len(interp), 1),  # PT_INTERP
        struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 8),     # PT_DYNAMIC
        struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 16),                 # PT_GNU_STACK RW
        struct.pack("<IIQQQQQQ", 0x6474E552, 4, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 1),  # RELRO
        struct.pack("<IIQQQQQQ", 0x6474E553, 4, note_off, note_off, note_off, len(note), len(note), 4),   # GNU_PROPERTY
    ]
    for i, ph in enumerate(phdrs):
        buf[eh_sz + i * ph_sz : eh_sz + (i + 1) * ph_sz] = ph
    return bytes(buf)


def _run_hook(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-B", str(HOOK_PY), *args], text=True, capture_output=True)


class TestP12DaemonsInitHooks(unittest.TestCase):
    def _populate_synth_artifacts(self, adir: Path) -> None:
        (adir / "dijun_ota_daemon").write_bytes(_make_synth_arm64_elf())
        (adir / "dijun_local_backup").write_bytes(_make_synth_arm64_elf())
        (adir / "dijun_euicc_bridge").write_bytes(
            _make_synth_arm64_elf(
                interp=b"/system/bin/linker64\x00",
                needed_names=["libdl.so", "libc.so"],
                markers=b"dlopen\x00libssl.so\x00/dev/unix/socket/dijun/euicc.v1\x00",
            )
        )
        napi_markers = b"euiccnapi\x00rpc\x00parseActivationCode\x00hashConfirmationCode\x00getDualSimStatus\x00/dev/unix/socket/dijun/euicc.v1\x00"
        (adir / "libeuiccnapi.so").write_bytes(
            _make_synth_arm64_elf(needed_names=["libace_napi.z.so", "libc.so"], markers=napi_markers)
        )

    def test_01_dry_run_apply_verify_idempotent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p12_hook_") as td:
            tdir = Path(td)
            adir = tdir / "art"
            vdir = tdir / "vendor"
            adir.mkdir()
            vdir.mkdir()
            self._populate_synth_artifacts(adir)
            peer = tdir / "sota_format_peer.h"
            shutil.copy2(SOTA_HDR, peer)

            r_dry = _run_hook(
                "--artifact-dir", str(adir), "--vendor-dir", str(vdir),
                "--sota-header-peer", str(peer), "--mode", "dry-run", "--skip-selinux-registry",
            )
            self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
            self.assertFalse((vdir / "bin/dijun_ota_daemon").exists())

            r_app = _run_hook(
                "--artifact-dir", str(adir), "--vendor-dir", str(vdir),
                "--sota-header-peer", str(peer), "--mode", "apply", "--skip-selinux-registry",
                "--include-napi-in-vendor",
            )
            self.assertEqual(r_app.returncode, 0, r_app.stderr)
            self.assertEqual((vdir / "bin/dijun_ota_daemon").stat().st_mode & 0o777, 0o755)
            self.assertEqual((vdir / "etc/init/init.dijun.ota_daemon.cfg").stat().st_mode & 0o777, 0o644)
            self.assertEqual((vdir / "lib64/libeuiccnapi.so").stat().st_mode & 0o777, 0o644)

            r_ver = _run_hook(
                "--artifact-dir", str(adir), "--vendor-dir", str(vdir),
                "--sota-header-peer", str(peer), "--mode", "verify-only", "--skip-selinux-registry",
                "--include-napi-in-vendor",
            )
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr)

            # Idempotent re-apply
            r_app2 = _run_hook(
                "--artifact-dir", str(adir), "--vendor-dir", str(vdir),
                "--sota-header-peer", str(peer), "--mode", "apply", "--skip-selinux-registry",
            )
            self.assertEqual(r_app2.returncode, 0, r_app2.stderr)

    def test_02_reject_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p12_neg_sym_") as td:
            tdir = Path(td)
            adir = tdir / "art"
            vdir = tdir / "vendor"
            evil = tdir / "evil"
            adir.mkdir()
            vdir.mkdir()
            evil.mkdir()
            self._populate_synth_artifacts(adir)

            # '..' traversal rejected
            r_dot = _run_hook("--artifact-dir", str(adir), "--vendor-dir", str(vdir / "../vendor"), "--mode", "dry-run", "--skip-selinux-registry")
            self.assertNotEqual(r_dot.returncode, 0)

            # symlink vendor/bin directory rejected
            os.symlink(evil, vdir / "bin")
            r_sdir = _run_hook("--artifact-dir", str(adir), "--vendor-dir", str(vdir), "--mode", "apply", "--skip-selinux-registry")
            self.assertNotEqual(r_sdir.returncode, 0)
            (vdir / "bin").unlink()

            # symlink target leaf rejected
            (vdir / "bin").mkdir()
            tgt = evil / "hijack"
            tgt.write_bytes(b"x")
            os.symlink(tgt, vdir / "bin/dijun_ota_daemon")
            r_sleaf = _run_hook("--artifact-dir", str(adir), "--vendor-dir", str(vdir), "--mode", "apply", "--skip-selinux-registry")
            self.assertNotEqual(r_sleaf.returncode, 0)
            self.assertEqual(tgt.read_bytes(), b"x")

            # symlink input artifact rejected
            (vdir / "bin/dijun_ota_daemon").unlink()
            orig_ota = adir / "dijun_ota_daemon"
            moved = evil / "real_ota"
            shutil.move(str(orig_ota), str(moved))
            os.symlink(moved, orig_ota)
            r_sin = _run_hook("--artifact-dir", str(adir), "--vendor-dir", str(vdir), "--mode", "dry-run", "--skip-selinux-registry")
            self.assertNotEqual(r_sin.returncode, 0)

    def test_03_reject_bad_elf_hardening_symbols_and_home_leak(self) -> None:
        cases = [
            ("wrong_arch", _make_synth_arm64_elf(e_machine=62)),
            ("missing_bti_pac", _make_synth_arm64_elf(with_bti_pac=False)),
            ("missing_bind_now", _make_synth_arm64_elf(with_bind_now=False)),
            ("has_pac_plt", _make_synth_arm64_elf(with_pac_plt=True)),
            ("forbidden_fchmod", _make_synth_arm64_elf(undef_names=["fchmod"])),
            ("forbidden_bcmp", _make_synth_arm64_elf(undef_names=["bcmp"])),
            ("home_leak", _make_synth_arm64_elf(markers=b"/" + b"home" + b"/alice/secret")),
        ]
        for label, blob in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory(prefix="p12_neg_elf_") as td:
                    tdir = Path(td)
                    adir = tdir / "art"
                    vdir = tdir / "vendor"
                    adir.mkdir()
                    vdir.mkdir()
                    self._populate_synth_artifacts(adir)
                    (adir / "dijun_ota_daemon").write_bytes(blob)
                    r = _run_hook("--artifact-dir", str(adir), "--vendor-dir", str(vdir), "--mode", "dry-run", "--skip-selinux-registry")
                    self.assertNotEqual(r.returncode, 0, f"expected fail for {label}")

    def test_04_reject_bad_napi_and_sota_header_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p12_neg_napi_") as td:
            tdir = Path(td)
            adir = tdir / "art"
            vdir = tdir / "vendor"
            adir.mkdir()
            vdir.mkdir()
            self._populate_synth_artifacts(adir)
            (adir / "libeuiccnapi.so").write_bytes(_make_synth_arm64_elf(needed_names=["libc.so"], markers=b"rpc"))
            r_napi = _run_hook("--artifact-dir", str(adir), "--vendor-dir", str(vdir), "--mode", "dry-run", "--skip-selinux-registry")
            self.assertNotEqual(r_napi.returncode, 0)

            self._populate_synth_artifacts(adir)
            bad_peer = tdir / "sota_format_bad.h"
            bad_peer.write_bytes(SOTA_HDR.read_bytes() + b"\n// drift\n")
            r_hdr = _run_hook(
                "--artifact-dir", str(adir), "--vendor-dir", str(vdir),
                "--sota-header-peer", str(bad_peer), "--mode", "dry-run", "--skip-selinux-registry",
            )
            self.assertNotEqual(r_hdr.returncode, 0)

    def test_05_real_init_cfg_contract_and_tamper_reject(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("_p12_hook", HOOK_PY)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        raw = INIT_CFG.read_bytes()
        info = mod.validate_ota_init_cfg(raw)
        self.assertEqual(info["socket_mode"], "0666")
        doc = json.loads(raw.decode("utf-8"))

        bad_mode = json.loads(json.dumps(doc))
        bad_mode["services"][0]["path"] = [x for x in bad_mode["services"][0]["path"] if x != "--socket-mode-0666"]
        with self.assertRaises(ValueError):
            mod.validate_ota_init_cfg(json.dumps(bad_mode).encode("utf-8"))

        bad_sym = json.loads(json.dumps(doc))
        bad_sym["jobs"][0]["cmds"].append("symlink /dev/unix/socket/dijun_ota_v1 /dev/unix/socket/dijun/ota.v1")
        with self.assertRaises(ValueError):
            mod.validate_ota_init_cfg(json.dumps(bad_sym).encode("utf-8"))

        bad_dir = json.loads(json.dumps(doc))
        bad_dir["jobs"][0]["cmds"][0] = "mkdir /dev/unix/socket/dijun 0755 root system"
        with self.assertRaises(ValueError):
            mod.validate_ota_init_cfg(json.dumps(bad_dir).encode("utf-8"))

        bad_psec = json.loads(json.dumps(doc))
        bad_psec["services"][0]["path"] = [x for x in bad_psec["services"][0]["path"] if x != "--require-peersec"]
        with self.assertRaises(ValueError):
            mod.validate_ota_init_cfg(json.dumps(bad_psec).encode("utf-8"))

        bad_caps = json.loads(json.dumps(doc))
        bad_caps["services"][0]["caps"] = ["DAC_OVERRIDE", "SYS_BOOT"]
        with self.assertRaises(ValueError):
            mod.validate_ota_init_cfg(json.dumps(bad_caps).encode("utf-8"))

        bad_seqp = json.loads(json.dumps(doc))
        bad_seqp["services"][0]["path"].append("SOCK_SEQPACKET")
        with self.assertRaises(ValueError):
            mod.validate_ota_init_cfg(json.dumps(bad_seqp).encode("utf-8"))

    def test_06_reject_report_json_symlink_and_musl_euicc_bridge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p12_neg_r1_") as td:
            tdir = Path(td)
            adir = tdir / "art"
            vdir = tdir / "vendor"
            evil = tdir / "evil"
            adir.mkdir()
            vdir.mkdir()
            evil.mkdir()
            self._populate_synth_artifacts(adir)

            # 1. --report-json symlink leaf rejected (target untouched)
            tgt = evil / "victim.json"
            tgt.write_text("KEEP", encoding="utf-8")
            rpt_leaf = tdir / "report.json"
            os.symlink(tgt, rpt_leaf)
            r_leaf = _run_hook(
                "--artifact-dir", str(adir), "--vendor-dir", str(vdir),
                "--mode", "dry-run", "--skip-selinux-registry", "--report-json", str(rpt_leaf),
            )
            self.assertNotEqual(r_leaf.returncode, 0)
            self.assertEqual(tgt.read_text(encoding="utf-8"), "KEEP")

            # 2. --report-json symlink parent directory rejected
            sym_parent = tdir / "sym_reports"
            os.symlink(evil, sym_parent)
            r_par = _run_hook(
                "--artifact-dir", str(adir), "--vendor-dir", str(vdir),
                "--mode", "dry-run", "--skip-selinux-registry", "--report-json", str(sym_parent / "out.json"),
            )
            self.assertNotEqual(r_par.returncode, 0)
            self.assertFalse((evil / "out.json").exists())

            # 3. musl dijun_euicc_bridge (wrong interp / missing libdl.so) rejected
            (adir / "dijun_euicc_bridge").write_bytes(
                _make_synth_arm64_elf(interp=b"/lib/ld-musl-aarch64.so.1\x00", needed_names=["libc.so"])
            )
            r_musl = _run_hook(
                "--artifact-dir", str(adir), "--vendor-dir", str(vdir),
                "--mode", "dry-run", "--skip-selinux-registry",
            )
            self.assertNotEqual(r_musl.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
