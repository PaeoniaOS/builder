#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""
Comprehensive Unit & Adversarial Red-Team Tests for Module A:
  scripts/mod10c_fsp13_prune_and_unpack.py (#10C FS P1-3)
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

DELIV_DIR = Path(__file__).resolve().parent.parent
TOOLS_DIR = DELIV_DIR / "tools"
sys.path.insert(0, str(TOOLS_DIR))

import mod10c_fsp13_prune_and_unpack as m10c  # noqa: E402


def _find_workspace_root() -> Path:
    for anc in DELIV_DIR.parents:
        if (anc / "tools/erofs-utils-1.9.4/mkfs.erofs").exists():
            return anc
    raise RuntimeError("Workspace root with tools/erofs-utils-1.9.4 not found")


WORKSPACE = _find_workspace_root()
MKFS_EROFS = WORKSPACE / "tools/erofs-utils-1.9.4/mkfs.erofs"
DUMP_EROFS = WORKSPACE / "tools/erofs-utils-1.9.4/dump.erofs"
FSCK_EROFS = WORKSPACE / "tools/erofs-utils-1.9.4/fsck.erofs"
_EXP_ENV = os.environ.get("DIJUN_EROFS_EXPORT", "")
EROFS_EXPORT: Path | None = (
    Path(_EXP_ENV) if (_EXP_ENV and Path(_EXP_ENV).is_file()) else (
        (WORKSPACE / "tools/erofs-utils-1.9.4/erofs-export")
        if (WORKSPACE / "tools/erofs-utils-1.9.4/erofs-export").is_file()
        else None
    )
)


def build_synthetic_elf64(dt_needed: list[str], soname: str | None = None) -> bytes:
    """
    Construct a minimal valid little-endian ELF64 binary containing SHT_STRTAB
    and SHT_DYNAMIC entries for pure unit testing without invoking a compiler.
    """
    # Build .dynstr
    dynstr = bytearray(b"\x00")
    needed_offs: list[int] = []
    for name in dt_needed:
        needed_offs.append(len(dynstr))
        dynstr.extend(name.encode("utf-8") + b"\x00")
    soname_off: int | None = None
    if soname:
        soname_off = len(dynstr)
        dynstr.extend(soname.encode("utf-8") + b"\x00")

    # Build .dynamic (16 bytes per Elf64_Dyn)
    dynamic = bytearray()
    for off in needed_offs:
        dynamic.extend(struct.pack("<qQ", m10c.DT_NEEDED, off))
    if soname_off is not None:
        dynamic.extend(struct.pack("<qQ", m10c.DT_SONAME, soname_off))
    dynamic.extend(struct.pack("<qQ", m10c.DT_NULL, 0))

    ehdr_size = 64
    dynstr_off = ehdr_size
    dynamic_off = (dynstr_off + len(dynstr) + 7) & ~7
    shdr_off = (dynamic_off + len(dynamic) + 7) & ~7

    # 3 section headers: 0=NULL, 1=SHT_STRTAB, 2=SHT_DYNAMIC (sh_link=1)
    sh0 = b"\x00" * 64
    sh1 = struct.pack(
        "<IIQQQQIIQQ",
        0,                  # sh_name
        m10c.SHT_STRTAB,    # sh_type
        0,                  # sh_flags
        0,                  # sh_addr
        dynstr_off,         # sh_offset
        len(dynstr),        # sh_size
        0,                  # sh_link
        0,                  # sh_info
        1,                  # sh_addralign
        0,                  # sh_entsize
    )
    sh2 = struct.pack(
        "<IIQQQQIIQQ",
        0,                  # sh_name
        m10c.SHT_DYNAMIC,   # sh_type
        0,                  # sh_flags
        0,                  # sh_addr
        dynamic_off,        # sh_offset
        len(dynamic),       # sh_size
        1,                  # sh_link -> section 1 (SHT_STRTAB)
        0,                  # sh_info
        8,                  # sh_addralign
        16,                 # sh_entsize
    )

    e_ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,          # ET_DYN
        183,        # EM_AARCH64
        1,          # EV_CURRENT
        0,          # e_entry
        0,          # e_phoff
        shdr_off,   # e_shoff
        0,          # e_flags
        ehdr_size,  # e_ehsize
        0,          # e_phentsize
        0,          # e_phnum
        64,         # e_shentsize
        3,          # e_shnum
        0,          # e_shstrndx
    )

    blob = bytearray(ehdr)
    blob.extend(dynstr)
    while len(blob) < dynamic_off:
        blob.append(0)
    blob.extend(dynamic)
    while len(blob) < shdr_off:
        blob.append(0)
    blob.extend(sh0 + sh1 + sh2)
    return bytes(blob)


def write_file(path: Path, content: bytes | str, mode: int = 0o644) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8")
    else:
        path.write_bytes(content)
    path.chmod(mode)
    return path


class TestMod10cFsP13(unittest.TestCase):
    def setUp(self) -> None:
        base = Path(os.environ.get("DIJUN_TEST_TMPDIR", str(WORKSPACE / ".build_tmp/test_mod10c_fsp13")))
        base.mkdir(parents=True, exist_ok=True)
        self.tmp_root = Path(tempfile.mkdtemp(prefix="ut_mod10c_", dir=str(base)))

    def tearDown(self) -> None:
        m10c.safe_remove_tree(self.tmp_root)

    def test_elf64_dynamic_parser_extracts_dt_needed_and_soname(self) -> None:
        elf = build_synthetic_elf64(["libc.so", "libfoo_dep.so.1"], soname="libbar.so.2")
        is_elf, ecls, soname, needed = m10c.parse_elf_dynamic_bytes(elf)
        self.assertTrue(is_elf)
        self.assertEqual(ecls, 2)
        self.assertEqual(soname, "libbar.so.2")
        self.assertEqual(needed, ["libc.so", "libfoo_dep.so.1"])

        is_elf2, ecls2, s2, n2 = m10c.parse_elf_dynamic_bytes(b"NOT_AN_ELF_FILE")
        self.assertFalse(is_elf2)
        self.assertEqual(ecls2, 0)
        self.assertIsNone(s2)
        self.assertEqual(n2, [])

    def test_gate1_blocks_dt_needed_and_transitive_closure(self) -> None:
        vb = self.tmp_root / "vendor_b"
        sb = self.tmp_root / "system_b"
        # Retained init cfg references /vendor/bin/app_probe (a candidate by name!)
        write_file(
            vb / "etc/init/active.cfg",
            json.dumps({"jobs": [{"name": "boot", "cmds": ["exec /vendor/bin/app_probe"]}]}),
        )
        # Candidate binary app_probe depends via DT_NEEDED on candidate libbisheng_used.so
        write_file(
            vb / "bin/app_probe",
            build_synthetic_elf64(["libbisheng_used.so"]),
            mode=0o755,
        )
        write_file(
            vb / "lib64/libbisheng_used.so",
            build_synthetic_elf64([], soname="libbisheng_used.so"),
        )
        # Truly dead candidate unreferenced anywhere
        write_file(
            vb / "lib64/libbisheng_dead.so",
            build_synthetic_elf64([], soname="libbisheng_dead.so"),
        )
        # Retained binary in system_b referencing libhiai_live.so
        write_file(
            sb / "system/bin/sys_daemon",
            build_synthetic_elf64(["libhiai_live.so"]),
            mode=0o755,
        )
        write_file(
            vb / "lib64/libhiai_live.so",
            build_synthetic_elf64([], soname="libhiai_live.so"),
        )

        report, manifest = m10c.audit_images_or_staged(
            images=None,
            staged_roots={"system_b": sb, "vendor_b": vb},
            super_img=None,
            dump_erofs=None,
            fsck_erofs=None,
            erofs_export=None,
            scratch_dir=self.tmp_root / "scratch",
            extra_candidates=set(),
            dlopen_allowlist=set(m10c.DEFAULT_DLOPEN_ALLOWLIST),
        )
        prune_paths = {x["path"] for x in manifest["prune_safe"]}
        blocked_map = {x["path"]: x["block_reasons"] for x in report["three_gate_prune"]["blocked"]}

        self.assertIn("/lib64/libbisheng_dead.so", prune_paths)
        # Fixed-point closure rescued app_probe (Gate 2) -> then rescued libbisheng_used.so (Gate 1)!
        self.assertIn("/bin/app_probe", blocked_map)
        self.assertIn("/lib64/libbisheng_used.so", blocked_map)
        self.assertTrue(any("GATE1_ELF_DT_NEEDED_REF" in r for r in blocked_map["/lib64/libbisheng_used.so"]))
        self.assertIn("/lib64/libhiai_live.so", blocked_map)
        self.assertTrue(any("GATE1_ELF_DT_NEEDED_REF" in r for r in blocked_map["/lib64/libhiai_live.so"]))
        self.assertGreaterEqual(report["three_gate_prune"]["closure_iterations"], 2)

    def test_gate2_protects_system_haps_and_calibration_assets(self) -> None:
        sb = self.tmp_root / "system_b"
        vb = self.tmp_root / "vendor_b"
        protected_targets = [
            ("system_b", "/system/app/SceneBoard/SceneBoard.hap"),
            ("system_b", "/system/app/SystemResources/SystemResources.hap"),
            ("system_b", "/system/app/ArkWebCoreLegacy/ArkWebCoreLegacy.hap"),
            ("system_b", "/system/app/DijunControl/DijunControl.hap"),
            ("system_b", "/system/app/Settings/Settings.hap"),
            ("vendor_b", "/etc/fstab.O1_asic.cal"),
            ("vendor_b", "/firmware/cs35l45_cal.wmfw"),
            ("vendor_b", "/firmware/camera_mivi.nb"),
            ("vendor_b", "/firmware/wfnv_desc_data_6639.bin"),
        ]
        for part, rel in protected_targets:
            base = sb if part == "system_b" else vb
            write_file(base / rel.lstrip("/"), b"CRITICAL_ASSET_DATA")

        # Adversarially try to nominate ALL protected assets as explicit prune candidates!
        extra = {(part, rel) for part, rel in protected_targets}
        report, manifest = m10c.audit_images_or_staged(
            images=None,
            staged_roots={"system_b": sb, "vendor_b": vb},
            super_img=None,
            dump_erofs=None,
            fsck_erofs=None,
            erofs_export=None,
            scratch_dir=self.tmp_root / "scratch",
            extra_candidates=extra,
            dlopen_allowlist=set(m10c.DEFAULT_DLOPEN_ALLOWLIST),
        )
        self.assertEqual(manifest["prune_safe_count"], 0)
        self.assertEqual(len(report["three_gate_prune"]["blocked"]), len(protected_targets))
        for b in report["three_gate_prune"]["blocked"]:
            self.assertTrue(any("PROTECTED" in r for r in b["block_reasons"]), b)

    def test_apply_plan_fail_closed_traversal_symlink_sha_and_protected(self) -> None:
        stage = self.tmp_root / "stage"
        vb = stage / "vendor_b"
        dead = write_file(vb / "bin/w44_dead_test.sh", "#!/bin/sh\necho dead\n", mode=0o755)
        dead_sha = m10c.sha256_file(dead)
        outside = write_file(self.tmp_root / "secret_outside.txt", "DO_NOT_DELETE")
        os.symlink(outside, vb / "bin/symlink_escape.sh")

        # 1. Valid manifest succeeds cleanly
        good_m = self.tmp_root / "good_manifest.json"
        good_m.write_text(json.dumps({
            "prune_safe": [{
                "partition": "vendor_b",
                "path": "/bin/w44_dead_test.sh",
                "size_bytes": dead.stat().st_size,
                "sha256": dead_sha,
                "decision": "PRUNE_SAFE",
            }]
        }), encoding="utf-8")
        out_ok = self.tmp_root / "out_ok"
        rec = m10c.apply_prune_and_unpack_plan(
            manifest_path=good_m,
            staging_dir=stage,
            out_dir=out_ok,
            nested_erofs_dir=None,
            file_contexts_path=None,
            dump_erofs=None,
            fsck_erofs=None,
            erofs_export=None,
            scratch_dir=self.tmp_root / "sc_ok",
        )
        self.assertEqual(rec["pruned_count"], 1)
        self.assertFalse((out_ok / "vendor_b/bin/w44_dead_test.sh").exists())
        # Source staging untouched!
        self.assertTrue(dead.exists())

        # 2. Path traversal '..' MUST be blocked Fail-Closed
        bad_trav = self.tmp_root / "bad_trav.json"
        bad_trav.write_text(json.dumps({
            "prune_safe": [{
                "partition": "vendor_b",
                "path": "/bin/../../secret_outside.txt",
                "size_bytes": 13,
                "sha256": m10c.sha256_file(outside),
                "decision": "PRUNE_SAFE",
            }]
        }), encoding="utf-8")
        with self.assertRaises(ValueError):
            m10c.apply_prune_and_unpack_plan(
                bad_trav, stage, self.tmp_root / "out_trav",
                None, None, None, None, None, self.tmp_root / "sc_trav",
            )
        self.assertTrue(outside.exists())

        # 3. Symlink escape MUST be blocked Fail-Closed
        bad_sym = self.tmp_root / "bad_sym.json"
        bad_sym.write_text(json.dumps({
            "prune_safe": [{
                "partition": "vendor_b",
                "path": "/bin/symlink_escape.sh",
                "size_bytes": 13,
                "sha256": m10c.sha256_file(outside),
                "decision": "PRUNE_SAFE",
            }]
        }), encoding="utf-8")
        with self.assertRaises(ValueError):
            m10c.apply_prune_and_unpack_plan(
                bad_sym, stage, self.tmp_root / "out_sym",
                None, None, None, None, None, self.tmp_root / "sc_sym",
            )
        self.assertTrue(outside.exists())

        # 4. Tampered SHA-256 MUST be blocked Fail-Closed
        bad_sha = self.tmp_root / "bad_sha.json"
        bad_sha.write_text(json.dumps({
            "prune_safe": [{
                "partition": "vendor_b",
                "path": "/bin/w44_dead_test.sh",
                "size_bytes": dead.stat().st_size,
                "sha256": "0" * 64,
                "decision": "PRUNE_SAFE",
            }]
        }), encoding="utf-8")
        with self.assertRaises(ValueError):
            m10c.apply_prune_and_unpack_plan(
                bad_sha, stage, self.tmp_root / "out_sha",
                None, None, None, None, None, self.tmp_root / "sc_sha",
            )

        # 5. Tampered protected asset in manifest MUST be blocked Fail-Closed
        sb_scene = write_file(stage / "system_b/system/app/SceneBoard/SceneBoard.hap", b"SCENE")
        bad_prot = self.tmp_root / "bad_prot.json"
        bad_prot.write_text(json.dumps({
            "prune_safe": [{
                "partition": "system_b",
                "path": "/system/app/SceneBoard/SceneBoard.hap",
                "size_bytes": 5,
                "sha256": m10c.sha256_file(sb_scene),
                "decision": "PRUNE_SAFE",
            }]
        }), encoding="utf-8")
        with self.assertRaises(ValueError):
            m10c.apply_prune_and_unpack_plan(
                bad_prot, stage, self.tmp_root / "out_prot",
                None, None, None, None, None, self.tmp_root / "sc_prot",
            )

    def test_duplicate_import_forbidden_daemon_and_ko_scattering(self) -> None:
        vb = self.tmp_root / "vendor_b"
        write_file(
            vb / "etc/init.O1_asic.cfg",
            json.dumps({
                "import": [
                    "/vendor/etc/init/init.dijun.sidecar.cfg",
                    "/vendor/etc/init/init.dijun.sidecar.cfg",
                ],
                "jobs": [],
            }),
        )
        write_file(
            vb / "etc/init/init.bad.cfg",
            json.dumps({
                "jobs": [{
                    "name": "post-fs",
                    "cmds": [
                        "mount erofs /vendor/etc/sidecar/hyper_fusion.erofs /mnt/hyper_fusion ro nodev",
                        "start dijun_store_helper",
                    ],
                }],
                "services": [{
                    "name": "dijun_store_helper",
                    "path": ["/vendor/bin/dijun_store_helper"],
                    "disabled": 0,
                }],
            }),
        )
        write_file(vb / "lib/modules/foo.ko", b"KO_DATA_1")
        write_file(vb / "lib/modules/dijun/foo.ko", b"KO_DATA_1")

        report, _ = m10c.audit_images_or_staged(
            images=None,
            staged_roots={"vendor_b": vb},
            super_img=None,
            dump_erofs=None,
            fsck_erofs=None,
            erofs_export=None,
            scratch_dir=self.tmp_root / "sc_cfg",
            extra_candidates=set(),
            dlopen_allowlist=set(),
        )
        ic = report["init_and_daemon_audit"]
        self.assertFalse(ic["init_o1_asic_import_gate_pass"])
        self.assertEqual(len(ic["init_o1_asic_duplicate_imports"]), 1)
        self.assertEqual(len(ic["init_o1_asic_redundant_vendor_imports"]), 2)
        self.assertFalse(ic["zero_forbidden_bg_daemons_pass"])
        self.assertFalse(ic["zero_unconditional_container_mounts_pass"])

        ko = report["ko_scattering_audit"]
        self.assertEqual(ko["scattered_ko_outside_vendor_dlkm_count"], 2)
        self.assertEqual(ko["self_duplicate_ko_names"], ["foo.ko"])

    def test_nested_erofs_unpack_xattr_and_conflict_gates_with_real_mkfs_erofs(self) -> None:
        if not (MKFS_EROFS.exists() and DUMP_EROFS.exists() and FSCK_EROFS.exists()):
            self.skipTest("erofs-utils tools not present")

        # Build a real nested EROFS WITH valid security.selinux xattrs via PAX tar + mkfs.erofs --tar=f
        src_good = self.tmp_root / "erofs_good_src"
        bin_p = write_file(src_good / "bin/helper_bin", build_synthetic_elf64(["libc.so"]), mode=0o755)
        lib_p = write_file(src_good / "lib64/libhelper.so", build_synthetic_elf64([], soname="libhelper.so"), mode=0o644)
        fc_good = write_file(
            self.tmp_root / "fc_good",
            "/vendor/sidecar_npu/bin/helper_bin u:object_r:dijun_sidecar_exec:s0\n"
            "/vendor/sidecar_npu/lib64/libhelper\\.so u:object_r:vendor_lib_file:s0\n"
            "/vendor(/.*)? u:object_r:vendor_file:s0\n",
        )
        tar_good = self.tmp_root / "good.tar"
        with tarfile.open(tar_good, "w", format=tarfile.PAX_FORMAT) as tf:
            for dname in ("bin", "lib64"):
                ti = tarfile.TarInfo(dname)
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                ti.uid = 0
                ti.gid = 0
                ti.pax_headers = {"SCHILY.xattr.security.selinux": "u:object_r:vendor_file:s0"}
                tf.addfile(ti)
            for rel, fp, mode, ctx in (
                ("bin/helper_bin", bin_p, 0o755, "u:object_r:dijun_sidecar_exec:s0"),
                ("lib64/libhelper.so", lib_p, 0o644, "u:object_r:vendor_lib_file:s0"),
            ):
                ti = tarfile.TarInfo(rel)
                ti.size = fp.stat().st_size
                ti.mode = mode
                ti.uid = 0
                ti.gid = 2000 if mode == 0o755 else 0
                ti.pax_headers = {"SCHILY.xattr.security.selinux": ctx}
                with fp.open("rb") as fobj:
                    tf.addfile(ti, fobj)

        nested_dir = self.tmp_root / "nested_good"
        nested_dir.mkdir()
        good_img = nested_dir / "npu_runtime.erofs"
        subprocess.run(
            [str(MKFS_EROFS), "--tar=f", str(good_img), str(tar_good)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

        # 1. Clean unpack succeeds and preserves fs_config + generates file_contexts delta
        stage = self.tmp_root / "stage_unpack"
        (stage / "vendor_b/etc").mkdir(parents=True)
        empty_m = write_file(self.tmp_root / "empty_m.json", json.dumps({"prune_safe": []}))
        out_clean = self.tmp_root / "out_clean"
        rec = m10c.apply_prune_and_unpack_plan(
            manifest_path=empty_m,
            staging_dir=stage,
            out_dir=out_clean,
            nested_erofs_dir=nested_dir,
            file_contexts_path=fc_good,
            dump_erofs=DUMP_EROFS,
            fsck_erofs=FSCK_EROFS,
            erofs_export=EROFS_EXPORT,
            scratch_dir=self.tmp_root / "sc_u1",
        )
        self.assertTrue(rec["unpack"]["performed"])
        self.assertTrue((out_clean / "vendor_b/sidecar_npu/bin/helper_bin").is_file())
        fsc_txt = (out_clean / "unpack_fs_config.tsv").read_text(encoding="utf-8")
        self.assertIn("/vendor/sidecar_npu/bin/helper_bin", fsc_txt)
        self.assertIn("u:object_r:dijun_sidecar_exec:s0", fsc_txt)

        # 2. Target name collision with existing vendor_b file MUST block Fail-Closed!
        write_file(stage / "vendor_b/sidecar_npu/bin/helper_bin", b"EXISTING_COLLISION")
        with self.assertRaises(ValueError) as ctx_col:
            m10c.apply_prune_and_unpack_plan(
                manifest_path=empty_m,
                staging_dir=stage,
                out_dir=self.tmp_root / "out_col",
                nested_erofs_dir=nested_dir,
                file_contexts_path=fc_good,
                dump_erofs=DUMP_EROFS,
                fsck_erofs=FSCK_EROFS,
                erofs_export=EROFS_EXPORT,
                scratch_dir=self.tmp_root / "sc_u2",
            )
        self.assertIn("conflict", str(ctx_col.exception).lower())

        # 3. Missing security.selinux xattr on executable MUST block Fail-Closed!
        nested_nox = self.tmp_root / "nested_nox"
        nested_nox.mkdir()
        nox_img = nested_nox / "npu_runtime.erofs"
        subprocess.run(
            [str(MKFS_EROFS), str(nox_img), str(src_good)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        stage2 = self.tmp_root / "stage_unpack2"
        (stage2 / "vendor_b/etc").mkdir(parents=True)
        with self.assertRaises(ValueError) as ctx_x:
            m10c.apply_prune_and_unpack_plan(
                manifest_path=empty_m,
                staging_dir=stage2,
                out_dir=self.tmp_root / "out_nox",
                nested_erofs_dir=nested_nox,
                file_contexts_path=fc_good,
                dump_erofs=DUMP_EROFS,
                fsck_erofs=FSCK_EROFS,
                erofs_export=EROFS_EXPORT,
                scratch_dir=self.tmp_root / "sc_u3",
            )
        self.assertIn("xattr", str(ctx_x.exception).lower())

    def test_real_r3_audit_report_invariants(self) -> None:
        audit_dir_env = os.environ.get("DIJUN_FSP13_AUDIT_DIR", "")
        audit_dir = Path(audit_dir_env) if audit_dir_env else (DELIV_DIR / "audit")
        rep_p = audit_dir / "r3_fsp13_audit_report.json"
        man_p = audit_dir / "r3_prune_manifest.json"
        if not audit_dir_env and not (rep_p.is_file() and man_p.is_file()):
            self.skipTest("External R3 audit report dir not set (set DIJUN_FSP13_AUDIT_DIR to run)")
        self.assertTrue(rep_p.is_file(), "Real R3 audit report must exist")
        self.assertTrue(man_p.is_file(), "Real R3 prune manifest must exist")

        rep = json.loads(rep_p.read_text(encoding="utf-8"))
        man = json.loads(man_p.read_text(encoding="utf-8"))

        # 1. All 4 EROFS partitions validated
        for part in ("system_b", "vendor_b", "sys_prod_b", "chip_prod_b"):
            self.assertIn(part, rep["partition_superblocks"])
            self.assertEqual(rep["partition_superblocks"][part]["magic"], "0xE0F5E1E2")

        # 2. Exact 6 nested EROFS in /etc/sidecar/
        na = rep["nested_erofs_audit"]
        self.assertTrue(na["exact_six_sidecar_erofs_verified"])
        self.assertEqual(na["sidecar_dir_erofs_count"], 6)
        by_name = {a["name"]: a for a in na["archives"]}
        self.assertEqual(by_name["camera_os4050_assets.erofs"]["size_bytes"], 250044416)
        self.assertEqual(by_name["uwb_fw.erofs"]["size_bytes"], 1581056)
        self.assertEqual(na["global_target_conflicts"], 0)
        self.assertEqual(na["global_path_escapes"], 0)

        # 3. Protected assets strictly absent from prune_safe
        pruned_bases = {os.path.basename(x["path"]) for x in man["prune_safe"]}
        for prot in ("SceneBoard.hap", "SystemResources.hap", "ArkWebCoreLegacy.hap", "DijunControl.hap", "Settings.hap"):
            self.assertNotIn(prot, pruned_bases)

        # 4. Reclaimable accounting (>1.60 GB combined with container_hmos_b LP)
        comb = man["prune_safe_bytes"] + rep["super_lp_accounting"]["container_hmos_b_reclaimable_bytes"]
        self.assertGreater(comb, 1_500_000_000)

        # 5. Scattered .ko & self-duplicates caught
        ko = rep["ko_scattering_audit"]
        self.assertEqual(ko["scattered_ko_outside_vendor_dlkm_count"], 18)
        self.assertEqual(len(ko["self_duplicate_ko_names"]), 3)

    def test_dlopen_allowlist_and_service_name_block(self) -> None:
        vb = self.tmp_root / "vendor_b_dl"
        write_file(
            vb / "lib64/libdijun_mali_hybris.so",
            build_synthetic_elf64([], soname="libdijun_mali_hybris.so"),
        )
        write_file(
            vb / "etc/init/dead_svc_provider.cfg",
            json.dumps({
                "services": [{"name": "active_custom_svc", "path": ["/vendor/bin/custom_bin"]}],
            }),
        )
        write_file(
            vb / "etc/init/boot_caller.cfg",
            json.dumps({"jobs": [{"name": "boot", "cmds": ["start active_custom_svc"]}]}),
        )
        extra = {
            ("vendor_b", "/lib64/libdijun_mali_hybris.so"),
            ("vendor_b", "/etc/init/dead_svc_provider.cfg"),
        }
        rep, man = m10c.audit_images_or_staged(
            images=None,
            staged_roots={"vendor_b": vb},
            super_img=None,
            dump_erofs=None,
            fsck_erofs=None,
            erofs_export=None,
            scratch_dir=self.tmp_root / "sc_dl",
            extra_candidates=extra,
            dlopen_allowlist=set(m10c.DEFAULT_DLOPEN_ALLOWLIST),
        )
        self.assertEqual(man["prune_safe_count"], 0)
        bmap = {x["path"]: x["block_reasons"] for x in rep["three_gate_prune"]["blocked"]}
        self.assertTrue(any("GATE1_DLOPEN_ALLOWLIST" in r for r in bmap["/lib64/libdijun_mali_hybris.so"]))
        self.assertTrue(any("GATE2_CONFIG_REF" in r for r in bmap["/etc/init/dead_svc_provider.cfg"]))

    def test_pure_dump_erofs_fallback_e2e(self) -> None:
        if not (MKFS_EROFS.exists() and DUMP_EROFS.exists() and FSCK_EROFS.exists()):
            self.skipTest("erofs-utils tools not present")
        src = self.tmp_root / "erofs_fb_src"
        write_file(src / "bin/w44_dead_script.sh", "#!/bin/sh\necho dead\n", mode=0o755)
        write_file(src / "bin/launch_hald8_color_camera.sh", "#!/bin/sh\necho keep\n", mode=0o755)
        img_dir = self.tmp_root / "fb_imgs"
        img_dir.mkdir()
        vb_img = img_dir / "vendor_b.img"
        subprocess.run(
            [str(MKFS_EROFS), str(vb_img), str(src)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        rep, man = m10c.audit_images_or_staged(
            images={"vendor_b": vb_img},
            staged_roots=None,
            super_img=None,
            dump_erofs=DUMP_EROFS,
            fsck_erofs=FSCK_EROFS,
            erofs_export=None,  # Force pure dump.erofs + fsck.erofs path!
            scratch_dir=self.tmp_root / "sc_fb",
            extra_candidates=set(),
            dlopen_allowlist=set(),
        )
        self.assertEqual(rep["backend"], "dump.erofs+fsck.erofs")
        pruned = {x["path"] for x in man["prune_safe"]}
        self.assertIn("/bin/w44_dead_script.sh", pruned)
        self.assertNotIn("/bin/launch_hald8_color_camera.sh", pruned)

    def test_nested_erofs_unlabeled_xattr_blocked(self) -> None:
        if not (MKFS_EROFS.exists() and DUMP_EROFS.exists() and FSCK_EROFS.exists()):
            self.skipTest("erofs-utils tools not present")
        src = self.tmp_root / "erofs_unlab_src"
        bin_p = write_file(src / "bin/evil_unlab", build_synthetic_elf64(["libc.so"]), mode=0o755)
        tar_p = self.tmp_root / "unlab.tar"
        with tarfile.open(tar_p, "w", format=tarfile.PAX_FORMAT) as tf:
            ti = tarfile.TarInfo("bin")
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            ti.pax_headers = {"SCHILY.xattr.security.selinux": "u:object_r:vendor_file:s0"}
            tf.addfile(ti)
            ti2 = tarfile.TarInfo("bin/evil_unlab")
            ti2.size = bin_p.stat().st_size
            ti2.mode = 0o755
            ti2.pax_headers = {"SCHILY.xattr.security.selinux": "u:object_r:unlabeled:s0"}
            with bin_p.open("rb") as fobj:
                tf.addfile(ti2, fobj)
        ndir = self.tmp_root / "nested_unlab"
        ndir.mkdir()
        subprocess.run(
            [str(MKFS_EROFS), "--tar=f", str(ndir / "npu_runtime.erofs"), str(tar_p)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        stage = self.tmp_root / "stage_unlab"
        (stage / "vendor_b").mkdir(parents=True)
        empty_m = write_file(self.tmp_root / "empty_unlab.json", json.dumps({"prune_safe": []}))
        with self.assertRaises(ValueError) as ctx:
            m10c.apply_prune_and_unpack_plan(
                empty_m, stage, self.tmp_root / "out_unlab",
                ndir, None, DUMP_EROFS, FSCK_EROFS, EROFS_EXPORT, self.tmp_root / "sc_unlab",
            )
        self.assertIn("unlabeled", str(ctx.exception).lower())

    def test_cli_subprocess_audit_and_apply_plan_e2e(self) -> None:
        script = TOOLS_DIR / "mod10c_fsp13_prune_and_unpack.py"
        stage = self.tmp_root / "cli_stage"
        vb = stage / "vendor_b"
        write_file(vb / "bin/w44_obsolete.sh", "#!/bin/sh\necho old\n", mode=0o755)
        write_file(vb / "bin/launch_hald8_color_camera.sh", "#!/bin/sh\necho keep\n", mode=0o755)
        rep_out = self.tmp_root / "cli_rep.json"
        man_out = self.tmp_root / "cli_man.json"
        md_out = self.tmp_root / "cli_md.md"
        p1 = subprocess.run(
            [
                sys.executable, "-B", str(script),
                "--audit-images",
                "--staged-root", f"vendor_b={vb}",
                "--scratch-dir", str(self.tmp_root / "cli_sc1"),
                "--out-report", str(rep_out),
                "--out-manifest", str(man_out),
                "--out-markdown", str(md_out),
            ],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("MOD10C_FSP13_AUDIT_OK", p1.stdout)
        self.assertTrue(rep_out.is_file() and man_out.is_file() and md_out.is_file())
        self.assertNotIn("\u00b7", md_out.read_text(encoding="utf-8"))

        apply_out = self.tmp_root / "cli_applied"
        p2 = subprocess.run(
            [
                sys.executable, "-B", str(script),
                "--apply-plan",
                "--manifest", str(man_out),
                "--staging-dir", str(stage),
                "--out-dir", str(apply_out),
                "--scratch-dir", str(self.tmp_root / "cli_sc2"),
            ],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("MOD10C_FSP13_APPLY_OK pruned_files=1", p2.stdout)
        self.assertFalse((apply_out / "vendor_b/bin/w44_obsolete.sh").exists())
        self.assertTrue((apply_out / "vendor_b/bin/launch_hald8_color_camera.sh").exists())

    def test_pure_dump_erofs_fallback_preserves_xattr_and_apply_plan(self) -> None:
        """Regression A1: pure dump.erofs + ErofsOnDiskReader must decode security.selinux without erofs-export."""
        if not (MKFS_EROFS.exists() and DUMP_EROFS.exists() and FSCK_EROFS.exists()):
            self.skipTest("erofs-utils tools not present")
        src = self.tmp_root / "nox_fb_src"
        bin_p = write_file(src / "bin/ok_tool", build_synthetic_elf64(["libc.so"]), mode=0o755)
        tar_p = self.tmp_root / "ok_fb.tar"
        with tarfile.open(tar_p, "w", format=tarfile.PAX_FORMAT) as tf:
            ti = tarfile.TarInfo("bin")
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            ti.uid = 0
            ti.gid = 2000
            ti.pax_headers = {"SCHILY.xattr.security.selinux": "u:object_r:vendor_file:s0"}
            tf.addfile(ti)
            ti2 = tarfile.TarInfo("bin/ok_tool")
            ti2.size = bin_p.stat().st_size
            ti2.mode = 0o755
            ti2.uid = 0
            ti2.gid = 2000
            ti2.pax_headers = {"SCHILY.xattr.security.selinux": "u:object_r:dijun_sidecar_exec:s0"}
            with bin_p.open("rb") as fobj:
                tf.addfile(ti2, fobj)
        ndir = self.tmp_root / "nd_pure_dump"
        ndir.mkdir()
        subprocess.run(
            [str(MKFS_EROFS), "--tar=f", str(ndir / "npu_runtime.erofs"), str(tar_p)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        stage = self.tmp_root / "st_pure_dump"
        (stage / "vendor_b/etc").mkdir(parents=True)
        empty_m = write_file(self.tmp_root / "m_pure_dump.json", json.dumps({"prune_safe": []}))
        out_d = self.tmp_root / "out_pure_dump"
        rec = m10c.apply_prune_and_unpack_plan(
            manifest_path=empty_m,
            staging_dir=stage,
            out_dir=out_d,
            nested_erofs_dir=ndir,
            file_contexts_path=None,
            dump_erofs=DUMP_EROFS,
            fsck_erofs=FSCK_EROFS,
            erofs_export=None,  # Pure dump.erofs + pure-Python EROFS xattr reader!
            scratch_dir=self.tmp_root / "sc_pure_dump",
        )
        self.assertTrue(rec["unpack"]["performed"])
        fsc = (out_d / "unpack_fs_config.tsv").read_text(encoding="utf-8")
        self.assertIn("u:object_r:dijun_sidecar_exec:s0", fsc)
        self.assertTrue((out_d / "vendor_b/sidecar_npu/bin/ok_tool").is_file())

    def test_apply_plan_blocks_nested_symlink_escape_overlap_dup_and_non_atomic(self) -> None:
        """Regression A2: relative symlink escape, staging/out overlap, duplicate manifest, multi-archive atomicity."""
        if not (MKFS_EROFS.exists() and DUMP_EROFS.exists() and FSCK_EROFS.exists()):
            self.skipTest("erofs-utils tools not present")
        stage = self.tmp_root / "st_a2"
        dead = write_file(stage / "vendor_b/bin/w44_dead.sh", "#!/bin/sh\necho dead\n", mode=0o755)
        dead_sha = m10c.sha256_file(dead)
        empty_m = write_file(self.tmp_root / "m_a2_empty.json", json.dumps({"prune_safe": []}))

        # 1. out_dir == staging_dir and child/parent overlap MUST fail-closed without deleting staging!
        with self.assertRaises(ValueError):
            m10c.apply_prune_and_unpack_plan(empty_m, stage, stage, None, None, None, None, None, self.tmp_root / "sc_ov1")
        with self.assertRaises(ValueError):
            m10c.apply_prune_and_unpack_plan(empty_m, stage, stage / "sub", None, None, None, None, None, self.tmp_root / "sc_ov2")
        self.assertTrue(dead.is_file(), "staging_dir must remain untouched on overlap error")

        # 2. Duplicate manifest entries MUST fail-closed
        dup_m = write_file(self.tmp_root / "m_dup.json", json.dumps({
            "prune_safe": [
                {"partition": "vendor_b", "path": "/bin/w44_dead.sh", "size_bytes": dead.stat().st_size, "sha256": dead_sha, "decision": "PRUNE_SAFE"},
                {"partition": "vendor_b", "path": "/bin/w44_dead.sh", "size_bytes": dead.stat().st_size, "sha256": dead_sha, "decision": "PRUNE_SAFE"},
            ]
        }))
        with self.assertRaises(ValueError):
            m10c.apply_prune_and_unpack_plan(dup_m, stage, self.tmp_root / "out_dup", None, None, None, None, None, self.tmp_root / "sc_dup")

        # 3. Relative symlink escape inside nested EROFS MUST fail-closed before creating out_dir
        tar_esc = self.tmp_root / "esc.tar"
        with tarfile.open(tar_esc, "w", format=tarfile.PAX_FORMAT) as tf:
            ti = tarfile.TarInfo("bin")
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            ti.pax_headers = {"SCHILY.xattr.security.selinux": "u:object_r:vendor_file:s0"}
            tf.addfile(ti)
            ti2 = tarfile.TarInfo("bin/esc_lnk")
            ti2.type = tarfile.SYMTYPE
            ti2.linkname = "../../../../etc/passwd"
            ti2.pax_headers = {"SCHILY.xattr.security.selinux": "u:object_r:vendor_file:s0"}
            tf.addfile(ti2)
        nd_esc = self.tmp_root / "nd_esc"
        nd_esc.mkdir()
        subprocess.run(
            [str(MKFS_EROFS), "--tar=f", str(nd_esc / "npu_runtime.erofs"), str(tar_esc)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        out_esc = self.tmp_root / "out_esc"
        with self.assertRaises(ValueError) as ctx_esc:
            m10c.apply_prune_and_unpack_plan(
                empty_m, stage, out_esc, nd_esc, None, DUMP_EROFS, FSCK_EROFS, None, self.tmp_root / "sc_esc",
            )
        self.assertIn("symlink escape", str(ctx_esc.exception).lower())
        self.assertFalse(out_esc.exists(), "out_dir must NOT be created when pre-flight blocks escape")

        # Also verify audit_nested_erofs_images catches the exact relative symlink escape!
        esc_vb = self.tmp_root / "vb_esc_audit"
        (esc_vb / "etc/sidecar").mkdir(parents=True)
        shutil.copy2(nd_esc / "npu_runtime.erofs", esc_vb / "etc/sidecar/npu_runtime.erofs")
        esc_ents = m10c.scan_staged_directory("vendor_b", esc_vb)
        na_esc = m10c.audit_nested_erofs_images(
            vendor_entries=esc_ents,
            retained_vendor_full_paths=set(),
            file_contexts_rules=[],
            dump_erofs=DUMP_EROFS,
            fsck_erofs=FSCK_EROFS,
            erofs_export=None,
            scratch_dir=self.tmp_root / "sc_esc_audit",
        )
        self.assertEqual(na_esc["global_path_escapes"], 1)
        self.assertFalse(na_esc["archives"][0]["unpack_ready_with_fc_delta"])

        # 4. Multi-archive atomicity: archive 1 valid + archive 2 missing xattr -> out_dir untouched!
        src_ok = self.tmp_root / "atom_ok"
        bp = write_file(src_ok / "bin/good_bin", build_synthetic_elf64(["libc.so"]), mode=0o755)
        tar_ok = self.tmp_root / "atom_ok.tar"
        with tarfile.open(tar_ok, "w", format=tarfile.PAX_FORMAT) as tf:
            t1 = tarfile.TarInfo("bin")
            t1.type = tarfile.DIRTYPE
            t1.mode = 0o755
            t1.pax_headers = {"SCHILY.xattr.security.selinux": "u:object_r:vendor_file:s0"}
            tf.addfile(t1)
            t2 = tarfile.TarInfo("bin/good_bin")
            t2.size = bp.stat().st_size
            t2.mode = 0o755
            t2.pax_headers = {"SCHILY.xattr.security.selinux": "u:object_r:dijun_sidecar_exec:s0"}
            with bp.open("rb") as fobj:
                tf.addfile(t2, fobj)
        nd_atom = self.tmp_root / "nd_atom"
        nd_atom.mkdir()
        subprocess.run(
            [str(MKFS_EROFS), "--tar=f", str(nd_atom / "npu_runtime.erofs"), str(tar_ok)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [str(MKFS_EROFS), str(nd_atom / "uwb_fw.erofs"), str(src_ok)],  # No xattrs -> fails pre-flight
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        out_atom = self.tmp_root / "out_atom"
        with self.assertRaises(ValueError):
            m10c.apply_prune_and_unpack_plan(
                empty_m, stage, out_atom, nd_atom, None, DUMP_EROFS, FSCK_EROFS, None, self.tmp_root / "sc_atom",
            )
        self.assertFalse(out_atom.exists(), "out_dir must NOT be partially populated on multi-archive failure")

    def test_stripped_elf32_unqualified_omc_dlkm_and_orphan_forbidden_start(self) -> None:
        """Regressions A3/A4/A5: stripped ELF32 PT_DYNAMIC, unqualified .omc ref, vendor_dlkm_b .ko, orphan start."""
        # A3: Stripped ELF32 with PT_DYNAMIC + PT_LOAD (e_shoff == 0)
        dynstr = b"\x00libfoo32.so\x00libbar32.so\x00"
        dyn = (
            struct.pack("<iIiI", m10c.DT_STRTAB, 0x100, m10c.DT_STRSZ, len(dynstr))
            + struct.pack("<iIiI", m10c.DT_NEEDED, 1, m10c.DT_SONAME, 13)
            + struct.pack("<iI", m10c.DT_NULL, 0)
        )
        ehdr = b"\x7fELF" + bytes([1, 1, 1]) + b"\x00" * 9 + struct.pack(
            "<HHIIIIIHHHHHH", 3, 40, 1, 0, 52, 0, 0, 52, 32, 2, 0, 0, 0
        )
        ph0 = struct.pack("<IIIIIIII", m10c.PT_LOAD, 0, 0, 0, 0x200, 0x200, 5, 0x1000)
        ph1 = struct.pack("<IIIIIIII", m10c.PT_DYNAMIC, 0x140, 0x140, 0x140, len(dyn), len(dyn), 6, 4)
        blob = bytearray(ehdr + ph0 + ph1)
        blob.extend(b"\x00" * (0x100 - len(blob)))
        blob.extend(dynstr)
        blob.extend(b"\x00" * (0x140 - len(blob)))
        blob.extend(dyn)
        blob.extend(b"\x00" * (0x200 - len(blob)))
        is_elf, ecls, soname, needed = m10c.parse_elf_dynamic_bytes(bytes(blob))
        self.assertTrue(is_elf)
        self.assertEqual(ecls, 1)
        self.assertEqual(soname, "libbar32.so")
        self.assertEqual(needed, ["libfoo32.so"])

        # A4 + A5: Unqualified .omc ref blocked, vendor_dlkm_b .ko NOT scattered, orphan start flagged, 8/8 protected
        vb = self.tmp_root / "vb_a45"
        dlkm = self.tmp_root / "dlkm_a45"
        write_file(vb / "etc/models/used_model.omc", b"MODEL_DATA")
        write_file(vb / "etc/active.json", json.dumps({"model": "used_model.omc"}))
        write_file(vb / "bin/dijun_sidecar_init", b"SIDECAR", mode=0o755)
        write_file(vb / "bin/dijun_sensor_calib_runner", b"CALIB", mode=0o755)
        write_file(
            vb / "etc/init/orphan_boot.cfg",
            json.dumps({"jobs": [{"name": "boot", "cmds": ["start dijun_store_helper"]}]}),
        )
        write_file(dlkm / "lib/modules/proper.ko", b"KO_OK")

        rep, man = m10c.audit_images_or_staged(
            images=None,
            staged_roots={"vendor_b": vb, "vendor_dlkm_b": dlkm},
            super_img=None,
            dump_erofs=None,
            fsck_erofs=None,
            erofs_export=None,
            scratch_dir=self.tmp_root / "sc_a45",
            extra_candidates={
                ("vendor_b", "/bin/dijun_sidecar_init"),
                ("vendor_b", "/bin/dijun_sensor_calib_runner"),
            },
            dlopen_allowlist=set(),
        )
        self.assertEqual(man["prune_safe_count"], 0)
        bmap = {x["path"]: x["block_reasons"] for x in rep["three_gate_prune"]["blocked"]}
        self.assertIn("/etc/models/used_model.omc", bmap)
        self.assertIn("/bin/dijun_sidecar_init", bmap)
        self.assertIn("/bin/dijun_sensor_calib_runner", bmap)
        self.assertEqual(rep["ko_scattering_audit"]["scattered_ko_outside_vendor_dlkm_count"], 0)
        self.assertFalse(rep["init_and_daemon_audit"]["zero_forbidden_bg_daemons_pass"])

    def test_gate1b_hdi_passthrough_and_gate2b_elf_rodata_abc_guard(self) -> None:
        """Task 1 regression: Gate 1B (LoadHdiImpl) + Gate 2B (ELF .rodata/.abc) + 3-group allowlist."""
        import zipfile

        def build_elf64_with_rodata(rodata: bytes) -> bytes:
            # Minimal ELF64 with .shstrtab and .rodata section headers
            shstrtab = b"\x00.shstrtab\x00.rodata\x00"
            ro_off = 0x100
            shstr_off = ro_off + ((len(rodata) + 15) & ~15)
            sh_off = shstr_off + ((len(shstrtab) + 15) & ~15)
            ehdr = (
                b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
                + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, sh_off, 0, 64, 0, 0, 64, 3, 1)
            )
            sh0 = b"\x00" * 64
            sh1 = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
            sh2 = struct.pack("<IIQQQQIIQQ", 11, 1, 2, 0, ro_off, len(rodata), 0, 0, 8, 0)
            blob = bytearray(ehdr)
            blob.extend(b"\x00" * (ro_off - len(blob)))
            blob.extend(rodata)
            blob.extend(b"\x00" * (shstr_off - len(blob)))
            blob.extend(shstrtab)
            blob.extend(b"\x00" * (sh_off - len(blob)))
            blob.extend(sh0 + sh1 + sh2)
            return bytes(blob)

        # Verify SHN_XINDEX (e_shstrndx=0xFFFF) safely falls back to full ELF bytes
        xindex_ehdr = (
            b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
            + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, 0x40, 0, 64, 0, 0, 64, 2, 0xFFFF)
            + b"/chip_prod/etc/customized_rf_config.json\x00"
        )
        self.assertEqual(m10c.extract_elf_rodata_slices(xindex_ehdr), [xindex_ehdr])

        sys_d = self.tmp_root / "g2b_sys"
        ven_d = self.tmp_root / "g2b_ven"
        cpb_d = self.tmp_root / "g2b_cpb"
        sp_d = self.tmp_root / "g2b_sp"

        # 1) Active system ELF calling LoadHdiImpl("hiai_hcl_service") version 2.0 (Gate 1B)
        write_file(
            sys_d / "system/lib64/libhiai_nn_proxy_2.0.z.so",
            build_elf64_with_rodata(b"LoadHdiImpl\x00hiai_hcl_service\x00V2_0\x00"),
        )
        # Candidate passthrough service under custom extra path (not covered by vendor prefix) + real path
        write_file(
            ven_d / "lib64/passthrough/libhiai_hcl_service_2.0.z.so",
            build_synthetic_elf64([], soname="libhiai_hcl_service_2.0.z.so"),
        )
        write_file(
            ven_d / "lib64/passthrough/libcustom_hdi_service_2.0.z.so",
            build_synthetic_elf64([], soname="libcustom_hdi_service_2.0.z.so"),
        )
        write_file(
            sys_d / "system/lib64/libcustom_proxy_2.0.z.so",
            build_elf64_with_rodata(b"LoadHdiImpl\x00custom_hdi_service\x00"),
        )

        # 2) Active ELFs referencing NFC sn110, customized_rf_config.json, DisplayEngine, lushan, HiAI xml
        write_file(
            sys_d / "system/lib64/libnfc_nci_t001.z.so",
            build_elf64_with_rodata(b"/chip_prod/etc/libnfc-nxp-sn110.conf\x00libnfc-nci-sn110.conf\x00"),
        )
        write_file(
            sys_d / "system/lib64/libnfc_ext_common.z.so",
            build_elf64_with_rodata(b"/chip_prod/etc/customized_rf_config.json\x00"),
        )
        write_file(
            ven_d / "lib64/hw/libdisplayengine_module.so",
            build_elf64_with_rodata(
                b"/chip_prod/etc/display/effect\x00algorithm/hdr_engine.xml\x00aod_brightness_config\x00",
            ),
        )
        write_file(
            ven_d / "bin/light_sensor",
            build_elf64_with_rodata(b"/chip_prod/etc/sensors/lushan\x00_unfold.xml\x00"),
            mode=0o755,
        )
        write_file(
            sys_d / "system/lib64/libxpowerservice.z.so",
            build_elf64_with_rodata(b"/vendor/etc/hiai/default/ai_config.xml\x00"),
        )
        # Active ELF referencing a dead .om model MUST NOT block G2_KIRIN_DAVINCI_OM!
        write_file(
            ven_d / "lib64/libcam_active.so",
            build_elf64_with_rodata(b"/vendor/etc/camera/kirin_dead.om\x00"),
        )
        # /system/bin/init mentioning /vendor/etc/init MUST NOT rescue dead phase1_accept.cfg!
        write_file(
            sys_d / "system/bin/init",
            build_elf64_with_rodata(b"/vendor/etc/init\x00/vendor/etc/param\x00"),
            mode=0o755,
        )
        # vendor/etc/hiai/default/ai_igs_config.xml relative path without leading slash
        write_file(
            ven_d / "lib64/libigs_subscribe_service.so",
            build_elf64_with_rodata(b"vendor/etc/hiai/default/ai_igs_config.xml\x00"),
        )
        # Isolated /container_vendor/ ELF referencing a custom config MUST NOT pollute host Gate 2B!
        write_file(
            ven_d / "container_vendor/vendor/lib64/libdead_container.so",
            build_elf64_with_rodata(b"/chip_prod/etc/rsmc/dead_container_only.json\x00"),
        )

        # 3) Active HAP containing modules.abc referencing a custom json config (Gate 2B .abc scan)
        hap_p = sp_d / "app/TestApp/TestApp.hap"
        hap_p.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(hap_p, "w") as zf:
            zf.writestr("ets/modules.abc", b"PANDA\x00/chip_prod/etc/rsmc/abc_referenced.json\x00")

        # Candidates
        write_file(cpb_d / "etc/libnfc-nci-sn110.conf", "NFA_STORAGE=1\n")
        write_file(cpb_d / "etc/libnfc-nxp-sn110.conf", "NXP_NFC_CHIP=1\n")
        write_file(cpb_d / "etc/customized_rf_config.json", "{}\n")
        write_file(ven_d / "bin/dijun_hotspot_nat.sh", "#!/system/bin/sh\nexit 0\n", mode=0o755)
        write_file(cpb_d / "etc/display/effect/algorithm/hdr_engine.xml", "<hdr/>\n")
        write_file(cpb_d / "etc/display/effect/displayengine/aod_brightness_config.xml", "<aod/>\n")
        write_file(cpb_d / "etc/sensors/lushan/fc_params_unfold.xml", "<lushan/>\n")
        write_file(cpb_d / "etc/rsmc/abc_referenced.json", "{}\n")
        write_file(cpb_d / "etc/rsmc/dead_container_only.json", "{}\n")
        write_file(ven_d / "etc/hiai/default/ai_config.xml", "<ai/>\n")
        write_file(ven_d / "etc/hiai/default/ai_igs_config.xml", "<igs/>\n")
        write_file(ven_d / "etc/init/init.dijun.phase1_accept.cfg", json.dumps({"jobs": [], "services": []}))
        write_file(ven_d / "etc/camera/kirin_dead.om", b"OM_DEAD_MODEL" * 8)
        # Unreferenced CMM bin still safely pruned
        write_file(cpb_d / "etc/hw_odm/CMM-AL00/ncfg/GCF_00101/GCF_00101.bin", b"\x01\x02\x03\x04")

        rep, man = m10c.audit_images_or_staged(
            images=None,
            staged_roots={
                "system_b": sys_d,
                "vendor_b": ven_d,
                "chip_prod_b": cpb_d,
                "sys_prod_b": sp_d,
            },
            super_img=None,
            dump_erofs=None,
            fsck_erofs=None,
            erofs_export=None,
            scratch_dir=self.tmp_root / "sc_g2b",
            extra_candidates={
                ("vendor_b", "/lib64/passthrough/libcustom_hdi_service_2.0.z.so"),
                ("chip_prod_b", "/etc/customized_rf_config.json"),
            },
            dlopen_allowlist=set(),
        )
        pruned_keys = {(x["partition"], x["path"]) for x in man["prune_safe"]}
        blocked_map = {(x["partition"], x["path"]): x for x in rep["three_gate_prune"]["blocked"]}

        # Must be BLOCKED (Gate 1B / Gate 2B / allowlist)
        for must_block in [
            ("vendor_b", "/lib64/passthrough/libhiai_hcl_service_2.0.z.so"),
            ("vendor_b", "/lib64/passthrough/libcustom_hdi_service_2.0.z.so"),
            ("chip_prod_b", "/etc/libnfc-nci-sn110.conf"),
            ("chip_prod_b", "/etc/libnfc-nxp-sn110.conf"),
            ("vendor_b", "/bin/dijun_hotspot_nat.sh"),
            ("chip_prod_b", "/etc/display/effect/algorithm/hdr_engine.xml"),
            ("chip_prod_b", "/etc/display/effect/displayengine/aod_brightness_config.xml"),
            ("chip_prod_b", "/etc/sensors/lushan/fc_params_unfold.xml"),
            ("chip_prod_b", "/etc/rsmc/abc_referenced.json"),
            ("vendor_b", "/etc/hiai/default/ai_config.xml"),
        ]:
            self.assertNotIn(must_block, pruned_keys, f"Mis-pruned active asset: {must_block}")
            self.assertIn(must_block, blocked_map, f"Missing from blocked list: {must_block}")

        # Verify exact Gate 1B and Gate 2B decisions/reasons
        self.assertEqual(
            blocked_map[("vendor_b", "/lib64/passthrough/libcustom_hdi_service_2.0.z.so")]["decision"],
            "BLOCKED_HDI_REF",
        )
        self.assertTrue(
            any("GATE1B_BLOCKED_HDI_PASSTHROUGH" in r for r in blocked_map[("vendor_b", "/lib64/passthrough/libhiai_hcl_service_2.0.z.so")]["block_reasons"])
        )
        for elf_ref_key in [
            ("chip_prod_b", "/etc/libnfc-nci-sn110.conf"),
            ("chip_prod_b", "/etc/libnfc-nxp-sn110.conf"),
            ("chip_prod_b", "/etc/customized_rf_config.json"),
            ("chip_prod_b", "/etc/display/effect/algorithm/hdr_engine.xml"),
            ("chip_prod_b", "/etc/display/effect/displayengine/aod_brightness_config.xml"),
            ("chip_prod_b", "/etc/sensors/lushan/fc_params_unfold.xml"),
            ("chip_prod_b", "/etc/rsmc/abc_referenced.json"),
            ("vendor_b", "/etc/hiai/default/ai_config.xml"),
            ("vendor_b", "/etc/hiai/default/ai_igs_config.xml"),
        ]:
            self.assertEqual(blocked_map[elf_ref_key]["decision"], "BLOCKED_ELF_REF", f"Expected BLOCKED_ELF_REF on {elf_ref_key}")

        # Must STILL be PRUNE_SAFE: Kirin .om model, container_vendor-only ref, unreferenced CMM bin, dead phase1_accept.cfg
        self.assertIn(("vendor_b", "/etc/camera/kirin_dead.om"), pruned_keys)
        self.assertIn(("chip_prod_b", "/etc/rsmc/dead_container_only.json"), pruned_keys)
        self.assertIn(("chip_prod_b", "/etc/hw_odm/CMM-AL00/ncfg/GCF_00101/GCF_00101.bin"), pruned_keys)
        self.assertIn(("vendor_b", "/etc/init/init.dijun.phase1_accept.cfg"), pruned_keys)

        # customized_rf_config.json and dijun_hotspot_nat.sh are explicitly protected
        self.assertIn("customized_rf_config.json", m10c.PROTECTED_BASENAMES)
        self.assertIn("dijun_hotspot_nat.sh", m10c.PROTECTED_BASENAMES)
        # dijun_smart_aod_daemon is allowed in daily mode (not in FORBIDDEN_BG_DAEMONS)
        self.assertNotIn("dijun_smart_aod_daemon", m10c.FORBIDDEN_BG_DAEMONS)
        self.assertIn("dijun_store_helper", m10c.FORBIDDEN_BG_DAEMONS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
