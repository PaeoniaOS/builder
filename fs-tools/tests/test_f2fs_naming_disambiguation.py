#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression test for F2FS naming disambiguation (UFS geometry-aligned zero-compression F2FS)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

FS_V2_ROOT = Path(__file__).resolve().parents[1]
CANON = FS_V2_ROOT / "scripts/dijun_mkfs_f2fs_ufs_nocomp_data.sh"
WRAPPER = FS_V2_ROOT / "scripts/dijun_mkfs_f2fs_v2_data.sh"


class F2fsNamingDisambiguationTest(unittest.TestCase):
    def test_canonical_and_wrapper_parity(self) -> None:
        self.assertTrue(CANON.is_file())
        self.assertTrue(WRAPPER.is_file())
        self.assertIn("dijun_mkfs_f2fs_ufs_nocomp_data.sh", WRAPPER.read_text(encoding="utf-8"))

        r_canon = subprocess.run(
            ["/bin/sh", str(CANON), "--print-spec"],
            check=True, capture_output=True, text=True,
        )
        r_wrap = subprocess.run(
            ["/bin/sh", str(WRAPPER), "--print-spec"],
            check=True, capture_output=True, text=True,
        )
        self.assertEqual(r_canon.stdout, r_wrap.stdout)
        self.assertIn("F2FS_POLICY_NAME=ufs_aligned_zero_compression_f2fs", r_canon.stdout)
        self.assertIn("F2FS_V2_COMPRESSION=disabled", r_canon.stdout)
        self.assertIn("F2FS_LEGACY_ALIAS=dijun_mkfs_f2fs_v2_data.sh", r_canon.stdout)
        self.assertNotIn("compression,", r_canon.stdout)

    def test_dry_run_and_selftest_via_wrapper_and_canonical(self) -> None:
        env = dict(os.environ)
        env["FORCE_DRY_RUN"] = "1"
        r = subprocess.run(
            ["/bin/sh", str(WRAPPER), "--dry-run", "--device", "/dev/block/by-name/userdata"],
            check=True, capture_output=True, text=True, env=env,
        )
        self.assertIn("DRY_RUN_MKFS_F2FS_V2 policy=ufs_aligned_zero_compression_f2fs", r.stdout)

        tmp_base = Path.home() / ".cache/paeonia-tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="g1_f2fs_", dir=str(tmp_base)) as td:
            mock_dir = Path(td) / "mock"
            rs = subprocess.run(
                ["/bin/sh", str(CANON), "--self-test", str(mock_dir)],
                check=True, capture_output=True, text=True,
            )
            self.assertIn("MKFS_F2FS_V2_SELFTEST_PASS", rs.stdout)

            rw = subprocess.run(
                ["/bin/sh", str(WRAPPER), "--self-test", str(mock_dir)],
                check=True, capture_output=True, text=True,
            )
            self.assertIn("MKFS_F2FS_V2_SELFTEST_PASS", rw.stdout)

    def test_posix_syntax_and_zero_middle_dot(self) -> None:
        for p in (CANON, WRAPPER):
            subprocess.run(["/bin/sh", "-n", str(p)], check=True)
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", txt)
            self.assertNotIn("\u30fb", txt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
