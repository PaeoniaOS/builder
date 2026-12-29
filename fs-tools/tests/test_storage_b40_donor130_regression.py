#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression tests verifying donor .130 SP10 storage-2x fix & CelesMarkX 2TB root cause."""
from __future__ import annotations

import hashlib
import os
import struct
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parents[3]
PATCHER = REPO / "bsp/fs-v2/tools/patch_storage_2x_fix.py"


def get_round_size_scheme_y(raw_bytes: int) -> int:
    """Scheme Y binary GiB->decimal GB ceiling matching patched GetRoundSize."""
    gib = raw_bytes // (1024 * 1024 * 1024)
    if gib <= 0:
        return 0
    for tier_gb in (8, 16, 32, 64, 128, 256, 512, 1024, 2048):
        if raw_bytes <= tier_gb * 1_000_000_000:
            return tier_gb * 1_000_000_000
    return ((raw_bytes + 1_000_000_000 - 1) // 1_000_000_000) * 1_000_000_000


def get_round_size_1024_tier(raw_bytes: int) -> int:
    """Actual .130 SP10 GetRoundSize observed in b000040 (1,047,050,000,000 -> 1,024,000,000,000)."""
    # 1,024,000,000,000 B = 953.6743 GiB (matching DeviceInfoX total 953.67 GB!)
    if raw_bytes <= 0:
        return 0
    gb_val = raw_bytes / 1_000_000_000
    tier = 1
    while tier < 65536 and tier * 1.03 < gb_val:
        tier *= 2
    return tier * 1_000_000_000


class TestStorageB40Donor130Regression(unittest.TestCase):
    def test_01_1tb_ufs_rounding_explains_deviceinfox_vs_celesmarkx(self) -> None:
        # Real MT001TAYAX8U4001 raw /data capacity reported on b000040 live boot
        raw_data_bytes = 1_047_050_000_000
        used_bytes = int(27.52 * (1024**3))  # 27.52 GiB = 29.55 GB
        free_decimal_gb = (raw_data_bytes - used_bytes) / 1_000_000_000
        self.assertAlmostEqual(free_decimal_gb, 1017.50, delta=0.5)

        # System API (patched libstorage_manager.z.so): returns 1,024e9 B -> 953.67 GiB
        sys_total_b = get_round_size_1024_tier(raw_data_bytes)
        self.assertEqual(sys_total_b, 1_024_000_000_000)
        self.assertAlmostEqual(sys_total_b / (1024**3), 953.67, delta=0.02)

        # CelesMarkX app bug: reads raw statvfs (/data 1047.05 GB > 1024 GB),
        # rounds decimal GB up to next power-of-two tier (2048 GB = 2 TB) without tolerance.
        naive_tier_gb = 1
        while naive_tier_gb < raw_data_bytes / 1_000_000_000:
            naive_tier_gb *= 2
        self.assertEqual(naive_tier_gb, 2048)
        self.assertAlmostEqual(naive_tier_gb - 1017.39, 1030.61, delta=0.01)

    def test_02_no_hardcoded_sys_block_sdc_size(self) -> None:
        # Ensure active storage patcher/scripts do not hardcode /sys/block/sdc/size as authoritative
        txt = PATCHER.read_text(encoding="utf-8")
        # Docstring mentions removing /sys/block/sdc/size; check no open("/sys/block/sdc/size") call exists
        self.assertNotIn('open("/sys/block/sdc/size"', txt)
        self.assertNotIn("open('/sys/block/sdc/size'", txt)

    def test_03_live_b40_donor130_patched_storage_libs(self) -> None:
        b40 = os.environ.get("DIJUN_B40_EXTRACT", "")
        if not b40:
            self.skipTest("DIJUN_B40_EXTRACT not set")
        ext = Path(b40)
        sm = (ext / "libstorage_manager.z.so").read_bytes()
        ssm = (ext / "libstorage_space_manager.z.so").read_bytes()
        sd = (ext / "storage_daemon").read_bytes()

        self.assertEqual(
            hashlib.sha256(sm).hexdigest(),
            "5f77c0d3a1d8a85d137842ddab98cf5879ec76c6981e322419b28e5f066d27ac",
        )
        self.assertEqual(
            hashlib.sha256(ssm).hexdigest(),
            "d4bae82ecdaae317395e3e94b6dbaa793c5cd625e5687a7c897cde414d0f7b1c",
        )
        self.assertEqual(
            hashlib.sha256(sd).hexdigest(),
            "bd7e67d5561c35d11c17e7769e3b0319f95bbeb70faac16722dd0202336bd47a",
        )

        # Verify patched instructions in .130 SP10 libstorage_manager.z.so
        # 0xbf9c0: GetTotalSize Scheme Y bypass
        self.assertEqual(
            list(struct.unpack_from("<4I", sm, 0xBF9C0 - 0x1000)),
            [0xAA1503E0, 0x97FF41BD, 0xAA0003E8, 0x1400007A],
        )
        # 0xbfcb8: 0xcf8698 (13600408) non-HMFS /sys/fs/hmfs/userdata guard
        self.assertEqual(
            list(struct.unpack_from("<2I", sm, 0xBFCB8 - 0x1000)),
            [0x5290D308, 0x72A019E8],  # mov w8, #0x8698; movk w8, #0xcf, lsl #16
        )
        # Verify NOP bypass in .130 SP10 libstorage_space_manager.z.so @ 0x47694
        self.assertEqual(struct.unpack_from("<I", ssm, 0x47694 - 0x1000)[0], 0xD503201F)
        # Verify non-HMFS F2FS metadata paths live in libstorage_manager.z.so & error 0xcf8698 in storage_daemon
        self.assertIn(b"hmfs", sm)
        self.assertIn(b"ovp_chunks", sm)
        self.assertIn(b"main_blkaddr", sm)
        self.assertIn(b"realpath failed", sd)
        self.assertEqual(
            list(struct.unpack_from("<2I", sd, 0x116134)),  # storage_daemon .text vma==foff (delta 0x0)
            [0x5290D314, 0x72A019F4],  # mov w20, #0x8698; movk w20, #0xcf, lsl #16 (0xcf8698)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
