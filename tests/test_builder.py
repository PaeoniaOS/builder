#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for paeonia-builder CLI, YAML parser, and safety invariants."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from uniohos_builder.cli import main as builder_main  # noqa: E402
from uniohos_builder.validator import validate_device_recipe  # noqa: E402
from uniohos_builder.yaml_loader import load_recipe  # noqa: E402


class TestUniOhosBuilder(unittest.TestCase):
    def setUp(self) -> None:
        self.ref_yaml = os.path.join(ROOT, "examples", "dijun-reference.yaml")

    def test_validate_reference_device(self) -> None:
        recipe = load_recipe(self.ref_yaml)
        errors = validate_device_recipe(recipe)
        self.assertEqual(errors, [])
        self.assertEqual(builder_main(["validate-device", self.ref_yaml]), 0)

    def test_supports_optional_sibling_device_overlay_repo(self) -> None:
        recipe = copy.deepcopy(load_recipe(self.ref_yaml))
        recipe["device"]["codename"] = "xring_tablet_sample"
        recipe["device"]["form_factor"] = "tablet"
        recipe["soc"]["bsp_profile"] = "xiaomi/xring_tablet_sample"
        recipe["soc"]["device_overlay_repo"] = "PaeoniaOS-Devices/xiaomi-xring-tablet-overlay"
        self.assertEqual(validate_device_recipe(recipe), [])

    def test_stage4_day0_enforcing_pc_without_ab_or_bypass(self) -> None:
        recipe = {
            "schema_version": "1.0",
            "device": {
                "vendor": "Example",
                "model": "Open Laptop",
                "codename": "open_laptop",
                "form_factor": "laptop",
                "arch": "x86_64",
            },
            "soc": {
                "family": "x86_64-generic",
                "bsp_repo": "PaeoniaOS-Devices/example-x86-bsp",
                "kernel_repo": "PaeoniaOS-Devices/example-x86-kernel",
            },
            "compatibility": {"core_min_version": "0.2.0", "builder_min_version": "0.2.0"},
            "engineering_stage": "stage-4",
            "bootloader": {"ab_slots": False},
            "kernel": {"version": "6.18", "branch": "main", "tag": "v0.2.0", "custom_kmods": []},
            "display": {"driver": "drm-kms", "resolution": "1920x1080", "max_refresh_hz": 60, "dpi": 96},
            "gpu": {"hardware": "Mesa GPU", "primary_engine": "mesa-radv", "fallback_mesa_driver": "radv"},
            "sidecar": {"enabled": False, "services": []},
            "selinux": {"target_mode": "enforcing", "enforcement_model": "day-0", "zero_neverallow": True},
            "power": {"standby_cpu_budget_pct": 0.5},
            "safety": {},
            "byof_inputs": {"zero_remote_blobs": True, "local_partitions": []},
        }
        self.assertEqual(validate_device_recipe(recipe), [])

    def test_stage4_rejects_permissive_selinux(self) -> None:
        recipe = copy.deepcopy(load_recipe(self.ref_yaml))
        recipe["engineering_stage"] = "stage-4"
        recipe["selinux"]["target_mode"] = "permissive"
        recipe["selinux"]["enforcement_model"] = "permissive"
        recipe["selinux"]["two_stage_boot_done"] = False
        errors = validate_device_recipe(recipe)
        self.assertTrue(any("stage-4" in e for e in errors))

    def test_rejects_remote_blobs_or_neverallow(self) -> None:
        recipe = copy.deepcopy(load_recipe(self.ref_yaml))
        recipe["byof_inputs"]["zero_remote_blobs"] = False
        recipe["selinux"]["zero_neverallow"] = False
        errors = validate_device_recipe(recipe)
        self.assertGreaterEqual(len(errors), 2)

    def test_open_base_info_zero_blobs_and_arch_aware(self) -> None:
        out_arm = subprocess.check_output(
            [sys.executable, "-m", "uniohos_builder", "open-base-info", "--json"],
            cwd=ROOT,
            text=True,
        )
        data_arm = json.loads(out_arm)
        self.assertEqual(data_arm["artifact_name"], "paeonia-ohos-open-base-arm64.erofs")
        self.assertEqual(data_arm["legacy_artifact_name_compat"], "uniohos-open-base-arm64.erofs")
        self.assertEqual(data_arm["proprietary_blobs_bytes"], 0)
        self.assertTrue(data_arm["public_redistribution_allowed"])
        self.assertEqual(data_arm["prebuilt_release_status"], "specification_only_recipes_planned")

        out_x86 = subprocess.check_output(
            [sys.executable, "-m", "uniohos_builder", "open-base-info", "--arch", "x86_64", "--json"],
            cwd=ROOT,
            text=True,
        )
        data_x86 = json.loads(out_x86)
        self.assertEqual(data_x86["artifact_name"], "paeonia-ohos-open-base-x86_64.erofs")
        self.assertIn("RADV", " ".join(data_x86["components"]))
        self.assertNotIn("PanVK", " ".join(data_x86["components"]))

    def test_one_base_two_tops_schema_and_mutual_exclusions(self) -> None:
        base = copy.deepcopy(load_recipe(self.ref_yaml))
        oss_rec = copy.deepcopy(base)
        oss_rec["top_layer"] = "ohos-oss"
        oss_rec["system_patch_mode"] = "bind-mount"
        oss_rec["unpacker"] = "native"
        oss_rec["container_backend"] = "waydroid-lepton-oss"
        oss_rec["sidecar"] = {"enabled": False, "services": []}
        oss_rec["byof_inputs"] = {"zero_remote_blobs": True, "local_partitions": []}
        self.assertEqual(validate_device_recipe(oss_rec), [])

        bad_c = copy.deepcopy(oss_rec)
        bad_c["container_backend"] = "donor-android-container"
        self.assertTrue(any("container_backend" in e for e in validate_device_recipe(bad_c)))

        bad_u = copy.deepcopy(oss_rec)
        bad_u["unpacker"] = "haucet-readonly"
        self.assertTrue(any("haucet-readonly" in e for e in validate_device_recipe(bad_u)))

        bad_svc = copy.deepcopy(oss_rec)
        bad_svc["sidecar"] = {"enabled": False, "services": ["vpu"]}
        self.assertTrue(any("sidecar.services" in e for e in validate_device_recipe(bad_svc)))

        native_ok = copy.deepcopy(oss_rec)
        native_ok["unpacker"] = "native"
        native_ok["unpacker_subcommands"] = ["inspect", "unpack", "verify", "partition-info", "entropy"]
        self.assertEqual(validate_device_recipe(native_ok), [])

        for bad_cmd in ("fastboot", "vcom", "erofs repack", "repack", "cpio", "ramdisk repack", "flash-script"):
            native_bad = copy.deepcopy(oss_rec)
            native_bad["unpacker"] = "native"
            native_bad["unpacker_subcommands"] = [bad_cmd]
            self.assertTrue(any("unpacker_subcommands" in e for e in validate_device_recipe(native_bad)), bad_cmd)

        donor_ok = copy.deepcopy(base)
        donor_ok["top_layer"] = "hmos-donor"
        donor_ok["system_patch_mode"] = "bind-mount"
        donor_ok["unpacker"] = "haucet-readonly"
        donor_ok["unpacker_subcommands"] = ["online", "unpack", "partition-info", "oeminfo", "entropy"]
        donor_ok["container_backend"] = "donor-android-container"
        self.assertEqual(validate_device_recipe(donor_ok), [])

        for bad_cmd in ("erofs repack", "fastboot flash", "repack"):
            donor_bad = copy.deepcopy(donor_ok)
            donor_bad["unpacker_subcommands"] = [bad_cmd]
            self.assertTrue(any("unpacker_subcommands" in e for e in validate_device_recipe(donor_bad)), bad_cmd)

    def test_ohos_plan_and_byof_plan_haucet_bind_mount_modes(self) -> None:
        out_oh = subprocess.check_output(
            [sys.executable, "-m", "uniohos_builder", "ohos-plan", "--arch", "arm64", "--json"],
            cwd=ROOT,
            text=True,
        )
        oh_plan = json.loads(out_oh)
        self.assertEqual(oh_plan["top_layer"], "ohos-oss")
        self.assertEqual(oh_plan["southbound_layer"], "southbound-oss")
        self.assertEqual(oh_plan["proprietary_donor_blobs"], 0)
        self.assertTrue(oh_plan["zero_proprietary_donor_assertion"])
        self.assertTrue(oh_plan["planner_only"])
        self.assertFalse(oh_plan["executes_build"])

        out = subprocess.check_output(
            [sys.executable, "-m", "uniohos_builder", "byof-plan", "--device", self.ref_yaml, "--json"],
            cwd=ROOT,
            text=True,
        )
        plan = json.loads(out)
        self.assertEqual(plan["mode"], "dry_run")
        self.assertTrue(plan["planner_only"])
        self.assertFalse(plan["executes_build"])
        self.assertEqual(plan["remote_blob_downloads"], 0)
        self.assertEqual(plan["bundled_gpl3_binaries"], 0)
        self.assertEqual(len(plan["steps"]), 5)

        import tempfile
        rec_bm = copy.deepcopy(load_recipe(self.ref_yaml))
        rec_bm["top_layer"] = "hmos-donor"
        rec_bm["system_patch_mode"] = "bind-mount"
        rec_bm["unpacker"] = "haucet-readonly"
        rec_bm["unpacker_subcommands"] = ["online", "unpack", "partition-info"]
        rec_bm["container_backend"] = "none"
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(rec_bm, fh)
            tmp_path = fh.name
        try:
            out_bm = subprocess.check_output(
                [sys.executable, "-m", "uniohos_builder", "byof-plan", "--device", tmp_path, "--json"],
                cwd=ROOT,
                text=True,
            )
            plan_bm = json.loads(out_bm)
            self.assertEqual(plan_bm["steps"][0]["unpacker"], "haucet-readonly")
            self.assertIn("haucet unpack", plan_bm["steps"][0]["external_cli_invocation"])
            self.assertEqual(plan_bm["steps"][0]["bundled_gpl3_binaries"], 0)
            self.assertIs(plan_bm["steps"][3]["system_img_repack"], False)
        finally:
            os.unlink(tmp_path)

        rec_oss = copy.deepcopy(load_recipe(self.ref_yaml))
        rec_oss["top_layer"] = "ohos-oss"
        rec_oss["system_patch_mode"] = "bind-mount"
        rec_oss["unpacker"] = "native"
        rec_oss["container_backend"] = "none"
        rec_oss["sidecar"] = {"enabled": False, "services": []}
        rec_oss["byof_inputs"] = {"zero_remote_blobs": True, "local_partitions": []}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(rec_oss, fh)
            oss_path = fh.name
        try:
            res_oss_byof = subprocess.run(
                [sys.executable, "-m", "uniohos_builder", "byof-plan", "--device", oss_path, "--json"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_oss_byof.returncode, 0)
            self.assertIn("ohos-plan", res_oss_byof.stderr)
        finally:
            os.unlink(oss_path)

    def test_byof_plan_dry_run(self) -> None:
        out = subprocess.check_output(
            [sys.executable, "-m", "uniohos_builder", "byof-plan", "--device", self.ref_yaml, "--json"],
            cwd=ROOT,
            text=True,
        )
        plan = json.loads(out)
        self.assertEqual(plan["mode"], "dry_run")
        self.assertEqual(plan["remote_blob_downloads"], 0)
        self.assertEqual(len(plan["steps"]), 5)

    def test_pyproject_script_entrypoints_resolve_to_main(self) -> None:
        import contextlib
        import importlib
        import io
        import re

        pyproject_path = os.path.join(ROOT, "pyproject.toml")
        with open(pyproject_path, "rb") as fh:
            raw = fh.read()
        try:
            import tomllib  # type: ignore[import-not-found]
            scripts = tomllib.loads(raw.decode("utf-8"))["project"]["scripts"]
        except ImportError:
            m = re.search(r"\[project\.scripts\]\s*\n(.*?)(?:\n\[|\Z)", raw.decode("utf-8"), re.S)
            self.assertIsNotNone(m)
            scripts = {}
            for line in m.group(1).splitlines():
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    scripts[k.strip()] = v.strip().strip('"').strip("'")
        for cli_name in ("paeonia-builder", "uniohos-builder"):
            self.assertIn(cli_name, scripts)
            target = scripts[cli_name]
            self.assertEqual(target, "uniohos_builder.cli:main")
            mod_name, attr_name = target.split(":", 1)
            fn = getattr(importlib.import_module(mod_name), attr_name)
            self.assertIs(fn, builder_main)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = fn(["open-base-info", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["proprietary_blobs_bytes"], 0)
        self.assertEqual(scripts.get("paeonia-ws"), "uniohos_builder.ws:main")
        ws_mod = importlib.import_module("uniohos_builder.ws")
        buf_ws = io.StringIO()
        with contextlib.redirect_stdout(buf_ws):
            self.assertEqual(ws_mod.main(["--list-devices", "--json"]), 0)
        ws_cat = json.loads(buf_ws.getvalue())
        self.assertEqual(ws_cat["chipset_count"], 11)
        self.assertEqual(ws_cat["device_count"], 15)

    def test_ws_init_catalog_layouts_yaml_and_traversal_guard(self) -> None:
        out_cat = subprocess.check_output(
            [sys.executable, "-m", "uniohos_builder", "ws-init", "--list-devices", "--json"],
            cwd=ROOT,
            text=True,
        )
        cat = json.loads(out_cat)
        self.assertEqual(cat["chipset_count"], 11)
        self.assertEqual(cat["device_count"], 15)
        dev_keys = {d["device"] for d in cat["devices"]}
        self.assertIn("xiaomi/violin", dev_keys)
        self.assertIn("apple/snowcastle", dev_keys)
        self.assertIn("oppo/r11s", dev_keys)
        self.assertIn("xiaomi/tschick", dev_keys)
        self.assertIn("xiaomi/dada", dev_keys)
        self.assertIn("xiaomi/chopin", dev_keys)
        dada = [d for d in cat["devices"] if d["device"] == "xiaomi/dada"][0]
        self.assertEqual(dada["soc_family"], "qualcomm-sm8750")
        self.assertEqual(dada["vendor_common_repo"], "qualcomm-common")
        chopin = [d for d in cat["devices"] if d["device"] == "xiaomi/chopin"][0]
        self.assertEqual(chopin["soc_family"], "mediatek-mt6891")
        self.assertIsNone(chopin["vendor_common_repo"])
        elish = [d for d in cat["devices"] if d["device"] == "xiaomi/elish"][0]
        self.assertEqual(elish["soc_family"], "qualcomm-sm8250")

        # Default mode is strictly public repositories only (0 private/uncreated repos)
        out_opd_pub = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "oneplus/opd2513", "--layout", "ohos-symlink",
                "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        opd_pub = json.loads(out_opd_pub)
        self.assertFalse(opd_pub["include_private"])
        self.assertEqual(opd_pub["vendor_common_repos"], [])
        self.assertEqual(opd_pub["soc_repos"], [])
        self.assertEqual(opd_pub["device_repos"], [])
        self.assertEqual(opd_pub["symlinks"], [])
        self.assertEqual(len(opd_pub["skipped_private_repos"]), 5)

        out_dijun_pub = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "xiaomi/dijun", "--layout", "ohos-symlink",
                "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        dj_pub = json.loads(out_dijun_pub)
        self.assertEqual(
            dj_pub["soc_repos"],
            ["PaeoniaOS-Devices/xiaomi-xring-o1-bsp", "PaeoniaOS-Devices/xiaomi-xring-o1-kernel"],
        )
        self.assertEqual(dj_pub["device_repos"], [])
        self.assertEqual(len(dj_pub["skipped_private_repos"]), 2)
        self.assertEqual([s["ohos_rel_path"] for s in dj_pub["symlinks"]], ["device/soc/xiaomi/xring-o1"])

        # Explicit --include-private opts into full 2+2 topology
        out_opd = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "oneplus/opd2513", "--layout", "ohos-symlink",
                "--include-private", "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        opd = json.loads(out_opd)
        self.assertEqual(opd["mode"], "dry_run")
        self.assertTrue(opd["include_private"])
        self.assertIn("PaeoniaOS/ohos-kernel-drivers", opd["base_repos"])
        self.assertIn("PaeoniaOS/mesa-ohos", opd["base_repos"])
        self.assertIn("PaeoniaOS-Devices/qualcomm-common", opd["vendor_common_repos"])
        self.assertIn("PaeoniaOS-Devices/qualcomm-sm8850-bsp", opd["soc_repos"])
        self.assertIn("PaeoniaOS-Devices/oneplus-opd2513-overlay", opd["device_repos"])
        self.assertEqual(len(opd["symlinks"]), 3)

        out_sc = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "apple/snowcastle", "--layout", "ohos-symlink",
                "--include-private", "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        sc = json.loads(out_sc)
        self.assertEqual(sc["mode"], "dry_run")
        self.assertEqual(sc["soc_family"], "apple-a9")
        self.assertEqual(sc["vendor_common_repos"], [])
        self.assertEqual(
            sc["soc_repos"],
            ["PaeoniaOS-Devices/apple-a9-bsp", "PaeoniaOS-Devices/apple-a9-kernel"],
        )
        self.assertEqual(
            sc["device_repos"],
            ["PaeoniaOS-Devices/apple-snowcastle-overlay", "PaeoniaOS-Devices/apple-snowcastle-firmware"],
        )
        self.assertEqual(
            [s["ohos_rel_path"] for s in sc["symlinks"]],
            ["device/soc/apple/a9", "device/board/apple/snowcastle", "vendor/apple/snowcastle"],
        )

        out_r11s = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "oppo/r11s", "--layout", "ohos-symlink",
                "--include-private", "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        r11s = json.loads(out_r11s)
        self.assertEqual(r11s["mode"], "dry_run")
        self.assertEqual(r11s["soc_family"], "qualcomm-sdm660")
        self.assertEqual(r11s["vendor_common_repos"], ["PaeoniaOS-Devices/qualcomm-common"])
        self.assertEqual(
            r11s["soc_repos"],
            ["PaeoniaOS-Devices/qualcomm-sdm660-bsp", "PaeoniaOS-Devices/qualcomm-sdm660-kernel"],
        )
        self.assertEqual(
            r11s["device_repos"],
            ["PaeoniaOS-Devices/oppo-r11s-overlay", "PaeoniaOS-Devices/oppo-r11s-firmware"],
        )
        self.assertEqual(
            [s["ohos_rel_path"] for s in r11s["symlinks"]],
            ["device/soc/qualcomm/sdm660", "device/board/oppo/r11s", "vendor/oppo/r11s"],
        )

        out_vn = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "xiaomi/violin", "--layout", "ohos-symlink",
                "--include-private", "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        vn = json.loads(out_vn)
        self.assertEqual(vn["mode"], "dry_run")
        self.assertEqual(vn["soc_family"], "xiaomi-xring-o1")
        self.assertEqual(vn["vendor_common_repos"], [])
        self.assertEqual(
            vn["soc_repos"],
            ["PaeoniaOS-Devices/xiaomi-xring-o1-bsp", "PaeoniaOS-Devices/xiaomi-xring-o1-kernel"],
        )
        self.assertEqual(
            vn["device_repos"],
            ["PaeoniaOS-Devices/xiaomi-violin-overlay", "PaeoniaOS-Devices/xiaomi-violin-firmware"],
        )
        self.assertEqual(
            [s["ohos_rel_path"] for s in vn["symlinks"]],
            ["device/soc/xiaomi/xring-o1", "device/board/xiaomi/violin", "vendor/xiaomi/violin"],
        )

        out_ts = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "xiaomi/tschick", "--layout", "ohos-symlink",
                "--include-private", "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        ts = json.loads(out_ts)
        self.assertEqual(ts["mode"], "dry_run")
        self.assertEqual(ts["soc_family"], "mediatek-mt5895")
        self.assertEqual(ts["vendor_common_repos"], [])
        self.assertEqual(
            ts["soc_repos"],
            ["PaeoniaOS-Devices/mediatek-mt5895-bsp", "PaeoniaOS-Devices/mediatek-mt5895-kernel"],
        )
        self.assertEqual(
            ts["device_repos"],
            ["PaeoniaOS-Devices/xiaomi-tschick-overlay", "PaeoniaOS-Devices/xiaomi-tschick-firmware"],
        )
        self.assertEqual(
            [s["ohos_rel_path"] for s in ts["symlinks"]],
            ["device/soc/mediatek/mt5895", "device/board/xiaomi/tschick", "vendor/xiaomi/tschick"],
        )

        # Default public-only mode skips all 5 private repos for xiaomi/dada
        out_dada_pub = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "xiaomi/dada", "--layout", "ohos-symlink",
                "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        dada_pub = json.loads(out_dada_pub)
        self.assertFalse(dada_pub["include_private"])
        self.assertEqual(dada_pub["vendor_common_repos"], [])
        self.assertEqual(dada_pub["soc_repos"], [])
        self.assertEqual(dada_pub["device_repos"], [])
        self.assertEqual(dada_pub["symlinks"], [])
        self.assertEqual(len(dada_pub["skipped_private_repos"]), 5)

        out_dada = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "xiaomi/dada", "--layout", "ohos-symlink",
                "--include-private", "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        dada_plan = json.loads(out_dada)
        self.assertEqual(dada_plan["mode"], "dry_run")
        self.assertEqual(dada_plan["soc_family"], "qualcomm-sm8750")
        self.assertEqual(dada_plan["vendor_common_repos"], ["PaeoniaOS-Devices/qualcomm-common"])
        self.assertEqual(
            dada_plan["soc_repos"],
            ["PaeoniaOS-Devices/qualcomm-sm8750-bsp", "PaeoniaOS-Devices/qualcomm-sm8750-kernel"],
        )
        self.assertEqual(
            dada_plan["device_repos"],
            ["PaeoniaOS-Devices/xiaomi-dada-overlay", "PaeoniaOS-Devices/xiaomi-dada-firmware"],
        )
        self.assertEqual(
            [s["ohos_rel_path"] for s in dada_plan["symlinks"]],
            ["device/soc/qualcomm/sm8750", "device/board/xiaomi/dada", "vendor/xiaomi/dada"],
        )

        # Default public-only mode skips all 4 private repos for xiaomi/chopin (no mediatek-common)
        out_chopin_pub = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "xiaomi/chopin", "--layout", "ohos-symlink",
                "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        chopin_pub = json.loads(out_chopin_pub)
        self.assertFalse(chopin_pub["include_private"])
        self.assertEqual(chopin_pub["vendor_common_repos"], [])
        self.assertEqual(chopin_pub["soc_repos"], [])
        self.assertEqual(chopin_pub["device_repos"], [])
        self.assertEqual(chopin_pub["symlinks"], [])
        self.assertEqual(len(chopin_pub["skipped_private_repos"]), 4)

        out_chopin = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "xiaomi/chopin", "--layout", "ohos-symlink",
                "--include-private", "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        chopin_plan = json.loads(out_chopin)
        self.assertEqual(chopin_plan["mode"], "dry_run")
        self.assertEqual(chopin_plan["soc_family"], "mediatek-mt6891")
        self.assertEqual(chopin_plan["vendor_common_repos"], [])
        self.assertEqual(
            chopin_plan["soc_repos"],
            ["PaeoniaOS-Devices/mediatek-mt6891-bsp", "PaeoniaOS-Devices/mediatek-mt6891-kernel"],
        )
        self.assertEqual(
            chopin_plan["device_repos"],
            ["PaeoniaOS-Devices/xiaomi-chopin-overlay", "PaeoniaOS-Devices/xiaomi-chopin-firmware"],
        )
        self.assertEqual(
            [s["ohos_rel_path"] for s in chopin_plan["symlinks"]],
            ["device/soc/mediatek/mt6891", "device/board/xiaomi/chopin", "vendor/xiaomi/chopin"],
        )

        tv_rec = copy.deepcopy(load_recipe(self.ref_yaml))
        tv_rec["device"]["codename"] = "tschick"
        tv_rec["device"]["model"] = "Xiaomi Mi TV Master 77 OLED"
        tv_rec["device"]["form_factor"] = "tv"
        tv_rec["soc"]["family"] = "mediatek-mt5895"
        tv_rec["soc"]["bsp_repo"] = "PaeoniaOS-Devices/mediatek-mt5895-bsp"
        tv_rec["soc"]["bsp_profile"] = "xiaomi/tschick"
        tv_rec["soc"]["device_overlay_repo"] = "PaeoniaOS-Devices/xiaomi-tschick-overlay"
        tv_rec["soc"]["kernel_repo"] = "PaeoniaOS-Devices/mediatek-mt5895-kernel"
        tv_rec["engineering_stage"] = "stage-0"
        tv_rec["gpu"]["fallback_mesa_driver"] = "panvk"
        self.assertEqual(validate_device_recipe(tv_rec), [])

        out_jh = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device", "xiaomi/jinghu", "--layout", "standard",
                "--include-private", "--dry-run", "--shell",
            ],
            cwd=ROOT,
            text=True,
        )
        self.assertIn("xiaomi-xring-o1-bsp.git", out_jh)
        self.assertIn("xiaomi-jinghu-firmware.git", out_jh)
        self.assertNotIn("ln -sfn", out_jh)

        out_yaml = subprocess.check_output(
            [
                sys.executable, "-m", "uniohos_builder", "ws-init",
                "--device-yaml", self.ref_yaml, "--layout", "ohos-symlink",
                "--dry-run", "--json",
            ],
            cwd=ROOT,
            text=True,
        )
        yp = json.loads(out_yaml)
        self.assertEqual(yp["device"], "xiaomi/dijun")
        self.assertEqual(yp["soc_family"], "xiaomi-xring-o1")

        for bad_dev in ("../evil", "xiaomi/../dijun", "/etc/passwd", "a/b/c"):
            r_bad = subprocess.run(
                [sys.executable, "-m", "uniohos_builder", "ws-init", "--device", bad_dev, "--dry-run"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r_bad.returncode, 0, bad_dev)


if __name__ == "__main__":
    unittest.main()
