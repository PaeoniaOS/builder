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
            "compatibility": {"core_min_version": "0.1.0", "builder_min_version": "0.1.0"},
            "engineering_stage": "stage-4",
            "bootloader": {"ab_slots": False},
            "kernel": {"version": "6.18", "branch": "main", "tag": "v0.1.0", "custom_kmods": []},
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
        self.assertEqual(data_arm["proprietary_blobs_bytes"], 0)
        self.assertTrue(data_arm["public_redistribution_allowed"])
        self.assertEqual(data_arm["prebuilt_release_status"], "specification_only_recipes_planned")

        out_x86 = subprocess.check_output(
            [sys.executable, "-m", "uniohos_builder", "open-base-info", "--arch", "x86_64", "--json"],
            cwd=ROOT,
            text=True,
        )
        data_x86 = json.loads(out_x86)
        self.assertIn("RADV", " ".join(data_x86["components"]))
        self.assertNotIn("PanVK", " ".join(data_x86["components"]))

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


if __name__ == "__main__":
    unittest.main()
