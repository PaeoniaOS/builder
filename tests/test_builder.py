#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for uniohos-builder CLI, YAML parser, and safety invariants."""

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

    def test_validate_reference_stage4_device(self) -> None:
        recipe = load_recipe(self.ref_yaml)
        errors = validate_device_recipe(recipe)
        self.assertEqual(errors, [])
        self.assertEqual(builder_main(["validate-device", self.ref_yaml]), 0)

    def test_supports_optional_sibling_device_overlay_repo(self) -> None:
        recipe = copy.deepcopy(load_recipe(self.ref_yaml))
        recipe["device"]["codename"] = "xring_tablet_sample"
        recipe["device"]["form_factor"] = "tablet"
        recipe["soc"]["bsp_profile"] = "xiaomi/xring_tablet_sample"
        recipe["soc"]["device_overlay_repo"] = "UniOHOS-Devices/xiaomi-xring-tablet-overlay"
        self.assertEqual(validate_device_recipe(recipe), [])

    def test_rejects_remote_blobs_or_neverallow(self) -> None:
        recipe = copy.deepcopy(load_recipe(self.ref_yaml))
        recipe["byof_inputs"]["zero_remote_blobs"] = False
        recipe["selinux"]["zero_neverallow"] = False
        errors = validate_device_recipe(recipe)
        self.assertGreaterEqual(len(errors), 2)

    def test_open_base_info_zero_blobs(self) -> None:
        out = subprocess.check_output(
            [sys.executable, "-m", "uniohos_builder", "open-base-info", "--json"],
            cwd=ROOT,
            text=True,
        )
        data = json.loads(out)
        self.assertEqual(data["proprietary_blobs_bytes"], 0)
        self.assertTrue(data["public_redistribution_allowed"])

    def test_byof_plan_dry_run(self) -> None:
        out = subprocess.check_output(
            [sys.executable, "-m", "uniohos_builder", "byof-plan", "--device", self.ref_yaml, "--json"],
            cwd=ROOT,
            text=True,
        )
        plan = json.loads(out)
        self.assertEqual(plan["remote_blob_downloads"], 0)
        self.assertEqual(len(plan["steps"]), 5)


if __name__ == "__main__":
    unittest.main()
