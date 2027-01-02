#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""SSOT catalog loading, symlink guard, execute_ws_plan, and external_upstream tests."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from uniohos_builder import catalog_loader, validator, ws, ws_validation, yaml_loader

ROOT = Path(__file__).resolve().parents[1]
REF_YAML = ROOT / "examples" / "dijun-reference.yaml"


def _sample_catalog_with_upstream() -> dict:
    return {
        "schema_version": 1,
        "socs": [
            {
                "id": "demo-soc",
                "vendor": "demo",
                "label": "DEMO",
                "name": "Demo SoC",
                "name_zh": "示例芯片",
                "family": "demo-soc",
                "ws_family": "demo-soc",
                "ohos_soc_name": "soc",
                "team": "PaeoniaOS-Devices/team-demo-soc",
                "bsp_repo": "PaeoniaOS-Devices/demo-soc-bsp",
                "bsp_visibility": "public",
                "kernel_repo": "PaeoniaOS-Devices/demo-soc-kernel",
                "kernel_visibility": "public",
            }
        ],
        "devices": [
            {
                "id": "demo/board",
                "vendor": "demo",
                "codename": "board",
                "model": "Demo Board",
                "model_zh": "示例开发板",
                "form_factor": "sbc",
                "soc": "demo-soc",
                "bsp_repo": "PaeoniaOS-Devices/demo-soc-bsp",
                "bsp_visibility": "public",
                "kernel_repo": "PaeoniaOS-Devices/demo-soc-kernel",
                "kernel_visibility": "public",
                "overlay_repo": "PaeoniaOS-Devices/demo-board-overlay",
                "overlay_visibility": "private",
                "firmware_repo": "PaeoniaOS-Devices/demo-board-firmware",
                "firmware_visibility": "permanent-private",
                "external_upstream": {
                    "org": "community-port",
                    "repo": "demo-board-ohos",
                    "url": "https://github.com/community-port/demo-board-ohos",
                    "ref": "main",
                    "notes": "Community upstream repository",
                },
            }
        ],
    }


class TestCatalogSSOTAndSafety(unittest.TestCase):
    def test_explicit_catalog_and_env_override_and_snapshot_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cat_file = Path(tmpdir) / "devices.json"
            cat_file.write_text(json.dumps(_sample_catalog_with_upstream()), encoding="utf-8")

            # Explicit --catalog loading
            cat, pub, src = catalog_loader.load_ws_catalog(cat_file)
            self.assertTrue(src.startswith("explicit:"))
            self.assertIn("demo/board", cat)
            self.assertIn("demo-soc", pub)
            self.assertEqual(cat["demo/board"]["external_upstream"]["org"], "community-port")

            plan = ws.build_ws_plan(device="demo/board", catalog_path=str(cat_file), dry_run=True)
            self.assertEqual(plan["external_upstream"]["url"], "https://github.com/community-port/demo-board-ohos")

            # Environment variable PAEONIA_DEVICES_CATALOG
            with mock.patch.dict(os.environ, {catalog_loader.ENV_CATALOG_VAR: str(cat_file)}):
                cat_env, _, src_env = catalog_loader.load_ws_catalog()
                self.assertTrue(src_env.startswith("env:"))
                self.assertEqual(list(cat_env.keys()), ["demo/board"])

            # Snapshot fallback when sibling does not exist
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(catalog_loader.ENV_CATALOG_VAR, None)
                with mock.patch.object(catalog_loader, "_default_sibling_catalog", return_value=Path(tmpdir) / "missing.json"):
                    cat_snap, pub_snap, src_snap = catalog_loader.load_ws_catalog()
                    self.assertTrue(src_snap.startswith("snapshot:"))
                    self.assertEqual(len(cat_snap), 15)
                    self.assertIn("xiaomi-xring-o1", pub_snap)

    def test_sibling_discovery_when_devices_repo_present(self) -> None:
        sibling = ROOT.parent / "devices" / "catalog" / "devices.json"
        if not sibling.is_file():
            self.skipTest("sibling PaeoniaOS/devices catalog not present in single-repo checkout")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(catalog_loader.ENV_CATALOG_VAR, None)
            cat, pub, src = catalog_loader.load_ws_catalog()
            self.assertTrue(src.startswith("sibling:"))
            self.assertEqual(len(cat), 15)
            self.assertIn("hisilicon-charlotte", pub)

    def test_rejects_symlink_and_malformed_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            real = tmp / "real.json"
            real.write_text(json.dumps(_sample_catalog_with_upstream()), encoding="utf-8")

            link = tmp / "link.json"
            os.symlink(real, link)
            with self.assertRaises(ValueError):
                catalog_loader.load_ws_catalog(link)

            # Unbounded external path under a symlinked parent dir (e.g. /var -> /private/var) is allowed when target is regular
            real_dir = tmp / "real_dir"
            real_dir.mkdir()
            (real_dir / "devices.json").write_text(json.dumps(_sample_catalog_with_upstream()), encoding="utf-8")
            link_dir = tmp / "link_dir"
            os.symlink(real_dir, link_dir)
            cat_via_link_dir, _, _ = catalog_loader.load_ws_catalog(link_dir / "devices.json")
            self.assertIn("demo/board", cat_via_link_dir)

            # Bounded root check MUST reject any symlink ancestor inside root
            with self.assertRaises(ValueError):
                ws_validation._reject_symlink_path(link_dir / "devices.json", label="bounded", root=tmp)

            # Malformed JSON rejected
            bad = tmp / "bad.json"
            bad.write_text("{broken json", encoding="utf-8")
            with self.assertRaises(ValueError):
                catalog_loader.load_ws_catalog(bad)

            # Broken FK rejected
            bad_fk_data = _sample_catalog_with_upstream()
            bad_fk_data["devices"][0]["soc"] = "unknown-soc"
            bad_fk = tmp / "bad_fk.json"
            bad_fk.write_text(json.dumps(bad_fk_data), encoding="utf-8")
            with self.assertRaises(ValueError):
                catalog_loader.load_ws_catalog(bad_fk)

    def test_execute_ws_plan_with_skipped_private_repos_regression(self) -> None:
        """Regression test for fixed NameError ('lines.append') when skipped_private_repos is non-empty."""
        with tempfile.TemporaryDirectory() as tmpdir:
            ws_dir = Path(tmpdir) / "ws"
            ohos_dir = Path(tmpdir) / "ohos"
            plan = ws.build_ws_plan(
                device="xiaomi/dijun",
                workspace_dir=str(ws_dir),
                ohos_root=str(ohos_dir),
                layout="ohos-symlink",
                include_private=False,
                dry_run=False,
            )
            self.assertGreater(len(plan["skipped_private_repos"]), 0)
            # Pre-create .git markers so execute_ws_plan runs without network and exercises skipped_private + symlink code paths.
            for r in plan["repos"]:
                git_dir = Path(r["abs_path"]) / ".git"
                git_dir.mkdir(parents=True, exist_ok=True)

            actions = ws.execute_ws_plan(plan)
            self.assertTrue(any(a.startswith("SKIP_PRIVATE_REPO ") for a in actions))
            self.assertTrue(any(a.startswith("SYMLINKED ") for a in actions))
            self.assertTrue((ohos_dir / "device" / "soc" / "xiaomi" / "xring-o1").is_symlink())

    def test_external_upstream_schema_and_validator(self) -> None:
        base = yaml_loader.load_recipe(str(REF_YAML))

        good = copy.deepcopy(base)
        good["soc"]["external_upstream"] = {
            "org": "community-port",
            "repo": "xring-o1-mirror",
            "url": "https://github.com/community-port/xring-o1-mirror",
            "ref": "main",
            "notes": "Community upstream",
        }
        self.assertEqual(validator.validate_device_recipe(good), [])

        bad_cases = [
            {"org": "ext", "repo": "r", "url": "http://github.com/ext/r"},
            {"org": "ext", "repo": "r", "url": "https://github.com/ext/r\nmalicious"},
            {"org": "ext", "repo": "r", "url": "https://github.com/ExampleOrg/demo-firmware.git/"},
            {"org": "ext", "repo": "r", "url": "https://github.com/ExampleOrg/demo-overlay.git"},
            {"org": "ext", "repo": "r", "url": "https://github.com/ExampleOrg/demo-private/"},
            {"org": "ext", "repo": "r", "url": "https://github.com/ExampleOrg/demo-dev.git/"},
            {"org": "ext", "repo": "r", "url": "https://github.com/ExampleOrg/qualcomm-common.git/"},
            {"org": "ext", "repo": "r", "url": "https://github.com/ExampleOrg/demo%2dfirmware/"},
            {"org": "ext", "repo": "demo-firmware", "url": "https://github.com/ext/public-repo"},
            {"org": "ext", "repo": "r", "url": "https://github.com/ext/r", "ref": "-flag"},
            {"org": "ext", "repo": "r", "url": "https://github.com/ext/r", "notes": "bad \u00b7 middot"},
            {"org": "ext", "repo": "r", "url": "https://github.com/ext/r", "notes": "bad\x07ctrl"},
        ]
        for bad_ext in bad_cases:
            rec = copy.deepcopy(base)
            rec["soc"]["external_upstream"] = bad_ext
            errs = validator.validate_device_recipe(rec)
            self.assertTrue(errs, f"Expected validation error for {bad_ext!r}")

    def test_device_yaml_symlink_and_external_upstream_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            base_yaml = REF_YAML.read_text(encoding="utf-8")
            real_yaml = tmp / "device.yaml"
            real_yaml.write_text(base_yaml, encoding="utf-8")

            # Direct symlink --device-yaml rejected
            sym_yaml = tmp / "link.yaml"
            os.symlink(real_yaml, sym_yaml)
            with self.assertRaises(ValueError):
                catalog_loader.resolve_spec_from_yaml(str(sym_yaml), "PaeoniaOS-Devices", frozenset({"xiaomi-xring-o1"}))

            # Regular YAML under symlinked external ancestor dir allowed (P2-6 /var -> /private/var)
            real_dir = tmp / "real_dir"
            real_dir.mkdir()
            (real_dir / "device.yaml").write_text(base_yaml, encoding="utf-8")
            sym_dir = tmp / "sym_dir"
            os.symlink(real_dir, sym_dir)
            ok_spec = catalog_loader.resolve_spec_from_yaml(
                str(sym_dir / "device.yaml"), "PaeoniaOS-Devices", frozenset({"xiaomi-xring-o1"})
            )
            self.assertEqual(ok_spec["device_key"], "xiaomi/dijun")

            # Non-dict and malicious external_upstream in device.yaml MUST raise ValueError
            bad_snippets = [
                '  external_upstream: "not-a-dict"\n',
                "  external_upstream:\n    - list-item\n",
                "  external_upstream:\n    org: ExampleOrg\n    repo: demo\n    url: https://github.com/ExampleOrg/demo-firmware.git/\n",
                "  external_upstream:\n    org: ExampleOrg\n    repo: demo\n    url: https://github.com/ExampleOrg/qualcomm-common.git/\n",
                "  external_upstream:\n    org: ExampleOrg\n    repo: demo\n    url: http://github.com/ExampleOrg/demo\n",
            ]
            for idx, snippet in enumerate(bad_snippets):
                mutated = base_yaml.replace("  kernel_repo:", snippet + "  kernel_repo:", 1)
                self.assertNotEqual(mutated, base_yaml)
                bad_yaml = tmp / f"bad_ext_{idx}.yaml"
                bad_yaml.write_text(mutated, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"Expected rejection for snippet {idx}"):
                    catalog_loader.resolve_spec_from_yaml(str(bad_yaml), "PaeoniaOS-Devices", frozenset({"xiaomi-xring-o1"}))

    def test_lazy_ws_import_survives_broken_catalog_env(self) -> None:
        env = dict(os.environ)
        env[catalog_loader.ENV_CATALOG_VAR] = "/nonexistent/paeonia-broken-catalog.json"

        proc_import = subprocess.run(
            [sys.executable, "-O", "-B", "-c", "import uniohos_builder.ws; print('IMPORT_OK')"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_import.returncode, 0, proc_import.stderr)
        self.assertIn("IMPORT_OK", proc_import.stdout)

        proc_help = subprocess.run(
            [sys.executable, "-O", "-B", "-m", "uniohos_builder", "ws-init", "--help"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_help.returncode, 0, proc_help.stderr)
        self.assertIn("--catalog", proc_help.stdout)

        # Compatibility lazy attributes resolve when catalog is valid; unknown attr raises AttributeError
        self.assertIn("xiaomi/dijun", ws.DEVICE_CATALOG)
        self.assertIn("xiaomi-xring-o1", ws.PUBLIC_SOC_FAMILIES)
        with self.assertRaises(AttributeError):
            getattr(ws, "NO_SUCH_COMPAT_ATTR")

    def test_help_text_cleaned_and_pep420_no_init(self) -> None:
        self.assertFalse((ROOT / "uniohos_builder" / "__init__.py").exists())
        proc = subprocess.run(
            [sys.executable, "-O", "-B", "-m", "uniohos_builder", "ws-init", "--help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("9-soc_family", proc.stdout)
        self.assertNotIn("13-device", proc.stdout)
        self.assertIn("--catalog", proc.stdout)


if __name__ == "__main__":
    unittest.main()
