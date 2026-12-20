#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for paeonia-builder (compat alias: uniohos-builder)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from .validator import default_schema_path, validate_device_recipe
from .yaml_loader import load_recipe


def build_track_a_spec(arch: str = "arm64") -> dict[str, Any]:
    if arch == "x86_64":
        stage2 = "Stage 2 (Graphical Bring-up via Mesa RADV/ANV/Iris/llvmpipe)"
        mesa_comp = "Open-source Mesa 3D Vulkan/GLES (RADV / ANV / Iris / llvmpipe)"
    else:
        stage2 = "Stage 2 (Graphical Bring-up via Mesa PanVK/Turnip)"
        mesa_comp = "Open-source Mesa 3D Vulkan/GLES (PanVK for Arm Mali/Immortalis, Turnip for Qualcomm Adreno, llvmpipe fallback)"
    return {
        "approach": "Approach A (Pure Open-Source OpenHarmony Base)",
        "artifact_name": f"uniohos-open-base-{arch}.erofs",
        "license": "Apache-2.0",
        "upstream_baseline": "OpenHarmony 5.1 / 6.0 Standard System",
        "prebuilt_release_status": "specification_only_recipes_planned",
        "proprietary_blobs_bytes": 0,
        "public_redistribution_allowed": True,
        "supported_stages": ["Stage 1 (Minimal Boot)", stage2],
        "components": [
            "OpenHarmony Musl libc, init, samgr, hilog, hdf_devmgr, hdc",
            "PaeoniaOS/core early-bringup + generic DRM/KMS composer_vdi & buffer_vdi",
            mesa_comp,
            "Critical modem/calibration partition ro,norecovery protection",
        ],
    }


def build_byof_plan(recipe: dict[str, Any], dry_run: bool = True) -> dict[str, Any]:
    dev = recipe["device"]
    soc = recipe["soc"]
    kern = recipe["kernel"]
    gpu = recipe["gpu"]
    byof = recipe["byof_inputs"]
    safety = recipe["safety"]
    boot = recipe["bootloader"]
    pwr = recipe["power"]
    profile = soc.get("bsp_profile", dev["codename"])
    overlay_repo = soc.get("device_overlay_repo", "")
    overlay_desc = f" + overlay {overlay_repo}" if overlay_repo else f" (profile={profile})"
    model_label = dev["model"] if dev["model"].lower().startswith(dev["vendor"].lower()) else f"{dev['vendor']} {dev['model']}"
    target_slot = boot.get("target_slot") if boot.get("ab_slots") else None
    slot_desc = f"slot _{target_slot}" if target_slot else "non-A/B target partition layout"
    bypass_pct = pwr.get("charge_bypass_percent")
    bypass_note = f" (charge bypass={bypass_pct}%)" if bypass_pct is not None else ""
    return {
        "mode": "dry_run" if dry_run else "plan_only",
        "approach": "Approach B (Zero-Blob Local BYOF Synthesis)",
        "remote_blob_downloads": 0,
        "device": f"{model_label} ({dev['codename']})",
        "soc_family": soc["family"],
        "bsp_profile": profile,
        "device_overlay_repo": overlay_repo or None,
        "engineering_stage": recipe["engineering_stage"],
        "target_slot": target_slot,
        "steps": [
            {
                "step": 1,
                "name": "verify_local_byof_inputs",
                "action": "Verify local read-only dumps extracted from user-owned unlocked device",
                "required_local_partitions": byof["local_partitions"],
                "untouched_bootchain": safety.get("untouched_bootchain_partitions", []),
            },
            {
                "step": 2,
                "name": "verify_gki_kernel_and_dtbo",
                "action": f"Validate {soc['kernel_repo']} ({kern['branch']} @ {kern['tag']}, dtbo={kern.get('dtbo_target', 'default')}) ABI CRC drift == 0 and custom out-of-tree .ko modules",
                "custom_kmods": kern["custom_kmods"],
            },
            {
                "step": 3,
                "name": "compile_core_and_bsp",
                "action": f"Build PaeoniaOS/core + {soc['bsp_repo']}{overlay_desc} ({gpu['primary_engine']} + fallback {gpu['fallback_mesa_driver']})",
                "sidecar_services": recipe["sidecar"]["services"],
            },
            {
                "step": 4,
                "name": "pack_erofs_and_selinux",
                "action": "Synthesize local read-only EROFS (unified 16-worker profile, 64 KiB cluster, hot code >= 64 KiB uncompressed) via fs-tools + SELinux Enforcing=1 policy (Day-0 or two-stage, neverallow == 0)",
                "ufs_readonly_guards": safety.get("ufs_readonly_partitions", []),
            },
            {
                "step": 5,
                "name": "emit_non_destructive_slot_plan",
                "action": f"Emit local test manifest targeting {slot_desc}{bypass_note}",
            },
        ],
    }


def cmd_validate_device(args: argparse.Namespace) -> int:
    recipe = load_recipe(args.device_yaml)
    errors = validate_device_recipe(recipe, args.schema)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    dev = recipe["device"]
    model_label = dev["model"] if dev["model"].lower().startswith(dev["vendor"].lower()) else f"{dev['vendor']} {dev['model']}"
    out = {
        "status": "PASS",
        "codename": dev["codename"],
        "model": model_label,
        "stage": recipe["engineering_stage"],
        "zero_remote_blobs": recipe["byof_inputs"]["zero_remote_blobs"],
    }
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(
            f"VALIDATE_DEVICE=PASS codename={out['codename']} "
            f"stage={out['stage']} zero_remote_blobs={out['zero_remote_blobs']}"
        )
    return 0


def cmd_track_a_info(args: argparse.Namespace) -> int:
    spec = build_track_a_spec(args.arch)
    if args.json:
        print(json.dumps(spec, ensure_ascii=False, indent=2))
    else:
        print(f"Approach: {spec['approach']}")
        print(f"Artifact: {spec['artifact_name']} ({spec['license']})")
        print(f"Proprietary Blobs Hosted: {spec['proprietary_blobs_bytes']} bytes")
        for item in spec["components"]:
            print(f"  - {item}")
    return 0


def cmd_byof_plan(args: argparse.Namespace) -> int:
    recipe = load_recipe(args.device)
    errors = validate_device_recipe(recipe, args.schema)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    plan = build_byof_plan(recipe, dry_run=bool(args.dry_run))
    if args.json:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
    else:
        print(f'BYOF_PLAN=READY mode={plan["mode"]} device="{plan["device"]}"')
        print(f"Remote Blob Downloads: {plan['remote_blob_downloads']}")
        for st in plan["steps"]:
            print(f"  [Step {st['step']}] {st['name']}: {st['action']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="paeonia-builder",
        description="HarmonyOS/OpenHarmony Porting Manifest & Local BYOF Synthesis CLI (PaeoniaOS)",
    )
    sub = ap.add_subparsers(dest="subcommand", required=True)

    p_val = sub.add_parser("validate-device", help="Validate a declarative device.yaml recipe")
    p_val.add_argument("device_yaml", help="Path to device.yaml")
    p_val.add_argument("--schema", default=default_schema_path(), help="Path to device.schema.json")
    p_val.add_argument("--json", action="store_true", help="Emit JSON output")
    p_val.set_defaults(func=cmd_validate_device)

    p_ta = sub.add_parser("open-base-info", help="Display Approach A Pure Open-Source OpenHarmony Base spec")
    p_ta.add_argument("--arch", default="arm64", choices=["arm64", "x86_64"])
    p_ta.add_argument("--json", action="store_true", help="Emit JSON output")
    p_ta.set_defaults(func=cmd_track_a_info)

    p_byof = sub.add_parser("byof-plan", help="Generate dry-run Approach B local BYOF synthesis plan")
    p_byof.add_argument("--device", required=True, help="Path to device.yaml")
    p_byof.add_argument("--schema", default=default_schema_path(), help="Path to device.schema.json")
    p_byof.add_argument("--dry-run", action="store_true", default=True, help="Pure offline dry-run (default)")
    p_byof.add_argument("--json", action="store_true", help="Emit JSON output")
    p_byof.set_defaults(func=cmd_byof_plan)

    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
