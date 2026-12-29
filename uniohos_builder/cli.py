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
from .ws import register_ws_subcommand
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
        "top_layer": "ohos-oss",
        "artifact_name": f"paeonia-ohos-open-base-{arch}.erofs",
        "legacy_artifact_name_compat": f"uniohos-open-base-{arch}.erofs",
        "license": "Apache-2.0",
        "upstream_baseline": "OpenHarmony 5.1 / 6.0 Standard System",
        "prebuilt_release_status": "specification_only_recipes_planned",
        "planner_only": True,
        "executes_build": False,
        "proprietary_blobs_bytes": 0,
        "proprietary_donor_required": False,
        "public_redistribution_allowed": True,
        "supported_stages": ["Stage 1 (Minimal Boot)", stage2],
        "components": [
            "OpenHarmony Musl libc, init, samgr, hilog, hdf_devmgr, hdc",
            "PaeoniaOS/core early-bringup + generic DRM/KMS composer_vdi & buffer_vdi",
            mesa_comp,
            "Critical modem/calibration partition ro,norecovery protection",
        ],
    }


def build_ohos_plan(
    recipe: dict[str, Any] | None = None,
    arch: str = "arm64",
    dry_run: bool = True,
) -> dict[str, Any]:
    eff_arch = arch
    container_backend = "none"
    device_label = f"generic-{arch}"
    bsp_repo = "PaeoniaOS-Devices/<vendor>-<soc>-bsp"
    kernel_repo = "PaeoniaOS-Devices/<vendor>-<soc>-kernel"
    if recipe is not None:
        dev = recipe["device"]
        soc = recipe["soc"]
        eff_arch = dev.get("arch", arch)
        model_label = dev["model"] if dev["model"].lower().startswith(dev["vendor"].lower()) else f"{dev['vendor']} {dev['model']}"
        device_label = f"{model_label} ({dev['codename']})"
        bsp_repo = soc["bsp_repo"]
        kernel_repo = soc["kernel_repo"]
        container_backend = recipe.get("container_backend", "none")

    mesa_stack = "Mesa RADV / ANV / Iris / llvmpipe" if eff_arch == "x86_64" else "Mesa PanVK / Turnip / llvmpipe"
    return {
        "mode": "dry_run" if dry_run else "plan_only",
        "planner_only": True,
        "executes_build": False,
        "approach": "Approach A (Pure Open-Source OpenHarmony Top Layer)",
        "top_layer": "ohos-oss",
        "southbound_layer": "southbound-oss",
        "arch": eff_arch,
        "artifact_name": f"paeonia-ohos-open-base-{eff_arch}.erofs",
        "legacy_artifact_name_compat": f"uniohos-open-base-{eff_arch}.erofs",
        "device": device_label,
        "container_backend": container_backend,
        "proprietary_donor_blobs": 0,
        "zero_proprietary_donor_assertion": True,
        "steps": [
            {
                "step": 1,
                "name": "assemble_southbound_oss",
                "action": f"Assemble shared southbound-oss layer from PaeoniaOS/core + {bsp_repo} + {kernel_repo} (early-bringup, DRM/KMS VDI, recovery core, gki-sdk)",
                "layer": "southbound-oss",
            },
            {
                "step": 2,
                "name": "verify_hdi_vdi_contracts",
                "action": "Verify HDI/VDI ABI boundaries, fstab ro,norecovery guards, two-stage init switch_root, and SELinux Enforcing=1 (neverallow == 0)",
                "contracts": ["HDI/VDI", "fstab", "init", "SELinux"],
            },
            {
                "step": 3,
                "name": "build_pure_ohos_top_layer",
                "action": f"Stage upstream OpenHarmony 5.1/6.0 Musl userland (init, samgr, hilog, hdf_devmgr, hdc) with {mesa_stack} and container_backend={container_backend}",
                "proprietary_blobs_bytes": 0,
            },
            {
                "step": 4,
                "name": "assert_zero_proprietary_donor",
                "action": "Assert 0 closed-source donor partitions, 0 vendor sidecar services, 0 haucet dependency, and 0 bundled copyleft-v3 binaries",
                "zero_proprietary_donor_assertion": True,
            },
            {
                "step": 5,
                "name": "emit_open_base_artifact_plan",
                "action": f"Emit reproducible unified 16-worker EROFS target plan for paeonia-ohos-open-base-{eff_arch}.erofs (compat alias: uniohos-open-base-{eff_arch}.erofs)",
            },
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
    top_layer = recipe.get("top_layer", "hmos-donor")
    system_patch_mode = recipe.get("system_patch_mode", "hybrid")
    unpacker = recipe.get("unpacker", "native")
    container_backend = recipe.get("container_backend", "none")
    req_subcmds = recipe.get("unpacker_subcommands", ["online", "unpack", "partition-info"])
    profile = soc.get("bsp_profile", dev["codename"])
    overlay_repo = soc.get("device_overlay_repo", "")
    overlay_desc = f" + overlay {overlay_repo}" if overlay_repo else f" (profile={profile})"
    model_label = dev["model"] if dev["model"].lower().startswith(dev["vendor"].lower()) else f"{dev['vendor']} {dev['model']}"
    target_slot = boot.get("target_slot") if boot.get("ab_slots") else None
    slot_desc = f"slot _{target_slot}" if target_slot else "non-A/B target partition layout"
    bypass_pct = pwr.get("charge_bypass_percent")
    bypass_note = f" (charge bypass={bypass_pct}%)" if bypass_pct is not None else ""

    if unpacker == "haucet-readonly":
        step1: dict[str, Any] = {
            "step": 1,
            "name": "verify_local_byof_inputs",
            "action": (
                "Invoke user-installed external read-only haucet CLI as a separate subprocess "
                "(e.g. `haucet unpack <local_firmware_pkg> --out <local_work_dir>`) to inspect/unpack "
                "user-owned unlocked-device partitions; zero copyleft-v3 binaries bundled or redistributed"
            ),
            "unpacker": "haucet-readonly",
            "unpacker_mode": "external_user_installed_readonly_subprocess",
            "external_cli_invocation": "haucet unpack <local_firmware_pkg> --out <local_work_dir>",
            "requested_subcommands": req_subcmds,
            "allowed_readonly_subcommands": ["entropy", "oeminfo", "online", "partition-info", "unpack"],
            "rejected_subcommands": ["erofs repack", "fastboot"],
            "bundled_gpl3_binaries": 0,
            "upstream_credit": "ljlVink/haucet (GPL-3.0-only, https://github.com/ljlVink/haucet)",
            "required_local_partitions": byof["local_partitions"],
            "untouched_bootchain": safety.get("untouched_bootchain_partitions", []),
        }
    else:
        step1 = {
            "step": 1,
            "name": "verify_local_byof_inputs",
            "action": "Verify local read-only dumps extracted via native tooling from user-owned unlocked device",
            "unpacker": "native",
            "bundled_gpl3_binaries": 0,
            "required_local_partitions": byof["local_partitions"],
            "untouched_bootchain": safety.get("untouched_bootchain_partitions", []),
        }

    if system_patch_mode == "bind-mount":
        step4_action = (
            "Light-invasive bind-mount mode: attach runtime overlays via MS_BIND without repacking system.img; "
            "apply SELinux Enforcing=1 incremental policy (Day-0 or two-stage, neverallow == 0)"
        )
        step4_repack: bool | str = False
        step4_strategy = "bind-mount-preferred"
    elif system_patch_mode == "repack":
        step4_action = (
            "Hybrid EROFS repack fallback: synthesize local read-only EROFS (unified 16-worker profile, "
            "64 KiB cluster, hot code >= 64 KiB uncompressed) via fs-tools + SELinux Enforcing=1 policy "
            "(Day-0 or two-stage, neverallow == 0)"
        )
        step4_repack = True
        step4_strategy = "erofs-16w-repack-fallback"
    else:
        step4_action = (
            "Hybrid strategy: prefer MS_BIND bind-mount without repacking system.img for runtime overlays; "
            "fall back to unified 16-worker EROFS repack (64 KiB cluster, hot code >= 64 KiB uncompressed) "
            "via fs-tools only when static image layout changes require it + SELinux Enforcing=1 (neverallow == 0)"
        )
        step4_repack = "fallback_only"
        step4_strategy = "bind-mount-first-erofs-16w-fallback"

    return {
        "mode": "dry_run" if dry_run else "plan_only",
        "planner_only": True,
        "executes_build": False,
        "approach": "Approach B (Zero-Blob Local BYOF Synthesis)",
        "top_layer": top_layer,
        "system_patch_mode": system_patch_mode,
        "unpacker": unpacker,
        "container_backend": container_backend,
        "bundled_gpl3_binaries": 0,
        "remote_blob_downloads": 0,
        "device": f"{model_label} ({dev['codename']})",
        "soc_family": soc["family"],
        "bsp_profile": profile,
        "device_overlay_repo": overlay_repo or None,
        "engineering_stage": recipe["engineering_stage"],
        "target_slot": target_slot,
        "steps": [
            step1,
            {
                "step": 2,
                "name": "verify_gki_kernel_and_dtbo",
                "action": f"Validate {soc['kernel_repo']} ({kern['branch']} @ {kern['tag']}, dtbo={kern.get('dtbo_target', 'default')}) ABI CRC drift == 0 and custom out-of-tree .ko modules",
                "custom_kmods": kern["custom_kmods"],
            },
            {
                "step": 3,
                "name": "compile_core_and_bsp",
                "action": f"Build PaeoniaOS/core + {soc['bsp_repo']}{overlay_desc} ({gpu['primary_engine']} + fallback {gpu['fallback_mesa_driver']}, container_backend={container_backend})",
                "sidecar_services": recipe["sidecar"]["services"],
            },
            {
                "step": 4,
                "name": "pack_erofs_and_selinux",
                "action": step4_action,
                "system_patch_mode": system_patch_mode,
                "system_patch_strategy": step4_strategy,
                "system_img_repack": step4_repack,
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
        print(f"Artifact: {spec['artifact_name']} (compat: {spec['legacy_artifact_name_compat']}, {spec['license']})")
        print(f"Proprietary Blobs Hosted: {spec['proprietary_blobs_bytes']} bytes")
        for item in spec["components"]:
            print(f"  - {item}")
    return 0


def cmd_ohos_plan(args: argparse.Namespace) -> int:
    recipe: dict[str, Any] | None = None
    if args.device:
        recipe = load_recipe(args.device)
        if recipe.get("top_layer") not in (None, "ohos-oss"):
            print(
                f"FAIL: $.top_layer: ohos-plan requires top_layer=='ohos-oss' (got {recipe.get('top_layer')!r})",
                file=sys.stderr,
            )
            return 1
        eff_recipe = dict(recipe)
        eff_recipe["top_layer"] = "ohos-oss"
        errors = validate_device_recipe(eff_recipe, args.schema)
        if errors:
            for err in errors:
                print(f"FAIL: {err}", file=sys.stderr)
            return 1
        recipe = eff_recipe
    plan = build_ohos_plan(recipe=recipe, arch=args.arch, dry_run=bool(args.dry_run))
    if args.json:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
    else:
        print(f'OHOS_PLAN=READY mode={plan["mode"]} planner_only=true top_layer={plan["top_layer"]} artifact={plan["artifact_name"]}')
        print("Note: offline declarative validator & step planner only (does not compile or pack images).")
        print(f"Zero Proprietary Donor Assertion: {plan['zero_proprietary_donor_assertion']} (blobs={plan['proprietary_donor_blobs']})")
        for st in plan["steps"]:
            print(f"  [Step {st['step']}] {st['name']}: {st['action']}")
    return 0


def cmd_byof_plan(args: argparse.Namespace) -> int:
    recipe = load_recipe(args.device)
    if recipe.get("top_layer") == "ohos-oss":
        print(
            "FAIL: $.top_layer: byof-plan is for local BYOF donor synthesis ('hmos-donor'); "
            "top_layer=='ohos-oss' recipes must use 'ohos-plan' instead",
            file=sys.stderr,
        )
        return 1
    errors = validate_device_recipe(recipe, args.schema)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    plan = build_byof_plan(recipe, dry_run=bool(args.dry_run))
    if args.json:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
    else:
        print(f'BYOF_PLAN=READY mode={plan["mode"]} planner_only=true device="{plan["device"]}" patch_mode={plan["system_patch_mode"]} unpacker={plan["unpacker"]}')
        print("Note: offline declarative validator & step planner only (does not compile or pack images).")
        print(f"Remote Blob Downloads: {plan['remote_blob_downloads']} | Bundled External Unpacker Binaries: {plan['bundled_gpl3_binaries']}")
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

    p_oh = sub.add_parser("ohos-plan", help="Offline declarative validator & step planner for OpenHarmony top-layer (does not compile or pack images)")
    p_oh.add_argument("--device", default=None, help="Optional ohos-oss device.yaml recipe")
    p_oh.add_argument("--arch", default="arm64", choices=["arm64", "x86_64"])
    p_oh.add_argument("--schema", default=default_schema_path(), help="Path to device.schema.json")
    p_oh.add_argument("--dry-run", action="store_true", default=True, help="Pure offline dry-run planner (default)")
    p_oh.add_argument("--json", action="store_true", help="Emit JSON output")
    p_oh.set_defaults(func=cmd_ohos_plan)

    p_byof = sub.add_parser("byof-plan", help="Offline declarative validator & step planner for local BYOF synthesis (does not compile or pack images)")
    p_byof.add_argument("--device", required=True, help="Path to device.yaml")
    p_byof.add_argument("--schema", default=default_schema_path(), help="Path to device.schema.json")
    p_byof.add_argument("--dry-run", action="store_true", default=True, help="Pure offline dry-run planner (default)")
    p_byof.add_argument("--json", action="store_true", help="Emit JSON output")
    p_byof.set_defaults(func=cmd_byof_plan)

    register_ws_subcommand(sub)

    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
