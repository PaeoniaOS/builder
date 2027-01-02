#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Zero-dependency 2+2 multi-repo workspace checkout & OHOS symlink planner (compat alias).

Multi-repo workspace initialization is consolidated into the flagship portal repo
`PaeoniaOS/PaeoniaOS` (`./paeonia`); `paeonia-ws` / `ws-init` remains a compatibility alias.
Defaults strictly to public repositories only; pass `--include-private` to include private repos.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .catalog_loader import (
    get_device_catalog,
    get_public_soc_families,
    load_ws_catalog,
    resolve_spec_from_catalog as _resolve_spec_from_catalog,
    resolve_spec_from_yaml as _resolve_spec_from_yaml,
)
from .ws_executor import execute_ws_plan, render_shell_plan
from .ws_validation import (
    _ensure_within_root,
    _format_remote_url,
    _validate_branch,
    _validate_ident,
    _validate_rel_path,
    _validate_remote_base,
    _validate_repo_name,
    _validate_repo_slug,
)

BASE_REPO_NAMES: tuple[str, ...] = (
    "core",
    "builder",
    "gki-sdk",
    "ohos-kernel-drivers",
    "mesa-ohos",
)

def __getattr__(name: str) -> Any:
    """Lazily expose compatibility catalog views without failing at import time."""
    if name == "DEVICE_CATALOG":
        return get_device_catalog()
    if name == "PUBLIC_SOC_FAMILIES":
        return get_public_soc_families()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _plan_symlinks(
    layout: str,
    spec: dict[str, Any],
    ws_root: Path,
    ohos_path: Path,
    bsp_rec: dict[str, Any] | None,
    ovl_rec: dict[str, Any] | None,
    fw_rec: dict[str, Any] | None,
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    symlinks: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    if layout != "ohos-symlink":
        return symlinks, skipped
    link_specs = (
        ("device-soc", f"device/soc/{spec['soc_vendor']}/{spec['soc_name']}", bsp_rec, f"{spec['soc_bsp'][0]}/{spec['soc_bsp'][1]}"),
        ("device-board", f"device/board/{spec['vendor']}/{spec['codename']}", ovl_rec, f"{spec['device_overlay'][0]}/{spec['device_overlay'][1]}"),
        ("vendor", f"vendor/{spec['vendor']}/{spec['codename']}", fw_rec, f"{spec['device_firmware'][0]}/{spec['device_firmware'][1]}"),
    )
    for role, rel_link, rec_opt, fallback_slug in link_specs:
        if rec_opt is None:
            skipped.append({
                "role": role,
                "ohos_rel_path": rel_link,
                "source_repo": fallback_slug,
                "reason": "source_repo_skipped_private",
            })
            continue
        safe_link = _validate_rel_path(rel_link, f"symlink({role})")
        link_abs = ohos_path / Path(*safe_link.split("/"))
        _ensure_within_root(ohos_path, link_abs, f"symlink destination {safe_link}")
        _ensure_within_root(ws_root, Path(rec_opt["abs_path"]), f"symlink target {rec_opt['slug']}")
        symlinks.append({
            "role": role,
            "ohos_rel_path": safe_link,
            "link_path": str(link_abs),
            "target_path": rec_opt["abs_path"],
            "source_repo": rec_opt["slug"],
        })
    return symlinks, skipped


def build_ws_plan(
    *,
    device: str | None = None,
    device_yaml: str | None = None,
    workspace_dir: str = "./paeonia-ws",
    ohos_root: str | None = None,
    layout: str = "standard",
    org: str = "PaeoniaOS",
    devices_org: str = "PaeoniaOS-Devices",
    remote_base: str = "https://github.com",
    branch: str | None = None,
    include_private: bool = False,
    dry_run: bool = True,
    catalog_path: str | None = None,
) -> dict[str, Any]:
    if bool(device) == bool(device_yaml):
        raise ValueError("Specify exactly one of --device or --device-yaml")
    if layout not in ("standard", "ohos-symlink"):
        raise ValueError(f"Unsupported layout: {layout!r}")
    org = _validate_ident(org, "org")
    devices_org = _validate_ident(devices_org, "devices_org")
    rb = _validate_remote_base(remote_base)
    norm_branch = _validate_branch(branch, "branch") if branch is not None else None
    ws_root = Path(os.path.abspath(workspace_dir))
    ohos_path = Path(os.path.abspath(ohos_root)) if ohos_root else ws_root / "ohos"

    catalog, public_families, cat_src = load_ws_catalog(catalog_path)
    if device is not None:
        spec = _resolve_spec_from_catalog(device, devices_org, catalog, public_families, cat_src)
    elif device_yaml is not None:
        spec = _resolve_spec_from_yaml(device_yaml, devices_org, public_families)
    else:
        raise ValueError("Specify exactly one of --device or --device-yaml")

    repos: list[dict[str, Any]] = []
    skipped_private: list[dict[str, str]] = []

    def add_repo(tier: str, r_org: str, r_name: str, rel_dest: str, *, is_public: bool) -> dict[str, Any] | None:
        safe_org = _validate_ident(r_org, "repo_org")
        safe_name = _validate_repo_name(r_name, f"repo_name({r_org}/{r_name})")
        safe_slug = _validate_repo_name(f"{safe_org}/{safe_name}", "repo_slug")
        if not is_public and not include_private:
            skipped_private.append({
                "tier": tier,
                "slug": safe_slug,
                "visibility": "private",
                "reason": "private_or_uncreated_repo_pass_include_private",
            })
            return None
        safe_rel = _validate_rel_path(rel_dest, f"repo_dest({safe_slug})")
        dest_abs = ws_root / Path(*safe_rel.split("/"))
        _ensure_within_root(ws_root, dest_abs, f"clone destination {safe_rel}")
        rec: dict[str, Any] = {
            "tier": tier,
            "visibility": "public" if is_public else "private",
            "slug": safe_slug,
            "org": safe_org,
            "repo": safe_name,
            "remote_url": _format_remote_url(rb, safe_org, safe_name),
            "rel_path": safe_rel,
            "abs_path": str(dest_abs),
        }
        if norm_branch is not None:
            rec["branch"] = norm_branch
        repos.append(rec)
        return rec

    for name in BASE_REPO_NAMES:
        add_repo("platform-base", org, name, f"platform/{name}", is_public=True)
    if spec["vendor_common"] is not None:
        add_repo("vendor-common", spec["vendor_common"][0], spec["vendor_common"][1], f"devices/{spec['vendor_common'][1]}", is_public=False)

    bsp_rec = add_repo("soc-bsp", spec["soc_bsp"][0], spec["soc_bsp"][1], f"devices/{spec['soc_bsp'][1]}", is_public=spec["soc_bsp_public"])
    add_repo("soc-kernel", spec["soc_kernel"][0], spec["soc_kernel"][1], f"devices/{spec['soc_kernel'][1]}", is_public=spec["soc_kernel_public"])
    ovl_rec = add_repo("device-overlay", spec["device_overlay"][0], spec["device_overlay"][1], f"devices/{spec['device_overlay'][1]}", is_public=False)
    fw_rec = add_repo("device-firmware", spec["device_firmware"][0], spec["device_firmware"][1], f"devices/{spec['device_firmware'][1]}", is_public=False)
    symlinks, skipped_symlinks = _plan_symlinks(layout, spec, ws_root, ohos_path, bsp_rec, ovl_rec, fw_rec)

    plan: dict[str, Any] = {
        "schema": "paeonia-ws-plan/v1",
        "mode": "dry_run" if dry_run else "execute",
        "primary_entrypoint": "PaeoniaOS/PaeoniaOS ./paeonia",
        "compat_alias": True,
        "include_private": bool(include_private),
        "layout": layout,
        "source": spec["source"],
        "device": spec["device_key"],
        "model": spec["model"],
        "model_zh": spec["model_zh"],
        "soc_family": spec["soc_family"],
        "workspace_dir": str(ws_root),
        "ohos_root": str(ohos_path) if layout == "ohos-symlink" else None,
        "base_repos": [r["slug"] for r in repos if r["tier"] == "platform-base"],
        "vendor_common_repos": [r["slug"] for r in repos if r["tier"] == "vendor-common"],
        "soc_repos": [r["slug"] for r in repos if r["tier"] in ("soc-bsp", "soc-kernel")],
        "device_repos": [r["slug"] for r in repos if r["tier"] in ("device-overlay", "device-firmware")],
        "repos": repos,
        "skipped_private_repos": skipped_private,
        "symlinks": symlinks,
        "skipped_private_symlinks": skipped_symlinks,
    }
    if "external_upstream" in spec:
        plan["external_upstream"] = spec["external_upstream"]
    return plan


def list_catalog_payload(catalog_path: str | None = None) -> dict[str, Any]:
    catalog, _, cat_src = load_ws_catalog(catalog_path)
    chipsets = sorted({v["soc_family"] for v in catalog.values()})
    devices = [
        {
            "device": k,
            "model": v["model"],
            "model_zh": v["model_zh"],
            "soc_family": v["soc_family"],
            "vendor_common_repo": v["vendor_common_repo"],
            "form_factor": v["form_factor"],
        }
        for k, v in sorted(catalog.items())
    ]
    return {
        "catalog_source": cat_src,
        "chipset_count": len(chipsets),
        "device_count": len(devices),
        "chipsets": chipsets,
        "devices": devices,
    }


def cmd_ws_init(args: argparse.Namespace) -> int:
    catalog_arg = getattr(args, "catalog", None)
    if args.list_devices:
        try:
            payload = list_catalog_payload(catalog_path=catalog_arg)
        except ValueError as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 2
        if args.json or args.format == "json":
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Active catalog ({payload['catalog_source']}): {payload['chipset_count']} chipsets, {payload['device_count']} devices")
            for item in payload["devices"]:
                vc = f" (+ {item['vendor_common_repo']})" if item["vendor_common_repo"] else ""
                print(f"  - {item['device']:22s} | {item['soc_family']:20s}{vc} | {item['model']} / {item['model_zh']}")
        return 0

    try:
        plan = build_ws_plan(
            device=args.device,
            device_yaml=args.device_yaml,
            workspace_dir=args.workspace,
            ohos_root=args.ohos_root,
            layout=args.layout,
            org=args.org,
            devices_org=args.devices_org,
            remote_base=args.remote_base,
            branch=args.branch,
            include_private=bool(args.include_private),
            dry_run=not bool(args.execute),
            catalog_path=catalog_arg,
        )
    except (ValueError, OSError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    if args.execute:
        try:
            plan["actions"] = execute_ws_plan(plan)
        except (RuntimeError, ValueError, OSError) as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1

    fmt = "json" if args.json else ("shell" if args.shell else args.format)
    if fmt == "json":
        print(json.dumps(plan, ensure_ascii=False, indent=2))
    elif fmt == "shell":
        print(render_shell_plan(plan), end="")
    else:
        print(
            f"WS_INIT={plan['mode'].upper()} device={plan['device']} soc={plan['soc_family']} "
            f"layout={plan['layout']} repos={len(plan['repos'])} "
            f"skipped_private={len(plan['skipped_private_repos'])} symlinks={len(plan['symlinks'])}"
        )
        print("Note: multi-repo workspace init is consolidated into PaeoniaOS/PaeoniaOS ./paeonia (paeonia-ws is a compatibility alias).")
        for r in plan["repos"]:
            print(f"  [{r['tier']}] {r['slug']} -> {r['rel_path']}")
        for sp in plan["skipped_private_repos"]:
            print(f"  [SKIP:private] {sp['slug']} (pass --include-private to include)")
        for s in plan["symlinks"]:
            print(f"  [symlink:{s['role']}] {s['ohos_rel_path']} -> {s['target_path']}")
        for act in plan.get("actions", []):
            print(f"  {act}")
    return 0


def _add_ws_arguments(parser: argparse.ArgumentParser) -> None:
    grp = parser.add_mutually_exclusive_group()
    grp.add_argument("--device", default=None, help="Device <vendor>/<codename> from SSOT catalog (e.g. xiaomi/dijun)")
    grp.add_argument("--device-yaml", default=None, help="Path to any declarative device.yaml recipe")
    parser.add_argument("--catalog", default=None, help="Explicit path to PaeoniaOS/devices catalog/devices.json")
    parser.add_argument("--list-devices", action="store_true", help="List active 2+2 device catalog loaded from SSOT devices.json")
    parser.add_argument("--workspace", default="./paeonia-ws", help="Target workspace directory (default: ./paeonia-ws)")
    parser.add_argument("--ohos-root", default=None, help="OpenHarmony source root for --layout ohos-symlink")
    parser.add_argument("--layout", default="standard", choices=["standard", "ohos-symlink"])
    parser.add_argument("--org", default="PaeoniaOS", help="Platform organization name (default: PaeoniaOS)")
    parser.add_argument("--devices-org", default="PaeoniaOS-Devices", help="Devices organization name")
    parser.add_argument("--remote-base", default="https://github.com", help="Git remote base URL or local bare root")
    parser.add_argument("--branch", default=None, help="Optional git branch to clone")
    parser.add_argument("--include-private", action="store_true", default=False, help="Include private overlay/firmware/common repos")
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument("--dry-run", action="store_true", default=False, help="Print plan without cloning/linking (default)")
    mode_grp.add_argument("--execute", action="store_true", default=False, help="Actually run git clone and create symlinks")
    parser.add_argument("--format", default="text", choices=["text", "json", "shell"])
    parser.add_argument("--json", action="store_true", help="Shorthand for --format json")
    parser.add_argument("--shell", action="store_true", help="Shorthand for --format shell")
    parser.set_defaults(func=cmd_ws_init)


def register_ws_subcommand(subparsers: Any) -> argparse.ArgumentParser:
    p_ws = subparsers.add_parser(
        "ws-init",
        help="Compatibility alias for PaeoniaOS/PaeoniaOS ./paeonia (defaults to public repos only)",
    )
    _add_ws_arguments(p_ws)
    return p_ws


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="paeonia-ws",
        description="Compatibility alias for PaeoniaOS/PaeoniaOS ./paeonia workspace planner (defaults to public repos only)",
    )
    _add_ws_arguments(ap)
    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
