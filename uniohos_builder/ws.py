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
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .yaml_loader import load_recipe

BASE_REPO_NAMES: tuple[str, ...] = (
    "core",
    "builder",
    "gki-sdk",
    "ohos-kernel-drivers",
    "mesa-ohos",
)

# SoC families with published public BSP & kernel repositories on GitHub.
PUBLIC_SOC_FAMILIES: frozenset[str] = frozenset({
    "xiaomi-xring-o1",
    "hisilicon-charlotte",
})

# 11 distinct soc_family keys (11 SoCs) / 15 active research devices under the standard 2+2 topology.
DEVICE_CATALOG: dict[str, dict[str, Any]] = {
    "xiaomi/dijun": {
        "vendor": "xiaomi",
        "codename": "dijun",
        "model": "Xiaomi 15S Pro",
        "model_zh": "小米 15S Pro",
        "soc_family": "xiaomi-xring-o1",
        "soc_vendor": "xiaomi",
        "soc_name": "xring-o1",
        "vendor_common_repo": None,
        "form_factor": "phone",
    },
    "xiaomi/jinghu": {
        "vendor": "xiaomi",
        "codename": "jinghu",
        "model": "Xiaomi Pad 7 Ultra",
        "model_zh": "小米平板 7 Ultra",
        "soc_family": "xiaomi-xring-o1",
        "soc_vendor": "xiaomi",
        "soc_name": "xring-o1",
        "vendor_common_repo": None,
        "form_factor": "tablet",
    },
    "xiaomi/violin": {
        "vendor": "xiaomi",
        "codename": "violin",
        "model": "Xiaomi Pad 7S Pro 12.5",
        "model_zh": "小米平板 7S Pro 12.5",
        "soc_family": "xiaomi-xring-o1",
        "soc_vendor": "xiaomi",
        "soc_name": "xring-o1",
        "vendor_common_repo": None,
        "form_factor": "tablet",
    },
    "huawei/qingyun-l420x": {
        "vendor": "huawei",
        "codename": "qingyun-l420x",
        "model": "Huawei Qingyun L420x",
        "model_zh": "华为擎云 L420x",
        "soc_family": "hisilicon-charlotte",
        "soc_vendor": "hisilicon",
        "soc_name": "charlotte",
        "vendor_common_repo": None,
        "form_factor": "laptop",
    },
    "oneplus/opd2513": {
        "vendor": "oneplus",
        "codename": "opd2513",
        "model": "OnePlus Pad 3 (OPD2513)",
        "model_zh": "一加平板 OPD2513",
        "soc_family": "qualcomm-sm8850",
        "soc_vendor": "qualcomm",
        "soc_name": "sm8850",
        "vendor_common_repo": "qualcomm-common",
        "form_factor": "tablet",
    },
    "honor/aap-an00": {
        "vendor": "honor",
        "codename": "aap-an00",
        "model": "Honor Win (AAP-AN00)",
        "model_zh": "荣耀 Win (AAP-AN00)",
        "soc_family": "qualcomm-sm8850",
        "soc_vendor": "qualcomm",
        "soc_name": "sm8850",
        "vendor_common_repo": "qualcomm-common",
        "form_factor": "phone",
    },
    "xiaomi/sheng": {
        "vendor": "xiaomi",
        "codename": "sheng",
        "model": "Xiaomi Pad 6S Pro",
        "model_zh": "小米平板 6S Pro",
        "soc_family": "qualcomm-sm8550",
        "soc_vendor": "qualcomm",
        "soc_name": "sm8550",
        "vendor_common_repo": "qualcomm-common",
        "form_factor": "tablet",
    },
    "huawei/dby-w09": {
        "vendor": "huawei",
        "codename": "dby-w09",
        "model": "Huawei MatePad 11 (2021)",
        "model_zh": "华为 MatePad 11 (2021)",
        "soc_family": "qualcomm-sm8250",
        "soc_vendor": "qualcomm",
        "soc_name": "sm8250",
        "vendor_common_repo": "qualcomm-common",
        "form_factor": "tablet",
    },
    "xiaomi/elish": {
        "vendor": "xiaomi",
        "codename": "elish",
        "model": "Xiaomi Pad 5 Pro (Wi-Fi)",
        "model_zh": "小米平板 5 Pro (Wi-Fi)",
        "soc_family": "qualcomm-sm8250",
        "soc_vendor": "qualcomm",
        "soc_name": "sm8250",
        "vendor_common_repo": "qualcomm-common",
        "form_factor": "tablet",
    },
    "motorola/cancunf": {
        "vendor": "motorola",
        "codename": "cancunf",
        "model": "Motorola Moto G54 5G",
        "model_zh": "摩托罗拉 Moto G54 5G",
        "soc_family": "mediatek-mt6855",
        "soc_vendor": "mediatek",
        "soc_name": "mt6855",
        "vendor_common_repo": None,
        "form_factor": "phone",
    },
    "apple/snowcastle": {
        "vendor": "apple",
        "codename": "snowcastle",
        "model": "Apple iPhone 6s / 6s Plus",
        "model_zh": "苹果 iPhone 6s / 6s Plus",
        "soc_family": "apple-a9",
        "soc_vendor": "apple",
        "soc_name": "a9",
        "vendor_common_repo": None,
        "form_factor": "phone",
    },
    "oppo/r11s": {
        "vendor": "oppo",
        "codename": "r11s",
        "model": "OPPO R11s",
        "model_zh": "OPPO R11s",
        "soc_family": "qualcomm-sdm660",
        "soc_vendor": "qualcomm",
        "soc_name": "sdm660",
        "vendor_common_repo": "qualcomm-common",
        "form_factor": "phone",
    },
    "xiaomi/tschick": {
        "vendor": "xiaomi",
        "codename": "tschick",
        "model": "Xiaomi Mi TV Master 77 OLED (L77M7-Z1)",
        "model_zh": "小米电视大师 77 英寸 OLED (L77M7-Z1)",
        "soc_family": "mediatek-mt5895",
        "soc_vendor": "mediatek",
        "soc_name": "mt5895",
        "vendor_common_repo": None,
        "form_factor": "tv",
    },
    "xiaomi/dada": {
        "vendor": "xiaomi",
        "codename": "dada",
        "model": "Xiaomi 15",
        "model_zh": "小米 15",
        "soc_family": "qualcomm-sm8750",
        "soc_vendor": "qualcomm",
        "soc_name": "sm8750",
        "vendor_common_repo": "qualcomm-common",
        "form_factor": "phone",
    },
    "xiaomi/chopin": {
        "vendor": "xiaomi",
        "codename": "chopin",
        "model": "Redmi Note 10 Pro 5G",
        "model_zh": "红米 Note 10 Pro 5G",
        "soc_family": "mediatek-mt6891",
        "soc_vendor": "mediatek",
        "soc_name": "mt6891",
        "vendor_common_repo": None,
        "form_factor": "phone",
    },
}

_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_LOWER_PART_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_REF_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_CTRL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _validate_repo_name(value: str, label: str = "repo_name") -> str:
    if not isinstance(value, str) or not value or _CTRL_OR_WS_RE.search(value):
        raise ValueError(f"Invalid {label}: {value!r}")
    if value.startswith("-") or ".." in value or "//" in value or value.endswith(("/", ".")):
        raise ValueError(f"Unsafe {label}: {value!r}")
    if not _REF_NAME_RE.match(value):
        raise ValueError(f"Invalid characters in {label}: {value!r}")
    return value


def _validate_branch(value: str, label: str = "branch") -> str:
    if not isinstance(value, str) or not value or _CTRL_OR_WS_RE.search(value):
        raise ValueError(f"Invalid {label}: {value!r}")
    if value.startswith("-") or ".." in value or "//" in value or value.endswith(("/", ".", ".lock")):
        raise ValueError(f"Unsafe {label}: {value!r}")
    if not _REF_NAME_RE.match(value):
        raise ValueError(f"Invalid characters in {label}: {value!r}")
    return value


def _validate_ident(value: str, label: str, *, lower_only: bool = False) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or ".." in value:
        raise ValueError(f"Invalid {label}: {value!r}")
    if value in (".", "..") or "/" in value or "\\" in value:
        raise ValueError(f"Path traversal or separator forbidden in {label}: {value!r}")
    pat = _LOWER_PART_RE if lower_only else _IDENT_RE
    if not pat.match(value):
        raise ValueError(f"Invalid characters in {label}: {value!r}")
    return value


def _validate_rel_path(rel: str, label: str = "path") -> str:
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        raise ValueError(f"Invalid {label}: {rel!r}")
    if rel.startswith(("/", "\\")) or "\\" in rel or _DRIVE_RE.match(rel):
        raise ValueError(f"Absolute or backslash path forbidden in {label}: {rel!r}")
    parts = rel.split("/")
    for seg in parts:
        if seg in ("", ".", ".."):
            raise ValueError(f"Unsafe path segment in {label}: {rel!r}")
        if not _IDENT_RE.match(seg):
            raise ValueError(f"Invalid characters in {label} segment {seg!r}: {rel!r}")
    return "/".join(parts)


def _validate_repo_slug(slug: str, default_org: str, label: str) -> tuple[str, str]:
    if not isinstance(slug, str) or not slug or "\x00" in slug or ".." in slug or "\\" in slug:
        raise ValueError(f"Invalid {label}: {slug!r}")
    if "/" in slug:
        parts = slug.split("/")
        if len(parts) != 2:
            raise ValueError(f"Expected <org>/<repo> for {label}, got {slug!r}")
        return _validate_ident(parts[0], f"{label}.org"), _validate_ident(parts[1], f"{label}.repo")
    return _validate_ident(default_org, f"{label}.org"), _validate_ident(slug, f"{label}.repo")


def _validate_remote_base(remote_base: str) -> str:
    if not isinstance(remote_base, str) or not remote_base:
        raise ValueError("remote_base must be non-empty")
    if _CTRL_OR_WS_RE.search(remote_base):
        raise ValueError(f"Whitespace or control character forbidden in remote_base: {remote_base!r}")
    if remote_base.startswith("-"):
        raise ValueError(f"Leading '-' forbidden in remote_base: {remote_base!r}")
    if remote_base.startswith(("https://", "ssh://")):
        parsed = urlsplit(remote_base)
        if parsed.scheme not in ("https", "ssh"):
            raise ValueError(f"Unsupported URL scheme in remote_base: {remote_base!r}")
        if parsed.query or parsed.fragment or "\\" in remote_base:
            raise ValueError(f"Query, fragment, or backslash forbidden in remote_base: {remote_base!r}")
        netloc = parsed.netloc
        if not netloc:
            raise ValueError(f"Missing host in remote_base: {remote_base!r}")
        if "@" in netloc:
            userinfo, hostport = netloc.rsplit("@", 1)
            if not userinfo or not hostport or _CTRL_OR_WS_RE.search(userinfo):
                raise ValueError(f"Invalid userinfo in remote_base: {remote_base!r}")
        else:
            hostport = netloc
        if ":" in hostport:
            host, port = hostport.rsplit(":", 1)
            if not port.isdigit() or not (1 <= int(port) <= 65535):
                raise ValueError(f"Invalid port in remote_base: {remote_base!r}")
        else:
            host = hostport
        if not _HOST_RE.match(host):
            raise ValueError(f"Invalid hostname in remote_base: {remote_base!r}")
        path_segs = [seg for seg in parsed.path.split("/") if seg]
        if any(seg in (".", "..") or seg.startswith("-") for seg in path_segs):
            raise ValueError(f"Unsafe path segment in remote_base: {remote_base!r}")
        return remote_base.rstrip("/")
    if remote_base.startswith("git@"):
        rest = remote_base[len("git@"):]
        if ":" not in rest or "\\" in remote_base:
            raise ValueError(f"Invalid SCP remote_base (expected git@<host>:<path>): {remote_base!r}")
        host, scp_path = rest.split(":", 1)
        if not _HOST_RE.match(host):
            raise ValueError(f"Invalid SCP host in remote_base: {remote_base!r}")
        if scp_path:
            if scp_path.startswith("-"):
                raise ValueError(f"Leading '-' forbidden in SCP path: {remote_base!r}")
            if any(seg == ".." for seg in scp_path.split("/")):
                raise ValueError(f"Path traversal forbidden in SCP path: {remote_base!r}")
        return remote_base.rstrip("/")
    if remote_base.startswith("file:///"):
        if "\\" in remote_base:
            raise ValueError(f"Backslash forbidden in file:// remote_base: {remote_base!r}")
        file_path = remote_base[len("file://"):]
        if any(seg == ".." for seg in file_path.split("/")):
            raise ValueError(f"Path traversal forbidden in file:// remote_base: {remote_base!r}")
        norm = remote_base.rstrip("/")
        return "file:///" if norm == "file://" else norm
    if "://" in remote_base or "::" in remote_base:
        raise ValueError(f"Unsupported remote_base protocol: {remote_base!r}")
    if os.path.isdir(remote_base):
        return os.path.abspath(remote_base)
    raise ValueError(
        f"Unsupported remote_base (expected https://, ssh://, git@<host>:<path>, file:///, or existing dir): {remote_base!r}"
    )


def _ensure_within_root(root: Path, candidate: Path, label: str) -> None:
    root_res = root.resolve()
    cand_parent_res = candidate.parent.resolve()
    cand_check = cand_parent_res / candidate.name
    try:
        common = os.path.commonpath([str(root_res), str(cand_check)])
    except ValueError as exc:
        raise ValueError(f"{label} escapes root {root_res}: {candidate}") from exc
    if common != str(root_res):
        raise ValueError(f"{label} escapes root {root_res}: {candidate}")


def _format_remote_url(remote_base: str, org: str, repo: str) -> str:
    if remote_base.startswith("git@") and remote_base.endswith(":"):
        return f"{remote_base}{org}/{repo}.git"
    return f"{remote_base}/{org}/{repo}.git"


def _resolve_spec_from_catalog(device_key: str, devices_org: str) -> dict[str, Any]:
    if not isinstance(device_key, str) or "\\" in device_key or ".." in device_key or "\x00" in device_key:
        raise ValueError(f"Invalid --device identifier (path traversal rejected): {device_key!r}")
    parts = device_key.strip().split("/")
    if len(parts) != 2:
        raise ValueError(f"Expected --device <vendor>/<codename>, got {device_key!r}")
    vendor = _validate_ident(parts[0].lower(), "device.vendor", lower_only=True)
    codename = _validate_ident(parts[1].lower(), "device.codename", lower_only=True)
    norm_key = f"{vendor}/{codename}"
    if norm_key not in DEVICE_CATALOG:
        known = ", ".join(sorted(DEVICE_CATALOG))
        raise ValueError(f"Unknown device {norm_key!r}. Built-in devices: {known}. Or pass --device-yaml.")
    entry = dict(DEVICE_CATALOG[norm_key])
    soc_family = _validate_ident(entry["soc_family"], "soc.family", lower_only=True)
    vc = entry.get("vendor_common_repo")
    return {
        "source": "catalog",
        "device_key": norm_key,
        "vendor": vendor,
        "codename": codename,
        "model": entry["model"],
        "model_zh": entry["model_zh"],
        "soc_family": soc_family,
        "soc_vendor": _validate_ident(entry["soc_vendor"], "soc.vendor", lower_only=True),
        "soc_name": _validate_ident(entry["soc_name"], "soc.name", lower_only=True),
        "vendor_common": (devices_org, _validate_ident(vc, "soc.vendor_common_repo")) if vc else None,
        "soc_bsp": (devices_org, f"{soc_family}-bsp"),
        "soc_kernel": (devices_org, f"{soc_family}-kernel"),
        "device_overlay": (devices_org, f"{vendor}-{codename}-overlay"),
        "device_firmware": (devices_org, f"{vendor}-{codename}-firmware"),
    }


def _resolve_spec_from_yaml(device_yaml_path: str, devices_org: str) -> dict[str, Any]:
    recipe = load_recipe(device_yaml_path)
    dev = recipe.get("device")
    soc = recipe.get("soc")
    if not isinstance(dev, dict) or not isinstance(soc, dict):
        raise ValueError("device.yaml must contain 'device' and 'soc' mappings")
    vendor = _validate_ident(str(dev.get("vendor", "")).strip().lower(), "device.vendor", lower_only=True)
    codename = _validate_ident(str(dev.get("codename", "")).strip().lower(), "device.codename", lower_only=True)
    model = str(dev.get("model", codename)).strip() or codename
    soc_family = _validate_ident(str(soc.get("family", "")).strip().lower(), "soc.family", lower_only=True)
    if "-" in soc_family:
        soc_vendor_raw, soc_name_raw = soc_family.split("-", 1)
    else:
        soc_vendor_raw, soc_name_raw = vendor, soc_family
    soc_vendor = _validate_ident(soc_vendor_raw, "soc.vendor", lower_only=True)
    soc_name = _validate_ident(soc_name_raw, "soc.name", lower_only=True)

    bsp_raw = str(soc.get("bsp_repo") or f"{devices_org}/{soc_family}-bsp")
    kern_raw = str(soc.get("kernel_repo") or f"{devices_org}/{soc_family}-kernel")
    ovl_raw = str(soc.get("device_overlay_repo") or f"{devices_org}/{vendor}-{codename}-overlay")
    fw_raw = str(soc.get("device_firmware_repo") or f"{devices_org}/{vendor}-{codename}-firmware")
    vc_raw = soc.get("vendor_common_repo")
    if vc_raw:
        vc_tuple: tuple[str, str] | None = _validate_repo_slug(str(vc_raw), devices_org, "soc.vendor_common_repo")
    elif soc_family.startswith("qualcomm-"):
        vc_tuple = (devices_org, "qualcomm-common")
    else:
        vc_tuple = None

    return {
        "source": f"device_yaml:{device_yaml_path}",
        "device_key": f"{vendor}/{codename}",
        "vendor": vendor,
        "codename": codename,
        "model": model,
        "model_zh": model,
        "soc_family": soc_family,
        "soc_vendor": soc_vendor,
        "soc_name": soc_name,
        "vendor_common": vc_tuple,
        "soc_bsp": _validate_repo_slug(bsp_raw, devices_org, "soc.bsp_repo"),
        "soc_kernel": _validate_repo_slug(kern_raw, devices_org, "soc.kernel_repo"),
        "device_overlay": _validate_repo_slug(ovl_raw, devices_org, "soc.device_overlay_repo"),
        "device_firmware": _validate_repo_slug(fw_raw, devices_org, "soc.device_firmware_repo"),
    }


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

    if device is not None:
        spec = _resolve_spec_from_catalog(device, devices_org)
    else:
        assert device_yaml is not None
        spec = _resolve_spec_from_yaml(device_yaml, devices_org)

    repos: list[dict[str, Any]] = []
    skipped_private_repos: list[dict[str, str]] = []
    soc_is_public = spec["soc_family"] in PUBLIC_SOC_FAMILIES

    def add_repo(tier: str, r_org: str, r_name: str, rel_dest: str, *, is_public: bool) -> dict[str, Any] | None:
        safe_org = _validate_ident(r_org, "repo_org")
        safe_name = _validate_repo_name(r_name, f"repo_name({r_org}/{r_name})")
        safe_slug = _validate_repo_name(f"{safe_org}/{safe_name}", "repo_slug")
        if not is_public and not include_private:
            skipped_private_repos.append({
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

    vc = spec["vendor_common"]
    if vc is not None:
        add_repo("vendor-common", vc[0], vc[1], f"devices/{vc[1]}", is_public=False)

    bsp_rec = add_repo("soc-bsp", spec["soc_bsp"][0], spec["soc_bsp"][1], f"devices/{spec['soc_bsp'][1]}", is_public=soc_is_public)
    add_repo("soc-kernel", spec["soc_kernel"][0], spec["soc_kernel"][1], f"devices/{spec['soc_kernel'][1]}", is_public=soc_is_public)
    ovl_rec = add_repo("device-overlay", spec["device_overlay"][0], spec["device_overlay"][1], f"devices/{spec['device_overlay'][1]}", is_public=False)
    fw_rec = add_repo("device-firmware", spec["device_firmware"][0], spec["device_firmware"][1], f"devices/{spec['device_firmware'][1]}", is_public=False)

    symlinks: list[dict[str, str]] = []
    skipped_private_symlinks: list[dict[str, str]] = []
    if layout == "ohos-symlink":
        link_specs = (
            ("device-soc", f"device/soc/{spec['soc_vendor']}/{spec['soc_name']}", bsp_rec, f"{spec['soc_bsp'][0]}/{spec['soc_bsp'][1]}"),
            ("device-board", f"device/board/{spec['vendor']}/{spec['codename']}", ovl_rec, f"{spec['device_overlay'][0]}/{spec['device_overlay'][1]}"),
            ("vendor", f"vendor/{spec['vendor']}/{spec['codename']}", fw_rec, f"{spec['device_firmware'][0]}/{spec['device_firmware'][1]}"),
        )
        for role, rel_link, rec_opt, fallback_slug in link_specs:
            if rec_opt is None:
                skipped_private_symlinks.append({
                    "role": role,
                    "ohos_rel_path": rel_link,
                    "source_repo": fallback_slug,
                    "reason": "source_repo_skipped_private",
                })
                continue
            target_abs = rec_opt["abs_path"]
            source_slug = rec_opt["slug"]
            safe_link = _validate_rel_path(rel_link, f"symlink({role})")
            link_abs = ohos_path / Path(*safe_link.split("/"))
            _ensure_within_root(ohos_path, link_abs, f"symlink destination {safe_link}")
            _ensure_within_root(ws_root, Path(target_abs), f"symlink target {source_slug}")
            symlinks.append({
                "role": role,
                "ohos_rel_path": safe_link,
                "link_path": str(link_abs),
                "target_path": target_abs,
                "source_repo": source_slug,
            })

    return {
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
        "skipped_private_repos": skipped_private_repos,
        "symlinks": symlinks,
        "skipped_private_symlinks": skipped_private_symlinks,
    }


def render_shell_plan(plan: dict[str, Any]) -> str:
    lines = [
        "#!/usr/bin/env bash",
        "# SPDX-License-Identifier: Apache-2.0",
        f"# Generated by paeonia-ws (ws-init) for {plan['device']} ({plan['soc_family']}, layout={plan['layout']})",
        "set -euo pipefail",
        "",
        f"mkdir -p {shlex.quote(plan['workspace_dir'])}",
    ]
    for r in plan["repos"]:
        dest = r["abs_path"]
        url = r["remote_url"]
        if not isinstance(url, str) or not url or url.startswith("-") or _CTRL_OR_WS_RE.search(url):
            raise ValueError(f"Unsafe remote URL in plan for {r['slug']}: {url!r}")
        br = r.get("branch")
        if br is not None:
            br_v = _validate_branch(str(br), "branch")
            clone_cmd = f"git clone --branch {shlex.quote(br_v)} -- {shlex.quote(url)} {shlex.quote(dest)}"
        else:
            clone_cmd = f"git clone -- {shlex.quote(url)} {shlex.quote(dest)}"
        parent = str(Path(dest).parent)
        lines.append(f"mkdir -p {shlex.quote(parent)}")
        lines.append(
            f"if [ ! -d {shlex.quote(dest + '/.git')} ]; then "
            f"{clone_cmd}; "
            f"fi"
        )
    if plan.get("skipped_private_repos"):
        lines.append("")
        lines.append("# Skipped private/uncreated repositories (pass --include-private to clone):")
        for sp in plan["skipped_private_repos"]:
            lines.append(f"#   [{sp['tier']}] {sp['slug']}")
    if plan["symlinks"]:
        lines.append("")
        lines.append("# OpenHarmony source tree symlinks")
        for s in plan["symlinks"]:
            parent = str(Path(s["link_path"]).parent)
            lines.append(f"mkdir -p {shlex.quote(parent)}")
            lines.append(f"ln -sfn -- {shlex.quote(s['target_path'])} {shlex.quote(s['link_path'])}")
    return "\n".join(lines) + "\n"


def execute_ws_plan(plan: dict[str, Any]) -> list[str]:
    ws_root = Path(plan["workspace_dir"])
    ws_root.mkdir(parents=True, exist_ok=True)
    actions: list[str] = []
    for r in plan["repos"]:
        dest = Path(r["abs_path"])
        _ensure_within_root(ws_root, dest, f"clone {r['slug']}")
        if not dest.is_symlink() and (dest / ".git").exists():
            actions.append(f"SKIP_EXISTING_REPO {r['slug']} -> {dest}")
            continue
        if dest.exists() or dest.is_symlink():
            raise RuntimeError(f"Destination exists without .git directory: {dest}")
        url = r["remote_url"]
        if not isinstance(url, str) or not url or url.startswith("-") or _CTRL_OR_WS_RE.search(url):
            raise RuntimeError(f"Unsafe remote URL for {r['slug']}: {url!r}")
        br = r.get("branch")
        if br is not None:
            clone_cmd = ["git", "clone", "--branch", _validate_branch(str(br), "branch"), "--", url, str(dest)]
        else:
            clone_cmd = ["git", "clone", "--", url, str(dest)]
        dest.parent.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(
            clone_cmd,
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"git clone failed for {r['slug']}: {res.stderr.strip()}")
        actions.append(f"CLONED {r['slug']} -> {dest}")

    if plan.get("skipped_private_repos"):
        lines.append("")
        lines.append("# Skipped private/uncreated repositories (pass --include-private to clone):")
        for sp in plan["skipped_private_repos"]:
            lines.append(f"#   [{sp['tier']}] {sp['slug']}")
    if plan["symlinks"]:
        ohos_root = Path(plan["ohos_root"])
        ohos_root.mkdir(parents=True, exist_ok=True)
        for s in plan["symlinks"]:
            link_p = Path(s["link_path"])
            target_p = Path(s["target_path"])
            _ensure_within_root(ohos_root, link_p, f"symlink {s['ohos_rel_path']}")
            _ensure_within_root(ws_root, target_p, f"target {s['source_repo']}")
            link_p.parent.mkdir(parents=True, exist_ok=True)
            if link_p.is_symlink():
                cur = os.readlink(link_p)
                if cur == str(target_p):
                    actions.append(f"SKIP_EXISTING_SYMLINK {link_p} -> {target_p}")
                    continue
                raise RuntimeError(f"Conflicting existing symlink {link_p} -> {cur} (expected {target_p})")
            if link_p.exists():
                raise RuntimeError(f"Refusing to overwrite non-symlink path: {link_p}")
            os.symlink(str(target_p), str(link_p))
            actions.append(f"SYMLINKED {link_p} -> {target_p}")
    return actions


def list_catalog_payload() -> dict[str, Any]:
    chipsets = sorted({v["soc_family"] for v in DEVICE_CATALOG.values()})
    devices = [
        {
            "device": k,
            "model": v["model"],
            "model_zh": v["model_zh"],
            "soc_family": v["soc_family"],
            "vendor_common_repo": v["vendor_common_repo"],
            "form_factor": v["form_factor"],
        }
        for k, v in sorted(DEVICE_CATALOG.items())
    ]
    return {"chipset_count": len(chipsets), "device_count": len(devices), "chipsets": chipsets, "devices": devices}


def cmd_ws_init(args: argparse.Namespace) -> int:
    if args.list_devices:
        payload = list_catalog_payload()
        if args.json or args.format == "json":
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Built-in catalog: {payload['chipset_count']} chipsets, {payload['device_count']} devices")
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
        )
    except (ValueError, OSError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    if args.execute:
        try:
            actions = execute_ws_plan(plan)
        except (RuntimeError, ValueError, OSError) as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        plan["actions"] = actions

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
        if "actions" in plan:
            for act in plan["actions"]:
                print(f"  {act}")
    return 0


def _add_ws_arguments(parser: argparse.ArgumentParser) -> None:
    grp = parser.add_mutually_exclusive_group()
    grp.add_argument("--device", default=None, help="Built-in <vendor>/<codename> (e.g. xiaomi/dijun, huawei/qingyun-l420x)")
    grp.add_argument("--device-yaml", default=None, help="Path to any declarative device.yaml recipe")
    parser.add_argument("--list-devices", action="store_true", help="List built-in 9-soc_family (9-SoC) / 13-device 2+2 catalog")
    parser.add_argument("--workspace", default="./paeonia-ws", help="Target workspace directory (default: ./paeonia-ws)")
    parser.add_argument("--ohos-root", default=None, help="OpenHarmony source root for --layout ohos-symlink")
    parser.add_argument("--layout", default="standard", choices=["standard", "ohos-symlink"])
    parser.add_argument("--org", default="PaeoniaOS", help="Platform organization name (default: PaeoniaOS)")
    parser.add_argument("--devices-org", default="PaeoniaOS-Devices", help="Devices organization name")
    parser.add_argument("--remote-base", default="https://github.com", help="Git remote base URL or local bare root")
    parser.add_argument("--branch", default=None, help="Optional git branch to clone")
    parser.add_argument(
        "--include-private",
        action="store_true",
        default=False,
        help="Include private or uncreated overlay/firmware/common repositories (default: public repos only)",
    )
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
