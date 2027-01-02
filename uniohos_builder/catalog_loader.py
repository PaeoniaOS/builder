# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Explicit SSOT catalog loader reading PaeoniaOS/devices/catalog/devices.json."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .ws_validation import _reject_symlink_path, _validate_ident, _validate_repo_slug, validate_external_upstream
from .yaml_loader import load_recipe

ENV_CATALOG_VAR = "PAEONIA_DEVICES_CATALOG"


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _default_sibling_catalog() -> Path:
    return _repo_root().parent / "devices" / "catalog" / "devices.json"


def _fallback_snapshot_catalog() -> Path:
    return _repo_root() / "schemas" / "devices.snapshot.json"


def resolve_catalog_source(catalog_path: str | Path | None = None) -> tuple[Path, str]:
    """Resolve authoritative catalog path: --catalog -> env -> sibling SSOT -> snapshot."""
    if catalog_path is not None:
        raw = str(catalog_path)
        if "\x00" in raw:
            raise ValueError("NUL byte forbidden in --catalog path")
        return Path(raw), "explicit"

    env_val = os.environ.get(ENV_CATALOG_VAR, "").strip()
    if env_val:
        if "\x00" in env_val:
            raise ValueError(f"NUL byte forbidden in {ENV_CATALOG_VAR}")
        return Path(env_val), "env"

    sibling = _default_sibling_catalog()
    if sibling.exists() or sibling.is_symlink():
        return sibling, "sibling"

    snapshot = _fallback_snapshot_catalog()
    if snapshot.exists() or snapshot.is_symlink():
        return snapshot, "snapshot"

    raise ValueError(
        "No device catalog found. Provide --catalog, set PAEONIA_DEVICES_CATALOG, "
        "or place PaeoniaOS/devices beside PaeoniaOS/builder."
    )


def _read_catalog_json(path: Path, source_kind: str) -> dict[str, Any]:
    bound_root: Path | None = None
    if source_kind == "snapshot":
        bound_root = _repo_root()
    elif source_kind == "sibling":
        bound_root = path.parents[1]
    safe = _reject_symlink_path(path, label=f"catalog({source_kind})", root=bound_root)
    if not safe.is_file():
        raise ValueError(f"Device catalog not found ({source_kind}): {safe}")
    try:
        data = json.loads(safe.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Malformed device catalog JSON ({source_kind}) at {safe}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Device catalog ({source_kind}) must be a JSON object")
    if data.get("schema_version") != 1:
        raise ValueError(f"Unsupported catalog schema_version: {data.get('schema_version')!r}")
    return data


def _extract_repo_short(slug: Any) -> str | None:
    if slug is None:
        return None
    if not isinstance(slug, str) or not slug.strip():
        raise ValueError(f"Invalid repository slug in catalog: {slug!r}")
    return slug.split("/", 1)[-1]


def _normalize_soc_index(raw_socs: Any) -> tuple[dict[str, dict[str, Any]], frozenset[str]]:
    if not isinstance(raw_socs, list) or not raw_socs:
        raise ValueError("Catalog 'socs' must be a non-empty list")
    soc_index: dict[str, dict[str, Any]] = {}
    public_families: set[str] = set()
    for idx, soc in enumerate(raw_socs):
        if not isinstance(soc, dict):
            raise ValueError(f"Catalog socs[{idx}] must be an object")
        sid = _validate_ident(str(soc.get("id", "")), f"socs[{idx}].id", lower_only=True)
        if sid in soc_index:
            raise ValueError(f"Duplicate soc id in catalog: {sid!r}")
        vendor = _validate_ident(str(soc.get("vendor", "")), f"socs[{idx}].vendor", lower_only=True)
        ws_family = _validate_ident(str(soc.get("ws_family") or sid), f"socs[{idx}].ws_family", lower_only=True)
        ohos_name = _validate_ident(
            str(soc.get("ohos_soc_name") or soc.get("family") or sid),
            f"socs[{idx}].ohos_soc_name",
            lower_only=True,
        )
        if "external_upstream" in soc:
            errs = validate_external_upstream(soc["external_upstream"], f"socs[{idx}]")
            if errs:
                raise ValueError("; ".join(errs))
        bsp_pub = soc.get("bsp_visibility") == "public"
        kern_pub = soc.get("kernel_visibility") == "public"
        if bsp_pub and kern_pub:
            public_families.add(ws_family)
        soc_index[sid] = {
            "id": sid,
            "vendor": vendor,
            "ws_family": ws_family,
            "ohos_soc_name": ohos_name,
            "bsp_repo": soc.get("bsp_repo"),
            "bsp_visibility": soc.get("bsp_visibility", "private"),
            "kernel_repo": soc.get("kernel_repo"),
            "kernel_visibility": soc.get("kernel_visibility", "private"),
            "common_repo": soc.get("common_repo"),
            "external_upstream": soc.get("external_upstream"),
        }
    return soc_index, frozenset(public_families)


def _normalize_devices(raw_devices: Any, soc_index: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    if not isinstance(raw_devices, list) or not raw_devices:
        raise ValueError("Catalog 'devices' must be a non-empty list")
    catalog: dict[str, dict[str, Any]] = {}
    for idx, dev in enumerate(raw_devices):
        if not isinstance(dev, dict):
            raise ValueError(f"Catalog devices[{idx}] must be an object")
        vendor = _validate_ident(str(dev.get("vendor", "")).lower(), f"devices[{idx}].vendor", lower_only=True)
        codename = _validate_ident(str(dev.get("codename", "")).lower(), f"devices[{idx}].codename", lower_only=True)
        dev_id = str(dev.get("id", ""))
        expected_id = f"{vendor}/{codename}"
        if dev_id != expected_id:
            raise ValueError(f"Catalog devices[{idx}].id {dev_id!r} != {expected_id!r}")
        if dev_id in catalog:
            raise ValueError(f"Duplicate device id in catalog: {dev_id!r}")
        soc_id = str(dev.get("soc", ""))
        if soc_id not in soc_index:
            raise ValueError(f"Catalog devices[{idx}] ({dev_id}) references unknown soc {soc_id!r}")
        if "external_upstream" in dev:
            errs = validate_external_upstream(dev["external_upstream"], f"devices[{idx}]")
            if errs:
                raise ValueError("; ".join(errs))

        soc = soc_index[soc_id]
        common_slug = dev.get("common_repo") or soc.get("common_repo")
        entry: dict[str, Any] = {
            "vendor": vendor,
            "codename": codename,
            "model": str(dev.get("model") or codename),
            "model_zh": str(dev.get("model_zh") or dev.get("model") or codename),
            "soc_id": soc_id,
            "soc_family": soc["ws_family"],
            "soc_vendor": soc["vendor"],
            "soc_name": soc["ohos_soc_name"],
            "vendor_common_repo": _extract_repo_short(common_slug),
            "form_factor": str(dev.get("form_factor") or "phone"),
            "bsp_repo": dev.get("bsp_repo") or soc.get("bsp_repo"),
            "bsp_visibility": dev.get("bsp_visibility") or soc.get("bsp_visibility", "private"),
            "kernel_repo": dev.get("kernel_repo") or soc.get("kernel_repo"),
            "kernel_visibility": dev.get("kernel_visibility") or soc.get("kernel_visibility", "private"),
            "overlay_repo": dev.get("overlay_repo"),
            "overlay_visibility": dev.get("overlay_visibility", "private"),
            "firmware_repo": dev.get("firmware_repo"),
            "firmware_visibility": dev.get("firmware_visibility", "permanent-private"),
        }
        ext = dev.get("external_upstream") or soc.get("external_upstream")
        if ext is not None:
            entry["external_upstream"] = ext
        catalog[dev_id] = entry
    return catalog


def load_ws_catalog(
    catalog_path: str | Path | None = None,
) -> tuple[dict[str, dict[str, Any]], frozenset[str], str]:
    """Load and validate workspace device catalog from SSOT devices.json."""
    resolved, source_kind = resolve_catalog_source(catalog_path)
    data = _read_catalog_json(resolved, source_kind)
    soc_index, public_families = _normalize_soc_index(data.get("socs"))
    catalog = _normalize_devices(data.get("devices"), soc_index)
    return catalog, public_families, f"{source_kind}:{resolved}"


def get_device_catalog(catalog_path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    catalog, _, _ = load_ws_catalog(catalog_path)
    return catalog


def get_public_soc_families(catalog_path: str | Path | None = None) -> frozenset[str]:
    _, public_families, _ = load_ws_catalog(catalog_path)
    return public_families


def resolve_spec_from_catalog(
    device_key: str,
    devices_org: str,
    catalog: dict[str, dict[str, Any]],
    public_families: frozenset[str],
    catalog_source: str,
) -> dict[str, Any]:
    if not isinstance(device_key, str) or "\\" in device_key or ".." in device_key or "\x00" in device_key:
        raise ValueError(f"Invalid --device identifier (path traversal rejected): {device_key!r}")
    parts = device_key.strip().split("/")
    if len(parts) != 2:
        raise ValueError(f"Expected --device <vendor>/<codename>, got {device_key!r}")
    vendor = _validate_ident(parts[0].lower(), "device.vendor", lower_only=True)
    codename = _validate_ident(parts[1].lower(), "device.codename", lower_only=True)
    norm_key = f"{vendor}/{codename}"
    if norm_key not in catalog:
        known = ", ".join(sorted(catalog))
        raise ValueError(f"Unknown device {norm_key!r}. Available devices: {known}. Or pass --device-yaml.")
    entry = dict(catalog[norm_key])
    soc_family = _validate_ident(entry["soc_family"], "soc.family", lower_only=True)
    vc = entry.get("vendor_common_repo")
    bsp_slug = entry.get("bsp_repo") or f"{devices_org}/{soc_family}-bsp"
    kern_slug = entry.get("kernel_repo") or f"{devices_org}/{soc_family}-kernel"
    ovl_slug = entry.get("overlay_repo") or f"{devices_org}/{vendor}-{codename}-overlay"
    fw_slug = entry.get("firmware_repo") or f"{devices_org}/{vendor}-{codename}-firmware"
    spec: dict[str, Any] = {
        "source": f"catalog:{catalog_source}",
        "device_key": norm_key,
        "vendor": vendor,
        "codename": codename,
        "model": entry["model"],
        "model_zh": entry["model_zh"],
        "soc_family": soc_family,
        "soc_vendor": _validate_ident(entry["soc_vendor"], "soc.vendor", lower_only=True),
        "soc_name": _validate_ident(entry["soc_name"], "soc.name", lower_only=True),
        "vendor_common": (devices_org, _validate_ident(vc, "soc.vendor_common_repo")) if vc else None,
        "soc_bsp": _validate_repo_slug(bsp_slug, devices_org, "soc.bsp_repo"),
        "soc_bsp_public": entry.get("bsp_visibility") == "public" or soc_family in public_families,
        "soc_kernel": _validate_repo_slug(kern_slug, devices_org, "soc.kernel_repo"),
        "soc_kernel_public": entry.get("kernel_visibility") == "public" or soc_family in public_families,
        "device_overlay": _validate_repo_slug(ovl_slug, devices_org, "device.overlay_repo"),
        "device_firmware": _validate_repo_slug(fw_slug, devices_org, "device.firmware_repo"),
    }
    if entry.get("external_upstream") is not None:
        spec["external_upstream"] = entry["external_upstream"]
    return spec


def resolve_spec_from_yaml(
    device_yaml_path: str,
    devices_org: str,
    public_families: frozenset[str],
) -> dict[str, Any]:
    if not isinstance(device_yaml_path, str) or not device_yaml_path.strip() or "\x00" in device_yaml_path:
        raise ValueError(f"Invalid --device-yaml path: {device_yaml_path!r}")
    safe_yaml = _reject_symlink_path(Path(device_yaml_path), label="device_yaml")
    if not safe_yaml.is_file():
        raise ValueError(f"Device YAML not found: {safe_yaml}")
    recipe = load_recipe(str(safe_yaml))
    dev = recipe.get("device")
    soc = recipe.get("soc")
    if not isinstance(dev, dict) or not isinstance(soc, dict):
        raise ValueError("device.yaml must contain 'device' and 'soc' mappings")
    vendor = _validate_ident(str(dev.get("vendor", "")).strip().lower(), "device.vendor", lower_only=True)
    codename = _validate_ident(str(dev.get("codename", "")).strip().lower(), "device.codename", lower_only=True)
    model = str(dev.get("model", codename)).strip() or codename
    soc_family = _validate_ident(str(soc.get("family", "")).strip().lower(), "soc.family", lower_only=True)
    soc_vendor_raw, soc_name_raw = soc_family.split("-", 1) if "-" in soc_family else (vendor, soc_family)
    vc_raw = soc.get("vendor_common_repo")
    if vc_raw:
        vc_tuple: tuple[str, str] | None = _validate_repo_slug(str(vc_raw), devices_org, "soc.vendor_common_repo")
    elif soc_family.startswith("qualcomm-"):
        vc_tuple = (devices_org, "qualcomm-common")
    else:
        vc_tuple = None
    is_pub = soc_family in public_families
    spec: dict[str, Any] = {
        "source": f"device_yaml:{device_yaml_path}",
        "device_key": f"{vendor}/{codename}",
        "vendor": vendor,
        "codename": codename,
        "model": model,
        "model_zh": model,
        "soc_family": soc_family,
        "soc_vendor": _validate_ident(soc_vendor_raw, "soc.vendor", lower_only=True),
        "soc_name": _validate_ident(soc_name_raw, "soc.name", lower_only=True),
        "vendor_common": vc_tuple,
        "soc_bsp": _validate_repo_slug(str(soc.get("bsp_repo") or f"{devices_org}/{soc_family}-bsp"), devices_org, "soc.bsp_repo"),
        "soc_bsp_public": is_pub,
        "soc_kernel": _validate_repo_slug(str(soc.get("kernel_repo") or f"{devices_org}/{soc_family}-kernel"), devices_org, "soc.kernel_repo"),
        "soc_kernel_public": is_pub,
        "device_overlay": _validate_repo_slug(str(soc.get("device_overlay_repo") or f"{devices_org}/{vendor}-{codename}-overlay"), devices_org, "soc.device_overlay_repo"),
        "device_firmware": _validate_repo_slug(str(soc.get("device_firmware_repo") or f"{devices_org}/{vendor}-{codename}-firmware"), devices_org, "soc.device_firmware_repo"),
    }
    if "external_upstream" in soc:
        errs = validate_external_upstream(soc["external_upstream"], "device_yaml.soc")
        if errs:
            raise ValueError("; ".join(errs))
        spec["external_upstream"] = soc["external_upstream"]
    return spec
