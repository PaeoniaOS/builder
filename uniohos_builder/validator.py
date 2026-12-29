# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Schema and safety-redline validator for PaeoniaOS device.yaml recipes."""

from __future__ import annotations

import json
import os
import re
from typing import Any


def default_schema_path() -> str:
    return os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "schemas",
        "device.schema.json",
    )


def _validate_node(data: Any, schema: dict[str, Any], path: str, errors: list[str]) -> None:
    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(data, dict):
            errors.append(f"{path}: expected object, got {type(data).__name__}")
            return
        for req in schema.get("required", []):
            if req not in data:
                errors.append(f"{path}: missing required key '{req}'")
        props = schema.get("properties", {})
        for k, v in data.items():
            if k in props:
                _validate_node(v, props[k], f"{path}.{k}", errors)
    elif expected_type == "array":
        if not isinstance(data, list):
            errors.append(f"{path}: expected array, got {type(data).__name__}")
            return
        min_items = schema.get("minItems", 0)
        if len(data) < min_items:
            errors.append(f"{path}: requires at least {min_items} item(s)")
        item_schema = schema.get("items")
        if item_schema:
            for idx, item in enumerate(data):
                _validate_node(item, item_schema, f"{path}[{idx}]", errors)
    elif expected_type == "string":
        if not isinstance(data, str):
            errors.append(f"{path}: expected string, got {type(data).__name__}")
            return
        if "const" in schema and data != schema["const"]:
            errors.append(f"{path}: must equal {schema['const']!r} (got {data!r})")
        if "enum" in schema and data not in schema["enum"]:
            errors.append(f"{path}: {data!r} not in allowed {schema['enum']}")
        if "pattern" in schema and not re.match(schema["pattern"], data):
            errors.append(f"{path}: {data!r} does not match {schema['pattern']}")
    elif expected_type == "boolean":
        if not isinstance(data, bool):
            errors.append(f"{path}: expected boolean, got {type(data).__name__}")
            return
        if "const" in schema and data != schema["const"]:
            errors.append(f"{path}: safety invariant requires {schema['const']} (got {data})")
    elif expected_type == "integer":
        if isinstance(data, bool) or not isinstance(data, int):
            errors.append(f"{path}: expected integer, got {type(data).__name__}")
            return
        if "minimum" in schema and data < schema["minimum"]:
            errors.append(f"{path}: {data} < minimum {schema['minimum']}")
        if "maximum" in schema and data > schema["maximum"]:
            errors.append(f"{path}: {data} > maximum {schema['maximum']}")
    elif expected_type == "number":
        if isinstance(data, bool) or not isinstance(data, (int, float)):
            errors.append(f"{path}: expected number, got {type(data).__name__}")
            return
        if "maximum" in schema and data > schema["maximum"]:
            errors.append(f"{path}: {data} > maximum {schema['maximum']}")


_HAUCET_ALLOWED_SUBCOMMANDS = frozenset({
    "online",
    "unpack",
    "partition-info",
    "oeminfo",
    "entropy",
})
_NATIVE_ALLOWED_SUBCOMMANDS = frozenset({
    "inspect",
    "unpack",
    "verify",
    "partition-info",
    "entropy",
})
_DANGEROUS_SUBCMD_PHRASES = (
    "erofs repack",
    "ramdisk repack",
    "flash-script",
)
_DANGEROUS_SUBCMD_WORD_RE = re.compile(r"\b(?:fastboot|vcom|repack|cpio|flash)\b")
_DONOR_CONTAINER_BACKEND = "donor-android-container"


def _is_dangerous_unpacker_subcommand(norm: str) -> bool:
    return any(p in norm for p in _DANGEROUS_SUBCMD_PHRASES) or bool(_DANGEROUS_SUBCMD_WORD_RE.search(norm))


def validate_device_recipe(recipe: dict[str, Any], schema_path: str | None = None) -> list[str]:
    spath = schema_path or default_schema_path()
    with open(spath, "r", encoding="utf-8") as fh:
        schema = json.load(fh)
    errors: list[str] = []
    _validate_node(recipe, schema, "$", errors)

    top_layer = recipe.get("top_layer")
    unpacker = recipe.get("unpacker")
    container_backend = recipe.get("container_backend")
    byof_parts = recipe.get("byof_inputs", {}).get("local_partitions", []) if isinstance(recipe.get("byof_inputs"), dict) else []
    sidecar_obj = recipe.get("sidecar")
    sidecar_enabled = bool(sidecar_obj.get("enabled", False)) if isinstance(sidecar_obj, dict) else False
    sidecar_services = sidecar_obj.get("services", []) if isinstance(sidecar_obj, dict) else []

    if top_layer == "ohos-oss":
        if container_backend == _DONOR_CONTAINER_BACKEND:
            errors.append(
                f"$.container_backend: top_layer 'ohos-oss' forbids donor container backend "
                f"{_DONOR_CONTAINER_BACKEND!r} (use 'waydroid-lepton-oss' or 'none')"
            )
        if unpacker == "haucet-readonly":
            errors.append(
                "$.unpacker: top_layer 'ohos-oss' forbids 'haucet-readonly' donor firmware unpacker dependency (use 'native')"
            )
        if byof_parts:
            errors.append(
                "$.byof_inputs.local_partitions: top_layer 'ohos-oss' requires zero closed-source donor partitions ([])"
            )
        if sidecar_enabled:
            errors.append(
                "$.sidecar.enabled: top_layer 'ohos-oss' requires zero proprietary donor sidecar services (enabled=false)"
            )
        if isinstance(sidecar_services, list) and len(sidecar_services) > 0:
            errors.append(
                "$.sidecar.services: top_layer 'ohos-oss' requires empty sidecar.services ([])"
            )

    if unpacker == "haucet-readonly":
        subcmds = recipe.get("unpacker_subcommands", [])
        if isinstance(subcmds, list):
            for idx, raw_cmd in enumerate(subcmds):
                if not isinstance(raw_cmd, str):
                    continue
                norm = " ".join(raw_cmd.strip().lower().split())
                if _is_dangerous_unpacker_subcommand(norm):
                    errors.append(
                        f"$.unpacker_subcommands[{idx}]: 'haucet-readonly' strictly rejects {raw_cmd!r} "
                        "(read-only allowlist only: online/unpack/partition-info/oeminfo/entropy)"
                    )
                elif norm not in _HAUCET_ALLOWED_SUBCOMMANDS:
                    errors.append(
                        f"$.unpacker_subcommands[{idx}]: {raw_cmd!r} is outside read-only allowlist "
                        f"{sorted(_HAUCET_ALLOWED_SUBCOMMANDS)}"
                    )
    elif unpacker in (None, "native"):
        subcmds = recipe.get("unpacker_subcommands", [])
        if isinstance(subcmds, list):
            for idx, raw_cmd in enumerate(subcmds):
                if not isinstance(raw_cmd, str):
                    continue
                norm = " ".join(raw_cmd.strip().lower().split())
                if _is_dangerous_unpacker_subcommand(norm):
                    errors.append(
                        f"$.unpacker_subcommands[{idx}]: 'native' strictly rejects dangerous write/flash command {raw_cmd!r} "
                        f"(read-only allowlist only: {sorted(_NATIVE_ALLOWED_SUBCOMMANDS)})"
                    )
                elif norm not in _NATIVE_ALLOWED_SUBCOMMANDS:
                    errors.append(
                        f"$.unpacker_subcommands[{idx}]: {raw_cmd!r} is outside native read-only allowlist "
                        f"{sorted(_NATIVE_ALLOWED_SUBCOMMANDS)}"
                    )

    if recipe.get("engineering_stage") == "stage-4":
        selinux = recipe.get("selinux", {})
        model = selinux.get("enforcement_model")
        enforcing_ok = selinux.get("target_mode") == "enforcing" and (
            model == "day-0" or bool(selinux.get("two_stage_boot_done"))
        )
        if not enforcing_ok:
            errors.append("$.selinux: stage-4 requires SELinux enforcing mode (day-0 or two-stage boot)")
        pwr = recipe.get("power", {})
        if float(pwr.get("standby_cpu_budget_pct", 99.0)) > 1.0:
            errors.append("$.power.standby_cpu_budget_pct: stage-4 requires <= 1.0% standby CPU")
    return errors
