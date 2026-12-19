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


def validate_device_recipe(recipe: dict[str, Any], schema_path: str | None = None) -> list[str]:
    spath = schema_path or default_schema_path()
    with open(spath, "r", encoding="utf-8") as fh:
        schema = json.load(fh)
    errors: list[str] = []
    _validate_node(recipe, schema, "$", errors)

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
