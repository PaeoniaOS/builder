# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Zero-dependency declarative YAML/JSON loader for PaeoniaOS device.yaml recipes."""

from __future__ import annotations

import json
from typing import Any


def _parse_scalar(val: str) -> Any:
    val = val.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(x) for x in inner.split(",")]
    try:
        if "." in val:
            return float(val)
        return int(val)
    except ValueError:
        return val


def _strip_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            return line[:idx]
    return line


def _fallback_yaml_parse(text: str) -> dict[str, Any]:
    cleaned: list[tuple[int, str]] = []
    for raw in text.splitlines():
        s = _strip_comment(raw).rstrip()
        if not s.strip() or s.strip() == "---":
            continue
        indent = len(s) - len(s.lstrip(" "))
        cleaned.append((indent, s.strip()))

    def parse_block(pos: int, base_indent: int) -> tuple[Any, int]:
        if pos >= len(cleaned):
            return {}, pos
        is_list = cleaned[pos][1].startswith("- ")
        container: Any = [] if is_list else {}
        while pos < len(cleaned):
            ind, content = cleaned[pos]
            if ind < base_indent:
                break
            if isinstance(container, list):
                if not content.startswith("- "):
                    break
                item_str = content[2:].strip()
                pos += 1
                if not item_str:
                    sub, pos = parse_block(pos, ind + 2)
                    container.append(sub)
                else:
                    container.append(_parse_scalar(item_str))
            else:
                if content.startswith("- ") or ":" not in content:
                    break
                key, rest = content.split(":", 1)
                key = key.strip()
                rest = rest.strip()
                pos += 1
                if not rest:
                    if pos < len(cleaned) and cleaned[pos][0] > ind:
                        sub, pos = parse_block(pos, cleaned[pos][0])
                        container[key] = sub
                    else:
                        container[key] = {}
                else:
                    container[key] = _parse_scalar(rest)
        return container, pos

    result, _ = parse_block(0, 0)
    if not isinstance(result, dict):
        raise ValueError("Top-level YAML recipe must be a mapping")
    return result


def load_recipe(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return json.loads(text)
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            raise ValueError("Top-level recipe must be a mapping")
        return data
    except ImportError:
        return _fallback_yaml_parse(text)
