# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Input, URL, branch, path, symlink, and external_upstream validators for paeonia-ws."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_LOWER_PART_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_REF_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_FQDN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CTRL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_MIDDLE_DOTS = ("\u00b7", "\u30fb")
_PRIVATE_REPO_SUFFIXES = ("-firmware", "-overlay", "-private", "-dev")
_PRIVATE_REPO_NAMES = frozenset({"qualcomm-common"})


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


def _validate_https_or_ssh_base(remote_base: str) -> str:
    parsed = urlsplit(remote_base)
    if parsed.scheme not in ("https", "ssh"):
        raise ValueError(f"Unsupported URL scheme in remote_base: {remote_base!r}")
    if parsed.query or parsed.fragment or "\\" in remote_base:
        raise ValueError(f"Query, fragment, or backslash forbidden in remote_base: {remote_base!r}")
    netloc = parsed.netloc
    if not netloc:
        raise ValueError(f"Missing host in remote_base: {remote_base!r}")
    hostport = netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if not userinfo or not hostport or _CTRL_OR_WS_RE.search(userinfo):
            raise ValueError(f"Invalid userinfo in remote_base: {remote_base!r}")
    host = hostport
    if ":" in hostport:
        host, port = hostport.rsplit(":", 1)
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            raise ValueError(f"Invalid port in remote_base: {remote_base!r}")
    if not _HOST_RE.match(host):
        raise ValueError(f"Invalid hostname in remote_base: {remote_base!r}")
    path_segs = [seg for seg in parsed.path.split("/") if seg]
    if any(seg in (".", "..") or seg.startswith("-") for seg in path_segs):
        raise ValueError(f"Unsafe path segment in remote_base: {remote_base!r}")
    return remote_base.rstrip("/")


def _validate_remote_base(remote_base: str) -> str:
    if not isinstance(remote_base, str) or not remote_base:
        raise ValueError("remote_base must be non-empty")
    if _CTRL_OR_WS_RE.search(remote_base):
        raise ValueError(f"Whitespace or control character forbidden in remote_base: {remote_base!r}")
    if remote_base.startswith("-"):
        raise ValueError(f"Leading '-' forbidden in remote_base: {remote_base!r}")
    if remote_base.startswith(("https://", "ssh://")):
        return _validate_https_or_ssh_base(remote_base)
    if remote_base.startswith("git@"):
        rest = remote_base[len("git@"):]
        if ":" not in rest or "\\" in remote_base:
            raise ValueError(f"Invalid SCP remote_base (expected git@<host>:<path>): {remote_base!r}")
        host, scp_path = rest.split(":", 1)
        if not _HOST_RE.match(host):
            raise ValueError(f"Invalid SCP host in remote_base: {remote_base!r}")
        if scp_path and (scp_path.startswith("-") or any(seg == ".." for seg in scp_path.split("/"))):
            raise ValueError(f"Unsafe SCP path in remote_base: {remote_base!r}")
        return remote_base.rstrip("/")
    if remote_base.startswith("file:///"):
        if "\\" in remote_base or any(seg == ".." for seg in remote_base[len("file://"):].split("/")):
            raise ValueError(f"Unsafe file:// remote_base: {remote_base!r}")
        norm = remote_base.rstrip("/")
        return "file:///" if norm == "file://" else norm
    if "://" in remote_base or "::" in remote_base:
        raise ValueError(f"Unsupported remote_base protocol: {remote_base!r}")
    if os.path.isdir(remote_base):
        return os.path.abspath(remote_base)
    raise ValueError(
        f"Unsupported remote_base (expected https://, ssh://, git@<host>:<path>, file:///, or existing dir): {remote_base!r}"
    )


def _is_private_repo_segment(segment: str) -> bool:
    clean = segment.strip().lower()
    while clean.endswith(".git"):
        clean = clean[:-4]
    if not clean:
        return False
    return clean in _PRIVATE_REPO_NAMES or clean.endswith(_PRIVATE_REPO_SUFFIXES)


def _url_references_private_repo(parsed_path: str) -> bool:
    norm_path = parsed_path.lower().rstrip("/")
    if norm_path.endswith(".git"):
        norm_path = norm_path[:-4]
    segments = [seg for seg in norm_path.split("/") if seg]
    return any(_is_private_repo_segment(seg) for seg in segments)


def _relative_parts_within_root(root: Path, path: Path, label: str) -> tuple[Path, Path]:
    root_lex = Path(os.path.abspath(str(root)))
    root_res = root.resolve(strict=False)
    if path.is_absolute():
        cand_lex = Path(os.path.normpath(os.path.abspath(str(path))))
        for base in (root_res, root_lex):
            try:
                return root_res, cand_lex.relative_to(base)
            except ValueError:
                continue
        raise ValueError(f"{label} escapes root {root_res}: {path}")
    cand_lex = Path(os.path.normpath(str(root_res / path)))
    try:
        return root_res, cand_lex.relative_to(root_res)
    except ValueError as exc:
        raise ValueError(f"{label} escapes root {root_res}: {path}") from exc


def _reject_symlink_path(path: Path, label: str = "path", *, root: Path | None = None) -> Path:
    if "\x00" in str(path):
        raise ValueError(f"NUL byte forbidden in {label}: {path!r}")
    if root is not None:
        root_res, rel = _relative_parts_within_root(root, path, label)
        cur = root_res
        for part in rel.parts:
            if part in ("", ".", ".."):
                raise ValueError(f"Unsafe path component in {label}: {path}")
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Symlink component rejected in {label}: {cur}")
        try:
            cur.resolve(strict=False).relative_to(root_res)
        except ValueError as exc:
            raise ValueError(f"{label} escapes root {root_res}: {path}") from exc
        return cur
    raw = Path(os.path.abspath(str(path)))
    if raw.is_symlink():
        raise ValueError(f"Symlink target rejected in {label}: {raw}")
    return raw


def _ensure_within_root(root: Path, candidate: Path, label: str) -> None:
    root_res = root.resolve()
    cand_norm = Path(os.path.normpath(str(candidate)))
    try:
        rel = cand_norm.relative_to(root_res)
    except ValueError as exc:
        raise ValueError(f"{label} escapes root {root_res}: {candidate}") from exc
    cur = root_res
    for part in rel.parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"{label} traverses symlink directory: {cur}")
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


def validate_external_upstream(obj: Any, context: str = "soc") -> list[str]:
    """Validate optional federated external_upstream object."""
    errors: list[str] = []
    if not isinstance(obj, dict):
        return [f"{context}.external_upstream: must be an object"]
    allowed = {"org", "repo", "url", "ref", "notes"}
    extra = sorted(set(obj.keys()) - allowed)
    if extra:
        errors.append(f"{context}.external_upstream: unexpected keys {extra}")
    for key in ("org", "repo"):
        val = obj.get(key)
        if (
            not isinstance(val, str)
            or not val.strip()
            or _CTRL_OR_WS_RE.search(val)
            or any(ch in val for ch in _MIDDLE_DOTS)
            or "/" in val
            or "\\" in val
            or ".." in val
        ):
            errors.append(f"{context}.external_upstream.{key}: must be a clean non-empty token")
        elif key == "repo" and _is_private_repo_segment(val):
            errors.append(f"{context}.external_upstream.{key}: references private/firmware repository")
    url = obj.get("url")
    if (
        not isinstance(url, str)
        or not url
        or _CTRL_OR_WS_RE.search(url)
        or any(ch in url for ch in _MIDDLE_DOTS)
        or "\\" in url
        or "?" in url
        or "#" in url
    ):
        errors.append(f"{context}.external_upstream.url: must be a clean https:// URL string")
    else:
        parsed = urlsplit(url)
        decoded_path = unquote(parsed.path)
        if parsed.scheme != "https" or not parsed.hostname or not _FQDN_RE.match(parsed.hostname):
            errors.append(f"{context}.external_upstream.url: must use https:// with a valid hostname")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            errors.append(f"{context}.external_upstream.url: must not contain credentials, query, or fragment")
        if (
            not decoded_path
            or decoded_path.rstrip("/") == ""
            or ".." in parsed.path.split("/")
            or ".." in decoded_path.split("/")
        ):
            errors.append(f"{context}.external_upstream.url: invalid URL path")
        if _url_references_private_repo(decoded_path):
            errors.append(f"{context}.external_upstream.url: must not reference private/firmware repository")
    if "ref" in obj:
        ref = obj["ref"]
        if (
            not isinstance(ref, str)
            or not _REF_NAME_RE.match(ref)
            or any(ch in ref for ch in _MIDDLE_DOTS)
            or ".." in ref
            or "//" in ref
            or "@{" in ref
            or ref.endswith(("/", ".", ".lock"))
        ):
            errors.append(f"{context}.external_upstream.ref: invalid ref {ref!r}")
    if "notes" in obj:
        notes = obj["notes"]
        if not isinstance(notes, str) or _CTRL_RE.search(notes) or any(ch in notes for ch in _MIDDLE_DOTS):
            errors.append(f"{context}.external_upstream.notes: must be a clean string without control chars or middle dots")
    return errors
