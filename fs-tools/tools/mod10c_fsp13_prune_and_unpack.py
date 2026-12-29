#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""
dijun #10C FS P1-3 Three-Gate Dead-Asset Pruner & 6 Nested EROFS Unpack/Xattr Audit Engine.

Pure Python 3, zero third-party dependencies. Strictly offline offline tool:
  - NEVER mutates input EROFS images in place.
  - --audit-images: Read-only end-to-end audit across system_b, vendor_b, sys_prod_b, chip_prod_b
    (plus optional super.img / vendor_boot_b.img LP/module accounting) using dump.erofs / fsck.erofs
    (and optional erofs-export accelerator).
  - --apply-plan: Fail-Closed staging pruner & nested EROFS unpacker with SHA-256 verification,
    path-traversal / symlink-escape guards, conflict detection, and xattr / fs_config accounting.

Three Mandatory Gates (+ Gate 1B / Gate 2B Hardening, iterative fixed-point closure, Fail-Closed):
  Gate 1  (ELF Closure): Retained ELF DT_NEEDED / DT_SONAME / dlopen-allowlist / retained symlink refs == 0.
  Gate 1B (HDI Passthrough Closure): Retained host ELF LoadHdiImpl passthrough service naming resolution == 0.
  Gate 2  (Declarative Config & Protection): Retained .cfg/.json/.xml/.para/.rc/.sh/.hcb path/basename/
          service-name refs == 0 AND not matched by immutable system/calibration protected allowlist.
  Gate 2B (ELF .rodata / .abc Ref Guard): Retained host ELF .rodata/.data.rel.ro/.data & .abc string refs
          to candidate .conf/.xml/.json/.cfg/.para/.dac files == 0 (otherwise forced BLOCKED_ELF_REF).
  Gate 3  (Reversible Accounting): Exact size, SHA-256, category, gate justification in prune_manifest.json.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

# ---------------------------------------------------------------------------
# Constants & Immutable Protection Policies
# ---------------------------------------------------------------------------

PARTITION_MOUNT_PREFIX = {
    "system_b": "/system",
    "vendor_b": "/vendor",
    "sys_prod_b": "/sys_prod",
    "chip_prod_b": "/chip_prod",
}

EXPECTED_NESTED_EROFS = {
    "container_engine_r5.erofs": {
        "unpack_policy": "EXTERNAL_ONDEMAND_ONLY",
        "target_prefix": "/vendor/sidecar_optional/container_engine_r5",
        "reason": "Move out of default vendor_b post-fs mount; on-demand only for #11.4/#11.6",
    },
    "camera_os4050_assets.erofs": {
        "unpack_policy": "UNPACK_TO_VENDOR_FLAT",
        "target_prefix": "/vendor/sidecar_camera",
        "reason": "238.46 MiB OS4 camera assets; flatten to eliminate double EROFS PageCache",
    },
    "hyper_fusion.erofs": {
        "unpack_policy": "EXTERNAL_ONDEMAND_ONLY",
        "target_prefix": "/vendor/sidecar_optional/hyper_fusion",
        "reason": "Move out of default vendor_b post-fs mount; on-demand only for #11.4/#11.6",
    },
    "npu_runtime.erofs": {
        "unpack_policy": "UNPACK_TO_VENDOR_FLAT",
        "target_prefix": "/vendor/sidecar_npu",
        "reason": "Flatten 9.82 MiB NPU runtime into vendor_b native dir",
    },
    "sidecar_m4_unified.erofs": {
        "unpack_policy": "UNPACK_TO_VENDOR_FLAT",
        "target_prefix": "/vendor/sidecar_root",
        "reason": "Flatten Bionic Sidecar rootfs; mount via MS_BIND|MS_RDONLY and single file_contexts",
    },
    "uwb_fw.erofs": {
        "unpack_policy": "UNPACK_TO_VENDOR_FLAT",
        "target_prefix": "/vendor/firmware/uwb",
        "reason": "Flatten 1.51 MiB UWB firmware micro-image into vendor_b native dir",
    },
}

# Absolute Hard-Lock Protected Assets (Gate 2 NEVER permits pruning these)
PROTECTED_BASENAMES = {
    "SceneBoard.hap",
    "SystemResources.hap",
    "ArkWebCoreLegacy.hap",
    "ArkWebCore.hap",
    "PaeoniaOSDeviceServices.hap",
    "Settings.hap",
    "fstab.O1_asic",
    "fstab.O1_asic.cal",
    "init.O1_asic.cfg",
    "init.O1_asic.usb.cfg",
    "ueventd.O1_asic.cfg",
    "wfnv_desc_data_6639.bin",
    "launch_hald8_color_camera.sh",
    "dijun_hald8_color_cam_arbiter",
    "dijun_early_hw_once.sh",
    "dijun_oobe_datashare_guard.sh",
    "dijun_onemirror_aod_seed.sh",
    "dijun_onemirror_aod_seed",
    "dijun_oobe_prefs_sync",
    "dijun_oobe_datashare_guard",
    "dijun_opt4_v331_tune_ae.sh",
    "dijun_readahead_stage.sh",
    "dijun_usb3_uasp_automount.sh",
    "dijun_zram_lz4p_setup.sh",
    "dijun_ak3_boot_guard.sh",
    "apply_cs40l26_calibration.sh",
    "clear_misc_bcb_safely.sh",
    "fix_dijun_torch_coldboot.sh",
    "dijun_rtc0_alarm_s2idle_setup.sh",
    "dijun_deep_sleep_rtc_setup.sh",
    # 8/8 calibration isolation & Sidecar critical binaries/configs
    "dijun_sidecar_init",
    "dijun_sensor_calib_runner",
    "dijun_fp_sidecar_bridge",
    "dijun_sec_fp_bridge",
    "init.dijun.sidecar.cfg",
    "init.dijun.security_fp.cfg",
    # Active NFC SN110 configs referenced by libnfc_nci_t001.z.so & libnfc_hal_impl_*.z.so
    "libnfc-nci-sn110.conf",
    "libnfc-nxp-sn110.conf",
    # Active NFC RF config referenced by libnfc_ext_common.z.so & active hotspot NAT script
    "customized_rf_config.json",
    "dijun_hotspot_nat.sh",
}

PROTECTED_PATH_PREFIXES = (
    ("system_b", "/system/app/SceneBoard/"),
    ("system_b", "/system/app/SystemResources/"),
    ("system_b", "/system/app/ArkWebCoreLegacy/"),
    ("system_b", "/system/app/ArkWebCore/"),
    ("system_b", "/system/app/PaeoniaOSDeviceServices/"),
    ("system_b", "/system/app/Settings/"),
    ("system_b", "/system/etc/selinux/"),
    ("vendor_b", "/etc/selinux/"),
    ("vendor_b", "/etc/gnss/"),
    ("vendor_b", "/etc/calibration/"),
    ("vendor_b", "/firmware/"),
    ("vendor_b", "/etc/firmware/"),
    ("vendor_b", "/etc/fstab."),
    ("vendor_b", "/etc/init.O1_asic"),
    ("vendor_b", "/etc/ueventd.O1_asic"),
    # DisplayEngine XMLs (36 files incl. aod_brightness_config.xml, hdr_engine.xml, oeminfo_config.xml)
    ("chip_prod_b", "/etc/display/effect/"),
    # Active HiAI passthrough HDI services & configs (referenced by libhiai_*_proxy_*.z.so / libxpowerservice)
    ("vendor_b", "/etc/hiai/"),
    ("vendor_b", "/etc/param/hiai.para"),
    ("vendor_b", "/lib64/passthrough/libhiai_"),
)

# Extensions protected when under vendor firmware/camera/calibration assets
PROTECTED_FW_EXTS = (".wmfw", ".nb", ".mbn", ".mdt", ".ta")

# Config extensions scanned in Gate 2
CONFIG_SCAN_EXTS = (".cfg", ".json", ".xml", ".para", ".rc", ".sh", ".hcb")

# Config extensions protected by Gate 2B (ELF .rodata / .abc hardcoded ref guard; excludes .om/.omc)
GATE2B_CONFIG_EXTS = (".conf", ".xml", ".json", ".cfg", ".para", ".dac")

# Metadata index files that enumerate the entire filesystem and must NOT be treated
# as runtime consumer references in Gate 2.
METADATA_INDEX_BASENAMES = {
    "super_inode_map.tsv",
    "file_contexts",
    "parameter_contexts",
    "service_contexts",
    "hdf_service_contexts",
    "seapp_contexts",
}

# Forbidden background daemons (Gate E / P3 zero-background contract)
# Note: dijun_smart_aod_daemon is excluded here because it is the event-driven 0Hz poll(-1)
# hardware 1Hz GRAM AOD daemon required in daily mode (stopped automatically in unattended_mode=1).
FORBIDDEN_BG_DAEMONS = {
    "dijun_agentd",
    "dijun-agentd",
    "dijun_dp_workstation_daemon",
    "dijun_hap_installd",
    "dijun_sovereign_daemon",
    "dijun_store_helper",
    "rgm_engine",
    "isulad",
    "dijun_binfmt_register",
}

# Unconditional boot/post-fs container mounts forbidden in main line (#10C / #11.4)
FORBIDDEN_UNCONDITIONAL_MOUNTS = (
    "hyper_fusion.erofs",
    "container_engine_r5.erofs",
)

# Stage-4 G1 Sidecar slimming blacklist (verified byte-identical to phone/ or 0 refs in Sidecar + BSP)
SIDECAR_FORBIDDEN_PAD_AUDIO_XMLS = (
    "vendor/etc/audio/pad/acData/default/voice.xml",
    "vendor/etc/audio/pad/acData/default/voip.xml",
)

SIDECAR_CONFIRMED_DEAD_LIBS = (
    "vendor/lib64/soundfx/libswgamedapaidl.so",
    "vendor/lib64/soundfx/libdlbvolaidl.so",
    "vendor/lib64/hw/geofence_hal.so",
    "vendor/lib64/hw/mtkflp.default.so",
    "vendor/lib64/hw/mtkgeofence.default.so",
    "vendor/lib64/hw/vendor.mediatek.hardware.nvram-impl.so",
    "vendor/lib64/android.hardware.health@1.0.so",
)

SIDECAR_FORBIDDEN_ASSETS = SIDECAR_FORBIDDEN_PAD_AUDIO_XMLS + SIDECAR_CONFIRMED_DEAD_LIBS

# Five Layer-4 isolated workers subject to on-demand / zero-idle-resident gating
L4_ISLAND_DAEMONS = (
    "xring_cam_host",
    "dijun_vpu_bridge",
    "dijun_mali_cl_daemon",
    "misa_sidecar",
    "dijun_npu_bridge",
)


def audit_sidecar_forbidden_assets(relpaths: list[str] | set[str] | tuple[str, ...]) -> list[str]:
    """Return sorted forbidden tablet audio XMLs or confirmed dead Sidecar libs found in relpaths."""
    blocked = set(SIDECAR_FORBIDDEN_ASSETS)
    hits: set[str] = set()
    for raw in relpaths:
        norm = str(raw).replace("\\", "/").lstrip("/")
        if norm in blocked:
            hits.add(norm)
    return sorted(hits)

# Dynamic loader allowlist (VDI/HDI/critical passthrough shared libraries loaded via dlopen)
DEFAULT_DLOPEN_ALLOWLIST = {
    "libdisplay_composer_vdi_impl.z.so",
    "libdisplay_buffer_vdi_impl.z.so",
    "libdijun_mali_hybris.so",
    "libdijun_mali_bionic_shim.so",
    "libEGL_dijun_dual.so",
    "libvulkan_dijun_dual.so",
    "libwifi_hal_hw.z.so",
    "libchipset_vsync.z.so",
    "libtel_call_manager.z.so",
}

ELF_MAGIC = b"\x7fELF"
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
PT_LOAD = 1
PT_DYNAMIC = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6


# ---------------------------------------------------------------------------
# Safe Helpers (NO recursive-remove, strict path hygiene)
# ---------------------------------------------------------------------------

def safe_remove_tree(path: Path) -> None:
    """Safely remove a directory tree without shell recursive-remove (handles 0555 extracted EROFS dirs)."""
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        path.unlink()
        return
    # Top-down pass: make read-only extracted directories writable/traversable first
    for root, dirs, _ in os.walk(path, topdown=True, followlinks=False):
        rp = Path(root)
        try:
            rp.chmod(0o700)
        except OSError:
            pass
        for dn in list(dirs):
            dp = rp / dn
            if not dp.is_symlink():
                try:
                    dp.chmod(0o700)
                except OSError:
                    pass
    for root, dirs, files in os.walk(path, topdown=False, followlinks=False):
        rp = Path(root)
        for fn in files:
            fp = rp / fn
            if not fp.is_symlink():
                try:
                    fp.chmod(0o600)
                except OSError:
                    pass
            fp.unlink()
        for dn in dirs:
            dp = rp / dn
            if dp.is_symlink():
                dp.unlink()
            else:
                dp.rmdir()
    path.rmdir()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def normalize_erofs_path(p: str) -> str:
    if not p:
        return "/"
    if not p.startswith("/"):
        p = "/" + p
    parts: list[str] = []
    for seg in p.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            raise ValueError(f"Path traversal segment '..' rejected: {p}")
        parts.append(seg)
    return "/" + "/".join(parts)


def validate_safe_relpath(p: str) -> str:
    """Reject traversal, NUL bytes, leading slashes, or unsafe components."""
    if not p or "\x00" in p:
        raise ValueError(f"Empty or NUL-containing path rejected: {p!r}")
    if p.startswith("/"):
        raise ValueError(f"Absolute path not permitted where relative expected: {p!r}")
    parts = p.split("/")
    for seg in parts:
        if seg in ("", ".", ".."):
            raise ValueError(f"Unsafe path component {seg!r} in {p!r}")
    return "/".join(parts)


def check_no_symlink_components(base: Path, rel_path: str) -> Path:
    """Resolve rel_path strictly inside base with ZERO symlink traversal."""
    clean_rel = validate_safe_relpath(rel_path)
    base_real = base.resolve()
    cur = base_real
    for seg in clean_rel.split("/"):
        cur = cur / seg
        if cur.is_symlink():
            raise ValueError(f"Symlink escape/component blocked: {cur}")
    try:
        cur.relative_to(base_real)
    except ValueError as exc:
        raise ValueError(f"Resolved path escapes base {base_real}: {cur}") from exc
    return cur


def full_mount_path(partition: str, part_path: str) -> str:
    """Return runtime mount-prefixed path (avoiding /system/system doubling)."""
    pfx = PARTITION_MOUNT_PREFIX.get(partition, "")
    norm = normalize_erofs_path(part_path)
    if not pfx:
        return norm
    if partition == "system_b" and (norm == "/system" or norm.startswith("/system/")):
        return norm
    if norm == "/":
        return pfx
    return pfx + norm


# ---------------------------------------------------------------------------
# Pure Python ELF64 / ELF32 Dynamic Section Parser (Gate 1)
# ---------------------------------------------------------------------------

def parse_elf_dynamic_bytes(data: bytes) -> tuple[bool, int, str | None, list[str]]:
    """
    Parse an ELF32/ELF64 binary in memory and return (is_elf, ei_class, soname, dt_needed_list).
    ei_class is 1 (ELF32) or 2 (ELF64).
    Uses SHT_DYNAMIC + SHT_STRTAB first, falling back to PT_DYNAMIC + PT_LOAD vaddr mapping.
    Zero external process overhead.
    """
    if len(data) < 52 or data[:4] != ELF_MAGIC:
        return False, 0, None, []

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return False, 0, None, []

    endian = "<" if ei_data == 1 else ">"

    # Helper to read NUL-terminated string from strtab slice
    def read_cstr(blob: bytes, off: int) -> str:
        if off < 0 or off >= len(blob):
            return ""
        end = blob.find(b"\x00", off)
        if end < 0:
            end = len(blob)
        return blob[off:end].decode("utf-8", errors="replace")

    if ei_class == 2:
        if len(data) < 64:
            return True, 2, None, []
        e_phoff, e_shoff = struct.unpack_from(endian + "QQ", data, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(endian + "HHHH", data, 54)
        # 1) Try section headers first (most exact)
        if e_shoff and e_shnum and e_shentsize >= 64 and e_shoff + e_shnum * e_shentsize <= len(data):
            sections = []
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                sh_type = struct.unpack_from(endian + "I", data, off + 4)[0]
                sh_offset, sh_size = struct.unpack_from(endian + "QQ", data, off + 24)
                sh_link = struct.unpack_from(endian + "I", data, off + 40)[0]
                sections.append((sh_type, sh_offset, sh_size, sh_link))
            for sh_type, sh_offset, sh_size, sh_link in sections:
                if sh_type == SHT_DYNAMIC and sh_link < len(sections):
                    st_type, st_off, st_sz, _ = sections[sh_link]
                    if st_type == SHT_STRTAB and st_off + st_sz <= len(data) and sh_offset + sh_size <= len(data):
                        strtab = data[st_off:st_off + st_sz]
                        soname: str | None = None
                        needed: list[str] = []
                        pos = sh_offset
                        end = sh_offset + sh_size
                        while pos + 16 <= end:
                            d_tag, d_val = struct.unpack_from(endian + "qQ", data, pos)
                            pos += 16
                            if d_tag == DT_NULL:
                                break
                            if d_tag == DT_NEEDED:
                                s = read_cstr(strtab, d_val)
                                if s:
                                    needed.append(s)
                            elif d_tag == DT_SONAME:
                                s = read_cstr(strtab, d_val)
                                if s:
                                    soname = s
                        return True, 2, soname, needed

        # 2) Fallback: PT_DYNAMIC + PT_LOAD vaddr->offset translation (stripped section table)
        if e_phoff and e_phnum and e_phentsize >= 56 and e_phoff + e_phnum * e_phentsize <= len(data):
            loads: list[tuple[int, int, int]] = []
            dyn_off = 0
            dyn_sz = 0
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                p_type = struct.unpack_from(endian + "I", data, off)[0]
                p_offset, p_vaddr = struct.unpack_from(endian + "QQ", data, off + 8)
                p_filesz = struct.unpack_from(endian + "Q", data, off + 32)[0]
                if p_type == PT_LOAD and p_filesz > 0:
                    loads.append((p_vaddr, p_filesz, p_offset))
                elif p_type == PT_DYNAMIC:
                    dyn_off, dyn_sz = p_offset, p_filesz
            if dyn_off and dyn_sz and dyn_off + dyn_sz <= len(data):
                strtab_va = None
                strsz = 0
                needed_offs: list[int] = []
                soname_off: int | None = None
                pos = dyn_off
                end = dyn_off + dyn_sz
                while pos + 16 <= end:
                    d_tag, d_val = struct.unpack_from(endian + "qQ", data, pos)
                    pos += 16
                    if d_tag == DT_NULL:
                        break
                    if d_tag == DT_STRTAB:
                        strtab_va = d_val
                    elif d_tag == DT_STRSZ:
                        strsz = d_val
                    elif d_tag == DT_NEEDED:
                        needed_offs.append(d_val)
                    elif d_tag == DT_SONAME:
                        soname_off = d_val
                if strtab_va is not None and strsz > 0:
                    st_file_off = None
                    for va, fsz, foff in loads:
                        if va <= strtab_va < va + fsz:
                            st_file_off = foff + (strtab_va - va)
                            break
                    if st_file_off is not None and st_file_off + strsz <= len(data):
                        strtab = data[st_file_off:st_file_off + strsz]
                        needed = [read_cstr(strtab, o) for o in needed_offs if read_cstr(strtab, o)]
                        soname = read_cstr(strtab, soname_off) if soname_off is not None else None
                        return True, 2, soname or None, needed
        return True, 2, None, []

    # ELF32
    e_phoff, e_shoff = struct.unpack_from(endian + "II", data, 28)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(endian + "HHHH", data, 42)
    if e_shoff and e_shnum and e_shentsize >= 40 and e_shoff + e_shnum * e_shentsize <= len(data):
        sections = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            sh_type = struct.unpack_from(endian + "I", data, off + 4)[0]
            sh_offset, sh_size = struct.unpack_from(endian + "II", data, off + 16)
            sh_link = struct.unpack_from(endian + "I", data, off + 24)[0]
            sections.append((sh_type, sh_offset, sh_size, sh_link))
        for sh_type, sh_offset, sh_size, sh_link in sections:
            if sh_type == SHT_DYNAMIC and sh_link < len(sections):
                st_type, st_off, st_sz, _ = sections[sh_link]
                if st_type == SHT_STRTAB and st_off + st_sz <= len(data) and sh_offset + sh_size <= len(data):
                    strtab = data[st_off:st_off + st_sz]
                    soname = None
                    needed = []
                    pos = sh_offset
                    end = sh_offset + sh_size
                    while pos + 8 <= end:
                        d_tag, d_val = struct.unpack_from(endian + "iI", data, pos)
                        pos += 8
                        if d_tag == DT_NULL:
                            break
                        if d_tag == DT_NEEDED:
                            s = read_cstr(strtab, d_val)
                            if s:
                                needed.append(s)
                        elif d_tag == DT_SONAME:
                            s = read_cstr(strtab, d_val)
                            if s:
                                soname = s
                    return True, 1, soname, needed

    # ELF32 Fallback: PT_DYNAMIC + PT_LOAD vaddr->offset translation (stripped section table)
    if e_phoff and e_phnum and e_phentsize >= 32 and e_phoff + e_phnum * e_phentsize <= len(data):
        loads32: list[tuple[int, int, int]] = []
        dyn_off32 = 0
        dyn_sz32 = 0
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(endian + "IIIII", data, off)
            if p_type == PT_LOAD and p_filesz > 0:
                loads32.append((p_vaddr, p_filesz, p_offset))
            elif p_type == PT_DYNAMIC:
                dyn_off32, dyn_sz32 = p_offset, p_filesz
        if dyn_off32 and dyn_sz32 and dyn_off32 + dyn_sz32 <= len(data):
            strtab_va32: int | None = None
            strsz32 = 0
            needed_offs32: list[int] = []
            soname_off32: int | None = None
            pos = dyn_off32
            end = dyn_off32 + dyn_sz32
            while pos + 8 <= end:
                d_tag, d_val = struct.unpack_from(endian + "iI", data, pos)
                pos += 8
                if d_tag == DT_NULL:
                    break
                if d_tag == DT_STRTAB:
                    strtab_va32 = d_val
                elif d_tag == DT_STRSZ:
                    strsz32 = d_val
                elif d_tag == DT_NEEDED:
                    needed_offs32.append(d_val)
                elif d_tag == DT_SONAME:
                    soname_off32 = d_val
            if strtab_va32 is not None and strsz32 > 0:
                st_file_off32: int | None = None
                for va, fsz, foff in loads32:
                    if va <= strtab_va32 < va + fsz:
                        st_file_off32 = foff + (strtab_va32 - va)
                        break
                if st_file_off32 is not None and st_file_off32 + strsz32 <= len(data):
                    strtab = data[st_file_off32:st_file_off32 + strsz32]
                    needed = [read_cstr(strtab, o) for o in needed_offs32 if read_cstr(strtab, o)]
                    soname = read_cstr(strtab, soname_off32) if soname_off32 is not None else None
                    return True, 1, soname or None, needed
    return True, 1, None, []


def parse_elf_dynamic_file(path: Path) -> tuple[bool, int, str | None, list[str]]:
    try:
        with path.open("rb") as f:
            hdr = f.read(4)
            if hdr != ELF_MAGIC:
                return False, 0, None, []
            f.seek(0)
            data = f.read()
        return parse_elf_dynamic_bytes(data)
    except OSError:
        return False, 0, None, []


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class FileEntry:
    partition: str
    path: str                  # partition-relative canonical path starting with /
    ftype: str                 # reg | dir | lnk | other
    mode: int                  # octal mode int, e.g. 0o100755
    uid: int
    gid: int
    size: int
    sha256: str                # "-" for non-reg
    selinux_ctx: str           # "-" if absent
    link_target: str           # "-" for non-lnk
    nid: int = 0
    local_file: Path | None = None
    is_elf: bool = False
    elf_class: int = 0
    soname: str | None = None
    dt_needed: list[str] = field(default_factory=list)

    @property
    def full_path(self) -> str:
        return full_mount_path(self.partition, self.path)

    @property
    def basename(self) -> str:
        return os.path.basename(self.path.rstrip("/")) or "/"

    @property
    def is_executable(self) -> bool:
        return self.ftype == "reg" and bool(self.mode & 0o111)


# ---------------------------------------------------------------------------
# EROFS Inspection Backends (dump.erofs + fsck.erofs + optional erofs-export)
# ---------------------------------------------------------------------------

def run_tool(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    if check and proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n{err}")
    return proc


def inspect_erofs_superblock(dump_erofs: Path, img_path: Path) -> dict[str, Any]:
    s_out = run_tool([str(dump_erofs), "-s", str(img_path)]).stdout.decode("utf-8", errors="replace")
    st_out = run_tool([str(dump_erofs), "-S", str(img_path)]).stdout.decode("utf-8", errors="replace")

    info: dict[str, Any] = {
        "image": str(img_path.name),
        "file_bytes": img_path.stat().st_size,
    }
    for line in s_out.splitlines():
        if ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        if k == "Filesystem magic number":
            info["magic"] = v
        elif k == "Filesystem blocksize":
            info["blocksize"] = int(v)
        elif k == "Filesystem blocks":
            info["blocks"] = int(v)
        elif k == "Filesystem inode count":
            info["inode_count"] = int(v)
        elif k == "Filesystem compr_algs":
            info["compr_algs"] = v
        elif k == "Filesystem incompatible features":
            info["incompat_features"] = v
        elif k == "Filesystem UUID":
            info["uuid"] = v

    for line in st_out.splitlines():
        if ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        if k == "Filesystem total file count":
            info["total_file_count"] = int(v)
        elif k == "Filesystem regular file count":
            info["regular_file_count"] = int(v)
        elif k == "Filesystem directory count":
            info["directory_count"] = int(v)
        elif k == "Filesystem symlink file count":
            info["symlink_file_count"] = int(v)
        elif k == "Filesystem total original file size":
            info["total_original_bytes"] = int(v.split()[0])
        elif k == "Filesystem total file size":
            info["total_ondisk_bytes"] = int(v.split()[0])
        elif k == "Filesystem compress rate":
            info["compress_rate"] = v

    if info.get("magic") != "0xE0F5E1E2":
        raise RuntimeError(f"Invalid EROFS magic on {img_path}: {info.get('magic')}")
    return info


def parse_erofs_export_tsv(partition: str, tsv_path: Path, extract_root: Path | None) -> list[FileEntry]:
    entries: list[FileEntry] = []
    with tsv_path.open("r", encoding="utf-8") as fp:
        header = fp.readline()
        if not header:
            return entries
        for raw in fp:
            cols = raw.rstrip("\n").split("\t")
            if len(cols) < 16:
                continue
            path = normalize_erofs_path(bytes.fromhex(cols[0]).decode("utf-8", errors="surrogateescape"))
            nid = int(cols[1]) if cols[1].isdigit() else 0
            ftype = cols[2]
            mode = int(cols[3], 8)
            uid = int(cols[4])
            gid = int(cols[5])
            size = int(cols[7])
            sha = cols[14]
            link_target = "-"
            if cols[15] != "-":
                link_target = bytes.fromhex(cols[15]).decode("utf-8", errors="surrogateescape")
            scon = "-"
            if cols[13] and cols[13] != "-":
                for pair in cols[13].split(","):
                    if "=" in pair:
                        kh, vh = pair.split("=", 1)
                        try:
                            k = bytes.fromhex(kh).decode("ascii", errors="ignore")
                            if k == "security.selinux":
                                scon = bytes.fromhex(vh).decode("utf-8", errors="ignore").rstrip("\x00")
                        except ValueError:
                            pass
            local_f: Path | None = None
            if extract_root is not None and ftype == "reg" and path != "/":
                cand = extract_root / path.lstrip("/")
                if cand.is_file() and not cand.is_symlink():
                    local_f = cand
            entries.append(FileEntry(
                partition=partition,
                path=path,
                ftype=ftype,
                mode=mode,
                uid=uid,
                gid=gid,
                size=size,
                sha256=sha,
                selinux_ctx=scon,
                link_target=link_target,
                nid=nid,
                local_file=local_f,
            ))
    return entries


class ErofsOnDiskReader:
    """
    Pure-Python EROFS on-disk inode metadata & security.selinux xattr reader
    aligned with Linux fs/erofs/erofs_fs.h (zero external erofs-export dependency).
    """

    EROFS_SUPER_OFFSET = 1024
    EROFS_MAGIC = 0xE0F5E1E2
    EROFS_XATTR_INDEX_SECURITY = 6

    def __init__(self, img_path: Path) -> None:
        self._fp = img_path.open("rb")
        self._img_size = img_path.stat().st_size
        self._valid = False
        self._blksz = 4096
        self._meta_off = 0
        self._xattr_off = 0
        self._prefixes: list[tuple[int, bytes]] = []
        self._init_superblock()

    def close(self) -> None:
        try:
            self._fp.close()
        except OSError:
            pass

    def __enter__(self) -> "ErofsOnDiskReader":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _init_superblock(self) -> None:
        if self._img_size < self.EROFS_SUPER_OFFSET + 128:
            return
        self._fp.seek(self.EROFS_SUPER_OFFSET)
        sb = self._fp.read(128)
        if len(sb) < 128:
            return
        magic = struct.unpack_from("<I", sb, 0)[0]
        if magic != self.EROFS_MAGIC:
            return
        blkszbits = sb[12]
        if blkszbits < 9 or blkszbits > 16:
            return
        self._blksz = 1 << blkszbits
        meta_blkaddr, xattr_blkaddr = struct.unpack_from("<II", sb, 40)
        self._meta_off = meta_blkaddr * self._blksz
        self._xattr_off = xattr_blkaddr * self._blksz
        pfx_cnt = sb[91]
        pfx_start = struct.unpack_from("<I", sb, 92)[0]
        if pfx_cnt > 0:
            pos = self._meta_off + (pfx_start << 2)
            for _ in range(pfx_cnt):
                if pos + 2 > self._img_size:
                    break
                self._fp.seek(pos)
                sz = struct.unpack("<H", self._fp.read(2))[0]
                if sz < 1 or pos + 2 + sz > self._img_size:
                    break
                body = self._fp.read(sz)
                self._prefixes.append((body[0], body[1:]))
                pos += (2 + sz + 3) & ~3
        self._valid = True

    def _read_xattr_entry(self, off: int) -> tuple[tuple[int, bytes, bytes] | None, int]:
        if off < 0 or off + 4 > self._img_size:
            return None, 0
        self._fp.seek(off)
        hdr = self._fp.read(4)
        if len(hdr) < 4:
            return None, 0
        nlen, nidx, vsz = struct.unpack("<BBH", hdr)
        if off + 4 + nlen + vsz > self._img_size:
            return None, 0
        raw = self._fp.read(nlen + vsz)
        if len(raw) < nlen + vsz:
            return None, 0
        name = raw[:nlen]
        val = raw[nlen:nlen + vsz]
        if nidx & 0x80:
            pidx = nidx & 0x7F
            if pidx < len(self._prefixes):
                base_idx, infix = self._prefixes[pidx]
                nidx = base_idx
                name = infix + name
        step = (4 + nlen + vsz + 3) & ~3
        return (nidx, name, val), step

    def read_inode_meta_and_selinux(self, nid: int) -> tuple[int, int, int, int, str]:
        """Return (mode_full, uid, gid, size, selinux_ctx) directly from EROFS inode."""
        if not self._valid or nid < 0:
            return 0, 0, 0, 0, "-"
        iloc = self._meta_off + (nid << 5)
        if iloc + 32 > self._img_size:
            return 0, 0, 0, 0, "-"
        self._fp.seek(iloc)
        head32 = self._fp.read(32)
        if len(head32) < 32:
            return 0, 0, 0, 0, "-"
        i_fmt, i_xcnt, i_mode = struct.unpack_from("<HHH", head32, 0)
        is_ext = bool(i_fmt & 1)
        if is_ext:
            if iloc + 64 > self._img_size:
                return 0, 0, 0, 0, "-"
            rest32 = self._fp.read(32)
            if len(rest32) < 32:
                return 0, 0, 0, 0, "-"
            full64 = head32 + rest32
            size = struct.unpack_from("<Q", full64, 8)[0]
            uid, gid = struct.unpack_from("<II", full64, 24)
            inode_sz = 64
        else:
            size = struct.unpack_from("<I", head32, 8)[0]
            uid, gid = struct.unpack_from("<HH", head32, 24)
            inode_sz = 32

        scon = "-"
        if i_xcnt > 0:
            ibody_sz = 12 + 4 * (i_xcnt - 1)
            xbase = iloc + inode_sz
            if xbase + 12 <= self._img_size:
                self._fp.seek(xbase)
                ibh = self._fp.read(12)
                if len(ibh) == 12:
                    shared_cnt = ibh[4]
                    if xbase + 12 + shared_cnt * 4 <= self._img_size:
                        s_ids = (
                            struct.unpack(f"<{shared_cnt}I", self._fp.read(shared_cnt * 4))
                            if shared_cnt
                            else ()
                        )
                        for sid in s_ids:
                            ent, _ = self._read_xattr_entry(self._xattr_off + (sid << 2))
                            if ent and ent[0] == self.EROFS_XATTR_INDEX_SECURITY and ent[1] == b"selinux":
                                scon = ent[2].decode("utf-8", errors="ignore").rstrip("\x00") or "-"
                                break
                    if scon == "-":
                        pos = xbase + 12 + shared_cnt * 4
                        end = min(xbase + ibody_sz, self._img_size)
                        while pos + 4 <= end:
                            ent, step = self._read_xattr_entry(pos)
                            if not ent or step <= 0:
                                break
                            if ent[0] == self.EROFS_XATTR_INDEX_SECURITY and ent[1] == b"selinux":
                                scon = ent[2].decode("utf-8", errors="ignore").rstrip("\x00") or "-"
                                break
                            pos += step
        return i_mode, uid, gid, size, scon


def walk_erofs_via_dump_and_extract(
    partition: str,
    dump_erofs: Path,
    img_path: Path,
    extract_root: Path,
) -> list[FileEntry]:
    """Pure dump.erofs + pure-Python EROFS xattr/inode reader fallback (zero erofs-export dependency)."""
    entries: list[FileEntry] = []
    queue = ["/"]
    visited: set[str] = set()

    def parse_meta_block(text: str) -> tuple[int, int, int, int, int]:
        nid = 0
        size = 0
        uid = 0
        gid = 0
        mode = 0o644
        for ln in text.splitlines():
            m_sz = re.search(r"Size:\s*(\d+)", ln)
            if m_sz:
                size = int(m_sz.group(1))
            m_nid = re.search(r"NID:\s*(\d+)", ln)
            if m_nid:
                nid = int(m_nid.group(1))
            m_ug = re.search(r"Uid:\s*(\d+)\s+Gid:\s*(\d+)\s+Access:\s*([0-7]+)", ln)
            if m_ug:
                uid = int(m_ug.group(1))
                gid = int(m_ug.group(2))
                mode = int(m_ug.group(3), 8)
        return nid, size, uid, gid, mode

    with ErofsOnDiskReader(img_path) as erdr:
        while queue:
            cur_dir = queue.pop(0)
            if cur_dir in visited:
                continue
            visited.add(cur_dir)
            out = run_tool([str(dump_erofs), "--ls", f"--path={cur_dir}", str(img_path)]).stdout.decode(
                "utf-8", errors="replace"
            )
            d_nid, d_size, d_uid, d_gid, d_mode = parse_meta_block(out)
            r_mode, r_uid, r_gid, r_size, d_scon = erdr.read_inode_meta_and_selinux(d_nid)
            entries.append(FileEntry(
                partition=partition,
                path=cur_dir,
                ftype="dir",
                mode=r_mode if r_mode else (0o040000 | d_mode),
                uid=r_uid if r_mode else d_uid,
                gid=r_gid if r_mode else d_gid,
                size=r_size if r_mode else d_size,
                sha256="-",
                selinux_ctx=d_scon,
                link_target="-",
                nid=d_nid,
            ))
            in_table = False
            for ln in out.splitlines():
                if ln.strip().startswith("NID ") and "FILENAME" in ln:
                    in_table = True
                    continue
                if not in_table or not ln.strip():
                    continue
                m = re.match(r"^\s*(\d+)\s+(\d+)\s+(.+)$", ln)
                if not m:
                    continue
                c_nid = int(m.group(1))
                c_type = int(m.group(2))
                c_name = m.group(3)
                if c_name in (".", ".."):
                    continue
                child_path = normalize_erofs_path(cur_dir.rstrip("/") + "/" + c_name)
                if c_type == 2:
                    queue.append(child_path)
                elif c_type == 1:
                    f_mode, f_uid, f_gid, f_size, f_scon = erdr.read_inode_meta_and_selinux(c_nid)
                    if not f_mode:
                        info_out = run_tool([str(dump_erofs), f"--path={child_path}", str(img_path)]).stdout.decode(
                            "utf-8", errors="replace"
                        )
                        _, f_size, f_uid, f_gid, p_mode = parse_meta_block(info_out)
                        f_mode = 0o100000 | p_mode
                    local_f = extract_root / child_path.lstrip("/")
                    sha = sha256_file(local_f) if local_f.is_file() and not local_f.is_symlink() else "-"
                    entries.append(FileEntry(
                        partition=partition,
                        path=child_path,
                        ftype="reg",
                        mode=f_mode,
                        uid=f_uid,
                        gid=f_gid,
                        size=f_size,
                        sha256=sha,
                        selinux_ctx=f_scon,
                        link_target="-",
                        nid=c_nid,
                        local_file=local_f if local_f.is_file() and not local_f.is_symlink() else None,
                    ))
                elif c_type == 7:
                    l_mode, l_uid, l_gid, l_size, l_scon = erdr.read_inode_meta_and_selinux(c_nid)
                    local_l = extract_root / child_path.lstrip("/")
                    target = os.readlink(local_l) if local_l.is_symlink() else "-"
                    entries.append(FileEntry(
                        partition=partition,
                        path=child_path,
                        ftype="lnk",
                        mode=l_mode if l_mode else 0o120777,
                        uid=l_uid,
                        gid=l_gid,
                        size=l_size if l_mode else len(target),
                        sha256="-",
                        selinux_ctx=l_scon,
                        link_target=target,
                        nid=c_nid,
                    ))
    return entries


def scan_staged_directory(
    partition: str,
    root_dir: Path,
    xattr_map: dict[str, str] | None = None,
) -> list[FileEntry]:
    """Scan a plain directory tree (for unit tests and staged verification)."""
    entries: list[FileEntry] = []
    root_real = root_dir.resolve()
    xmap = xattr_map or {}
    for cur_root, dirs, files in os.walk(root_real, followlinks=False):
        dirs.sort()
        files.sort()
        cp = Path(cur_root)
        rel_dir = "/" if cp == root_real else "/" + cp.relative_to(root_real).as_posix()
        st_d = cp.lstat()
        entries.append(FileEntry(
            partition=partition,
            path=rel_dir,
            ftype="dir",
            mode=stat.S_IFMT(st_d.st_mode) | stat.S_IMODE(st_d.st_mode),
            uid=st_d.st_uid,
            gid=st_d.st_gid,
            size=st_d.st_size,
            sha256="-",
            selinux_ctx=xmap.get(rel_dir, "u:object_r:vendor_file:s0" if partition == "vendor_b" else "u:object_r:system_file:s0"),
            link_target="-",
        ))
        for fn in files:
            fp = cp / fn
            rel_f = "/" + fp.relative_to(root_real).as_posix()
            st_f = fp.lstat()
            if stat.S_ISLNK(st_f.st_mode):
                entries.append(FileEntry(
                    partition=partition,
                    path=rel_f,
                    ftype="lnk",
                    mode=st_f.st_mode,
                    uid=st_f.st_uid,
                    gid=st_f.st_gid,
                    size=st_f.st_size,
                    sha256="-",
                    selinux_ctx=xmap.get(rel_f, "u:object_r:vendor_file:s0"),
                    link_target=os.readlink(fp),
                ))
            elif stat.S_ISREG(st_f.st_mode):
                entries.append(FileEntry(
                    partition=partition,
                    path=rel_f,
                    ftype="reg",
                    mode=st_f.st_mode,
                    uid=st_f.st_uid,
                    gid=st_f.st_gid,
                    size=st_f.st_size,
                    sha256=sha256_file(fp),
                    selinux_ctx=xmap.get(rel_f, "u:object_r:vendor_file:s0"),
                    link_target="-",
                    local_file=fp,
                ))
        for dn in list(dirs):
            dp = cp / dn
            if dp.is_symlink():
                dirs.remove(dn)
                rel_l = "/" + dp.relative_to(root_real).as_posix()
                st_l = dp.lstat()
                entries.append(FileEntry(
                    partition=partition,
                    path=rel_l,
                    ftype="lnk",
                    mode=st_l.st_mode,
                    uid=st_l.st_uid,
                    gid=st_l.st_gid,
                    size=st_l.st_size,
                    sha256="-",
                    selinux_ctx=xmap.get(rel_l, "u:object_r:vendor_file:s0"),
                    link_target=os.readlink(dp),
                ))
    return entries


# ---------------------------------------------------------------------------
# Sparse super.img LP Metadata & vendor_boot_b .ko Overlap Reader (Read-Only)
# ---------------------------------------------------------------------------

def read_super_lp_summary(super_img: Path, scratch_dir: Path) -> dict[str, Any]:
    """Read Android sparse super.img first 2 MiB to inspect LP partition sizes via lpdump (zero 8GB copy)."""
    if not super_img.is_file():
        return {"present": False}
    lpdump = shutil.which("lpdump")
    if not lpdump:
        return {"present": True, "lpdump_available": False}

    hdr_bin = scratch_dir / "super_lp_head.bin"
    want_bytes = 2 * 1024 * 1024
    with super_img.open("rb") as f:
        magic_hdr = f.read(28)
        if len(magic_hdr) < 28:
            return {"present": True, "error": "truncated"}
        magic, major, minor, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, _ = struct.unpack(
            "<IHHHHIIII", magic_hdr
        )
        if magic == 0xED26FF3A:
            f.seek(file_hdr_sz)
            out = bytearray()
            for _ in range(total_chunks):
                if len(out) >= want_bytes:
                    break
                ch = f.read(chunk_hdr_sz)
                if len(ch) < 12:
                    break
                ctype, _, c_blks, tot_sz = struct.unpack("<HHII", ch[:12])
                data_sz = tot_sz - chunk_hdr_sz
                byte_len = c_blks * blk_sz
                need = min(byte_len, want_bytes - len(out))
                if ctype == 0xCAC1:  # RAW
                    raw = f.read(need)
                    out.extend(raw)
                    rem = data_sz - len(raw)
                    if rem > 0:
                        f.seek(rem, os.SEEK_CUR)
                elif ctype == 0xCAC2:  # FILL
                    pat = f.read(4)
                    reps = (need + 3) // 4
                    out.extend((pat * reps)[:need])
                    if data_sz > 4:
                        f.seek(data_sz - 4, os.SEEK_CUR)
                elif ctype == 0xCAC3:  # DONT_CARE
                    out.extend(b"\x00" * need)
                    if data_sz > 0:
                        f.seek(data_sz, os.SEEK_CUR)
                else:
                    if data_sz > 0:
                        f.seek(data_sz, os.SEEK_CUR)
            hdr_bin.write_bytes(bytes(out))
        else:
            f.seek(0)
            hdr_bin.write_bytes(f.read(want_bytes))

    proc = run_tool([lpdump, "--slot=1", str(hdr_bin)], check=False)
    if proc.returncode != 0:
        return {"present": True, "lpdump_rc": proc.returncode}

    txt = proc.stdout.decode("utf-8", errors="replace")
    parts: dict[str, int] = {}
    cur_name: str | None = None
    for ln in txt.splitlines():
        s = ln.strip()
        if s.startswith("Name:"):
            cur_name = s.split(":", 1)[1].strip()
        elif s.startswith("Extents:") and cur_name:
            pass
        elif cur_name and " linear " in s:
            m = re.search(r"(\d+)\s+\.\.\s+(\d+)\s+linear\b", s)
            if m:
                start_sec = int(m.group(1))
                end_sec = int(m.group(2))
                parts[cur_name] = parts.get(cur_name, 0) + (end_sec - start_sec + 1) * 512
    container_b = parts.get("container_hmos_b", 0)
    return {
        "present": True,
        "slot1_partitions_bytes": parts,
        "container_hmos_b_bytes": container_b,
        "container_hmos_b_reclaimable_bytes": max(0, container_b - 4096) if container_b > 4096 else 0,
        "vendor_dlkm_b_bytes": parts.get("vendor_dlkm_b", 0),
    }


# ---------------------------------------------------------------------------
# Candidate Discovery & Immutable Protection Checks
# ---------------------------------------------------------------------------

def check_protected_asset(entry: FileEntry) -> str | None:
    """Return non-None reason string if entry is on the immutable protected allowlist."""
    if entry.basename in PROTECTED_BASENAMES:
        return f"PROTECTED_BASENAME:{entry.basename}"
    for part, pfx in PROTECTED_PATH_PREFIXES:
        if entry.partition == part and (entry.path.startswith(pfx) or entry.full_path.startswith(pfx)):
            return f"PROTECTED_PREFIX:{part}:{pfx}"
    if entry.partition == "vendor_b":
        lower = entry.path.lower()
        if any(lower.endswith(ext) for ext in PROTECTED_FW_EXTS):
            if not entry.path.startswith("/container_vendor/"):
                return f"PROTECTED_HW_FW_OR_NB:{entry.path}"
        if "/isp_firmware" in lower or "cs35l45" in lower or "cs40l26" in lower:
            return f"PROTECTED_AUDIO_OR_ISP_FW:{entry.path}"
    return None


def classify_prune_candidate(entry: FileEntry, extra_candidates: set[tuple[str, str]]) -> tuple[str, str] | None:
    """
    Identify candidate dead assets aligned with FS P1-3 (G1/G2/G3).
    Returns (gate_group, candidate_reason) or None if not a candidate.
    """
    if entry.ftype != "reg":
        return None
    p = entry.path
    part = entry.partition
    base = entry.basename
    lower = p.lower()

    if (part, p) in extra_candidates or (part, entry.full_path) in extra_candidates:
        return ("CUSTOM_CANDIDATE", "explicit_candidate_list")

    # G1: Kirin / Legacy Container / Bisheng GPU compiler / vendor HAPs
    if part == "vendor_b":
        if p.startswith("/container_vendor/"):
            return ("G1_KIRIN_CONTAINER_SPEC", "Legacy Kirin container_vendor directory")
        if "libbisheng" in lower:
            return ("G1_KIRIN_BISHENG_GPU", "Kirin Maleoon/Bisheng GPU compiler unused on Mali-G925")
        if p.endswith(".hap"):
            return ("G1_VENDOR_LEGACY_HAP", "Legacy Kirin companion/factory HAP under /vendor")

    if part == "sys_prod_b":
        if p.startswith("/container_vendor/"):
            return ("G1_SYS_PROD_CONTAINER_SPEC", "Legacy Kirin container_vendor residual under sys_prod_b")

    # G2: Huawei DaVinci / Kirin HiAI .om/.omc models & HiAI dead service stack
    if part == "vendor_b":
        if lower.endswith(".om") or lower.endswith(".omc"):
            return ("G2_KIRIN_DAVINCI_OM", "Kirin DaVinci NPU .om/.omc model unusable on XRING VIP9000")
        if "hiai" in lower and not p.startswith("/container_vendor/"):
            return ("G2_KIRIN_HIAI_STACK", "Kirin HiAI server/config/passthrough library")

    # G3: Cross-partition Kirin residuals, obsolete apps, duplicate .ko, debug probes, wave scripts, empty cfgs
    if part == "chip_prod_b":
        if p.startswith("/etc/display/"):
            return ("G3_CPB_KIRIN_DISPLAY_CMM", "Kirin CMM display calibration unused by XRING DPU")
        if (
            p.startswith("/etc/rsmc/")
            or "sn110" in lower
            or "_unfold" in lower
            or "/hw_odm/cmm" in lower
            or "/thp/p581d" in lower
        ):
            return ("G3_CPB_KIRIN_RESIDUAL", "Kirin chip_prod residual (rsmc/sn110/unfold/CMM/P581D)")

    if part == "system_b":
        if p.startswith("/system/app/DijunGeekCenter/") or base == "DijunGeekCenter.hap":
            return ("G3_OBSOLETE_GEEKCENTER_HAP", "Superseded by PaeoniaOSDeviceServices.hap")

    if part == "vendor_b":
        # Self-duplicated .ko in /lib/modules vs /lib/modules/dijun
        if p in (
            "/lib/modules/dijun_hmos_vip_bridge.ko",
            "/lib/modules/dijun_pps_smartfv_unlock.ko",
            "/lib/modules/dijun_rekernel_hmos.ko",
        ):
            return ("G3_VENDOR_SELF_DUP_KO", "Self-duplicate .ko in /vendor/lib/modules/ (also in /lib/modules/dijun/)")
        # Debug / ondevice test / acceptance binaries
        if p.startswith("/bin/") and (
            base.endswith("_ondevice_test")
            or base.endswith("_probe")
            or base.endswith("_tone_test")
            or base in ("dijun_phase1_accept_runner", "dijun-pkg-preflight")
        ):
            return ("G3_DEBUG_TEST_PROBE", "Debug/ondevice test or phase1 acceptance binary")
        # Dead/empty/phase1 cfg files
        if p in (
            "/etc/init/init.dijun.phase1_accept.cfg",
            "/etc/init/wiseplay_host.cfg",
            "/etc/init/aptouch.cfg",
            "/etc/init/init.thermal.cfg",
        ):
            return ("G3_DEAD_OR_EMPTY_CFG", "Obsolete phase1_accept or empty Kirin init cfg")
        # Candidate unreferenced vendor /bin/*.sh wave scripts (strictly checked by Gate 2!)
        if p.startswith("/bin/") and base.endswith(".sh"):
            return ("G3_UNREFERENCED_VENDOR_SH", "Vendor shell script candidate (must pass Gate 2 zero-ref check)")

    # General empty zombie .cfg check across all partitions
    if p.endswith(".cfg") and entry.local_file and entry.size <= 512:
        if is_empty_zombie_cfg(entry.local_file):
            return ("G3_EMPTY_ZOMBIE_CFG", "Empty init cfg with zero jobs/services/imports")

    return None


def is_empty_zombie_cfg(path: Path) -> bool:
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError):
        return False
    if not isinstance(obj, dict):
        return False
    keys = set(obj.keys())
    if not keys or not keys.issubset({"jobs", "services", "import"}):
        return False
    for k in keys:
        v = obj[k]
        if isinstance(v, list) and len(v) > 0:
            # Check if jobs exist but all have empty cmds
            if k == "jobs":
                if any(isinstance(j, dict) and j.get("cmds") for j in v):
                    return False
            else:
                return False
        elif v:
            return False
    return True


# ---------------------------------------------------------------------------
# Gate 1 + Gate 2 Reference Index & Fixed-Point Closure
# ---------------------------------------------------------------------------

def extract_cfg_declared_services(path: Path) -> list[str]:
    names: list[str] = []
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(obj, dict) and isinstance(obj.get("services"), list):
            for svc in obj["services"]:
                if isinstance(svc, dict) and isinstance(svc.get("name"), str) and svc["name"]:
                    names.append(svc["name"])
    except (OSError, ValueError):
        pass
    return names


def read_config_text_for_scan(entry: FileEntry) -> str:
    if not entry.local_file:
        return ""
    if entry.basename in METADATA_INDEX_BASENAMES:
        return ""
    if not any(entry.path.endswith(ext) for ext in CONFIG_SCAN_EXTS):
        return ""
    try:
        raw = entry.local_file.read_bytes()
    except OSError:
        return ""
    if entry.path.endswith(".hcb"):
        # Extract printable ASCII runs >= 4 chars from binary HDF config blob
        runs = re.findall(rb"[A-Za-z0-9_./:-]{4,}", raw)
        return "\n".join(r.decode("ascii", errors="ignore") for r in runs)
    return raw.decode("utf-8", errors="ignore")


def tokenize_config_references(text: str) -> tuple[set[str], set[str], set[str]]:
    """
    Extract exact referenced paths, UNQUALIFIED filenames (not preceded by '/'),
    and service names from config/script text.
    Keeping qualified paths separate from unqualified filenames prevents an explicit
    path like `/vendor/bin/CameraDaemon` from falsely colliding with an isolated copy
    at `/vendor/container_vendor/vendor/bin/CameraDaemon`.
    """
    paths = set(re.findall(r"/[A-Za-z0-9_./+@-]+", text))
    # Remove qualified paths before extracting unqualified basenames
    scrubbed = re.sub(r"/[A-Za-z0-9_./+@-]+", " ", text)
    filenames = set(re.findall(
        r"\b[A-Za-z0-9_.+-]+\.(?:so(?:\.[0-9A-Za-z_.-]+)?|sh|cfg|hap|ko|json|xml|para|rc|om|omc|erofs)\b",
        scrubbed,
    ))
    svc_refs: set[str] = set()
    for m in re.finditer(r"\b(?:start|stop|reset|syncexec)\s+([A-Za-z0-9_./-]+)", text):
        svc_refs.add(m.group(1))
    for m in re.finditer(r"startup\.service\.ctl\.([A-Za-z0-9_-]+)", text):
        svc_refs.add(m.group(1))
    return paths, filenames, svc_refs


def elf_namespace_of(entry: FileEntry) -> str:
    """Distinguish isolated /container_vendor/ namespace from host OHOS linker namespace."""
    if entry.path.startswith("/container_vendor/"):
        return "container_vendor"
    return "host_ohos"


# ---------------------------------------------------------------------------
# Gate 1B (HDI LoadHdiImpl Passthrough) & Gate 2B (ELF .rodata / .abc Ref Guard)
# ---------------------------------------------------------------------------

_RE_ASCII_RUN = re.compile(rb"[A-Za-z0-9_./:+@-]{4,256}")
_RE_HDI_VER_FILE = re.compile(r"_(\d+\.\d+)\.z\.so$")
_RE_HDI_VER_SYM = re.compile(r"(?:^|[^A-Za-z0-9])[Vv](\d+)_(\d+)(?:$|[^0-9])")
_RE_HDI_SVC_NAME = re.compile(r"^[a-z][a-z0-9_]{2,64}_(?:service|impl|driver)$")
_RE_SO_NAME = re.compile(r"^lib[A-Za-z0-9_.-]+\.(?:z\.)?so(?:\.[0-9]+)*$")
_RE_GATE2B_PATH_PFX = re.compile(r"^/(?:chip_prod|vendor|sys_prod|system)/[A-Za-z0-9_./+@-]+$")
_RE_GATE2B_REL_DIR = re.compile(r"^(?:etc/[A-Za-z0-9_./+-]+|[A-Za-z0-9_+-]+/[A-Za-z0-9_./+-]+\.(?:conf|xml|json|cfg|para|dac))$")
_RE_GATE2B_FILE = re.compile(r"^[A-Za-z0-9_.+-]+\.(?:conf|xml|json|cfg|para|dac)$")
_RE_GATE2B_SUFFIX = re.compile(r"^_[A-Za-z0-9_+-]+\.(?:conf|xml|json|cfg|para|dac)$")
_RE_GATE2B_STEM = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+){2,}$")
_GATE2B_STEM_KEYWORDS = ("config", "lut", "param", "engine", "brightness", "aod", "hiai", "nfc", "sensor")
_GATE2B_DIR_NOISE = frozenset({
    "/vendor/etc", "/system/etc", "/sys_prod/etc", "/chip_prod/etc",
    "/vendor/etc/init", "/system/etc/init", "/sys_prod/etc/init", "/chip_prod/etc/init",
    "/vendor/etc/param", "/system/etc/param", "/sys_prod/etc/param", "/chip_prod/etc/param",
    "/vendor/etc/selinux", "/system/etc/selinux", "/vendor/etc/hdfconfig",
    "/vendor/lib64", "/system/lib64", "/vendor/bin", "/system/bin",
    "etc", "etc/init", "etc/param", "etc/selinux",
})


def extract_elf_rodata_slices(data: bytes) -> list[bytes]:
    """
    Extract .rodata / .data.rel.ro / .data / .dynstr / .strtab slices from an ELF64/ELF32
    binary via section headers. Falls back to full ELF bytes when section headers are stripped.
    """
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return []
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return [data]
    endian = "<" if ei_data == 1 else ">"
    wanted_names = (b".rodata", b".data.rel.ro", b".data", b".dynstr", b".strtab")
    slices: list[bytes] = []
    try:
        if ei_class == 2:
            e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 58)
            if e_shnum == 0 or e_shstrndx == 0xFFFF:
                return [data]
            if e_shoff and e_shentsize >= 64 and e_shoff + e_shnum * e_shentsize <= len(data):
                shstr_blob = b""
                if e_shstrndx < e_shnum:
                    soff = e_shoff + e_shstrndx * e_shentsize
                    s_off, s_sz = struct.unpack_from(endian + "QQ", data, soff + 24)
                    if s_off + s_sz <= len(data):
                        shstr_blob = data[s_off:s_off + s_sz]
                for i in range(e_shnum):
                    off = e_shoff + i * e_shentsize
                    sh_name = struct.unpack_from(endian + "I", data, off)[0]
                    sh_type = struct.unpack_from(endian + "I", data, off + 4)[0]
                    sh_offset, sh_size = struct.unpack_from(endian + "QQ", data, off + 24)
                    if sh_type == 8 or sh_size == 0 or sh_offset + sh_size > len(data):
                        continue
                    if shstr_blob and sh_name < len(shstr_blob):
                        end = shstr_blob.find(b"\x00", sh_name)
                        nm = shstr_blob[sh_name:end if end >= 0 else len(shstr_blob)]
                        if any(nm == w or nm.startswith(w + b".") for w in wanted_names):
                            slices.append(data[sh_offset:sh_offset + sh_size])
        else:
            e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 46)
            if e_shnum == 0 or e_shstrndx == 0xFFFF:
                return [data]
            if e_shoff and e_shentsize >= 40 and e_shoff + e_shnum * e_shentsize <= len(data):
                shstr_blob = b""
                if e_shstrndx < e_shnum:
                    soff = e_shoff + e_shstrndx * e_shentsize
                    s_off, s_sz = struct.unpack_from(endian + "II", data, soff + 16)
                    if s_off + s_sz <= len(data):
                        shstr_blob = data[s_off:s_off + s_sz]
                for i in range(e_shnum):
                    off = e_shoff + i * e_shentsize
                    sh_name = struct.unpack_from(endian + "I", data, off)[0]
                    sh_type = struct.unpack_from(endian + "I", data, off + 4)[0]
                    sh_offset, sh_size = struct.unpack_from(endian + "II", data, off + 16)
                    if sh_type == 8 or sh_size == 0 or sh_offset + sh_size > len(data):
                        continue
                    if shstr_blob and sh_name < len(shstr_blob):
                        end = shstr_blob.find(b"\x00", sh_name)
                        nm = shstr_blob[sh_name:end if end >= 0 else len(shstr_blob)]
                        if any(nm == w or nm.startswith(w + b".") for w in wanted_names):
                            slices.append(data[sh_offset:sh_offset + sh_size])
    except struct.error:
        return [data]
    return slices if slices else [data]


def extract_hdi_passthrough_refs_from_bytes(data: bytes, basename: str) -> set[str]:
    """
    Gate 1B: Resolve OHOS HDI LoadHdiImpl passthrough library targets from retained host ELFs.
    Matches patterns like libhiai_nn_proxy_2.0.z.so (LoadHdiImpl + "hiai_hcl_service") ->
    libhiai_hcl_service_2.0.z.so.
    """
    if b"LoadHdiImpl" not in data:
        return set()
    versions: set[str] = set()
    m_fn = _RE_HDI_VER_FILE.search(basename)
    if m_fn:
        versions.add(m_fn.group(1))
    svc_names: set[str] = set()
    explicit_libs: set[str] = set()
    for raw_tok in _RE_ASCII_RUN.findall(data):
        tok = raw_tok.decode("ascii", errors="ignore")
        if _RE_HDI_SVC_NAME.match(tok):
            svc_names.add(tok)
        elif tok.startswith("lib") and (".so" in tok) and _RE_SO_NAME.match(tok):
            if tok != basename:
                explicit_libs.add(tok)
        if "V" in tok or "v" in tok:
            for vm in _RE_HDI_VER_SYM.finditer(tok):
                versions.add(f"{vm.group(1)}.{vm.group(2)}")
    targets: set[str] = set(explicit_libs)
    for svc in svc_names:
        targets.add(f"lib{svc}.z.so")
        for ver in versions:
            targets.add(f"lib{svc}_{ver}.z.so")
            targets.add(f"lib{svc}_impl_{ver}.z.so")
            if svc.endswith("_service"):
                stem = svc[:-8]
                targets.add(f"lib{stem}_service_{ver}.z.so")
                targets.add(f"lib{stem}_impl_{ver}.z.so")
    targets.discard(basename)
    return targets


def extract_gate2b_refs_from_slices(
    slices: list[bytes],
) -> tuple[set[str], set[str], set[str], set[str], set[str], set[str]]:
    """
    Gate 2B: Extract hardcoded config path/dir/subpath/filename/suffix/stem references from
    ELF .rodata/.data slices or ArkTS .abc bytecode buffers.
    Returns (exact_paths, dir_prefixes, rel_subpaths, config_names, suffix_patterns, config_stems).
    """
    exact_paths: set[str] = set()
    dir_prefixes: set[str] = set()
    rel_subpaths: set[str] = set()
    config_names: set[str] = set()
    suffix_patterns: set[str] = set()
    config_stems: set[str] = set()

    for blob in slices:
        for raw_tok in _RE_ASCII_RUN.findall(blob):
            tok = raw_tok.decode("ascii", errors="ignore").strip()
            if not tok:
                continue
            low = tok.lower()
            if tok.startswith("/"):
                clean = tok.rstrip("/")
                if any(low.endswith(ext) for ext in GATE2B_CONFIG_EXTS):
                    exact_paths.add(clean)
                    bn = os.path.basename(clean)
                    if bn and _RE_GATE2B_FILE.match(bn):
                        config_names.add(bn)
                elif _RE_GATE2B_PATH_PFX.match(clean):
                    # Require at least 3 path segments (/part/etc/<subdir>) to avoid coarse matches
                    if clean.count("/") >= 3 and clean not in _GATE2B_DIR_NOISE:
                        dir_prefixes.add(clean)
            elif "/" in tok:
                clean = tok.strip("/")
                if _RE_GATE2B_REL_DIR.match(clean):
                    if any(low.endswith(ext) for ext in GATE2B_CONFIG_EXTS):
                        rel_subpaths.add(clean)
                        # Also strip leading partition name (e.g. vendor/etc/hiai/default/ai_igs_config.xml)
                        parts_c = clean.split("/")
                        if parts_c[0] in ("vendor", "system", "sys_prod", "chip_prod") and len(parts_c) >= 3:
                            rel_subpaths.add("/".join(parts_c[1:]))
                        bn = os.path.basename(clean)
                        if bn and _RE_GATE2B_FILE.match(bn):
                            config_names.add(bn)
                    elif clean.count("/") >= 2 and ("/" + clean) not in _GATE2B_DIR_NOISE and clean not in _GATE2B_DIR_NOISE:
                        dir_prefixes.add("/" + clean)
            else:
                if any(low.endswith(ext) for ext in GATE2B_CONFIG_EXTS):
                    if _RE_GATE2B_SUFFIX.match(tok):
                        suffix_patterns.add(tok)
                    elif _RE_GATE2B_FILE.match(tok):
                        config_names.add(tok)
                elif len(tok) >= 12 and "_" in tok and _RE_GATE2B_STEM.match(tok):
                    if any(kw in tok for kw in _GATE2B_STEM_KEYWORDS):
                        config_stems.add(tok)

    return exact_paths, dir_prefixes, rel_subpaths, config_names, suffix_patterns, config_stems


def scan_binary_gate1b_gate2b(
    entry: FileEntry,
) -> tuple[FileEntry, bool, int, str | None, list[str], set[str], tuple[set[str], set[str], set[str], set[str], set[str], set[str]] | None]:
    """Single-read parallel worker: parse ELF dynamic + Gate 1B HDI + Gate 2B .rodata/.abc refs."""
    assert entry.local_file is not None
    is_host = elf_namespace_of(entry) == "host_ohos"
    low_p = entry.path.lower()
    is_abc = low_p.endswith(".abc")
    is_hap_hsp = low_p.endswith((".hap", ".hsp"))

    # Fast header sniff so we avoid reading huge non-ELF/non-abc media blobs into memory
    try:
        with entry.local_file.open("rb") as f:
            magic = f.read(4)
    except OSError:
        return entry, False, 0, None, [], set(), None

    if magic == ELF_MAGIC:
        try:
            data = entry.local_file.read_bytes()
        except OSError:
            return entry, False, 0, None, [], set(), None
        is_elf, ecls, soname, needed = parse_elf_dynamic_bytes(data)
        hdi_refs: set[str] = set()
        g2b_refs = None
        if is_elf and is_host:
            hdi_refs = extract_hdi_passthrough_refs_from_bytes(data, entry.basename)
            slices = extract_elf_rodata_slices(data)
            g2b = extract_gate2b_refs_from_slices(slices)
            if any(g2b):
                g2b_refs = g2b
        return entry, is_elf, ecls, soname, needed, hdi_refs, g2b_refs

    if is_host and is_abc:
        try:
            data = entry.local_file.read_bytes()
            g2b = extract_gate2b_refs_from_slices([data])
            return entry, False, 0, None, [], set(), (g2b if any(g2b) else None)
        except OSError:
            return entry, False, 0, None, [], set(), None

    if is_host and is_hap_hsp and magic[:2] == b"PK":
        abc_slices: list[bytes] = []
        try:
            with zipfile.ZipFile(entry.local_file, "r") as zf:
                for info in zf.infolist():
                    if info.filename.endswith(".abc") and info.file_size <= 128 * 1024 * 1024:
                        abc_slices.append(zf.read(info.filename))
        except (OSError, zipfile.BadZipFile, RuntimeError):
            abc_slices = []
        if abc_slices:
            g2b = extract_gate2b_refs_from_slices(abc_slices)
            if any(g2b):
                return entry, False, 0, None, [], set(), g2b

    return entry, False, 0, None, [], set(), None


def run_three_gate_closure(
    all_entries: list[FileEntry],
    extra_candidates: set[tuple[str, str]],
    dlopen_allowlist: set[str],
) -> dict[str, Any]:
    """
    Run Fail-Closed iterative fixed-point 3-gate evaluation across all partitions.
    """
    # Step 1: Parse all ELF headers + Gate 1B HDI + Gate 2B .rodata/.abc refs in parallel
    reg_entries = [e for e in all_entries if e.ftype == "reg" and e.local_file is not None]
    elf_hdi_refs_by_key: dict[tuple[str, str], set[str]] = {}
    bin_g2b_refs_by_key: dict[
        tuple[str, str],
        tuple[set[str], set[str], set[str], set[str], set[str], set[str]],
    ] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, (os.cpu_count() or 4) * 2)) as ex:
        for ent, is_elf, ecls, soname, needed, hdi_refs, g2b_refs in ex.map(scan_binary_gate1b_gate2b, reg_entries):
            ent.is_elf = is_elf
            ent.elf_class = ecls
            ent.soname = soname
            ent.dt_needed = needed
            if hdi_refs:
                elf_hdi_refs_by_key[(ent.partition, ent.path)] = hdi_refs
            if g2b_refs is not None:
                bin_g2b_refs_by_key[(ent.partition, ent.path)] = g2b_refs

    # Step 2: Pre-parse config files & declared services once
    cfg_tokens: dict[tuple[str, str], tuple[set[str], set[str], set[str]]] = {}
    cfg_services: dict[tuple[str, str], list[str]] = {}
    for ent in reg_entries:
        txt = read_config_text_for_scan(ent)
        if txt:
            cfg_tokens[(ent.partition, ent.path)] = tokenize_config_references(txt)
        if ent.path.endswith(".cfg") and ent.local_file:
            svcs = extract_cfg_declared_services(ent.local_file)
            if svcs:
                cfg_services[(ent.partition, ent.path)] = svcs

    # Step 3: Initial candidate discovery
    key_to_entry: dict[tuple[str, str], FileEntry] = {
        (e.partition, e.path): e for e in all_entries if e.ftype == "reg"
    }
    symlinks: list[FileEntry] = [e for e in all_entries if e.ftype == "lnk"]
    # Symlinks living purely inside dead candidate subtrees (/container_vendor/) do not
    # constitute external retained references unless themselves referenced externally.
    dead_tree_symlinks: set[tuple[str, str]] = {
        (s.partition, s.path)
        for s in symlinks
        if s.path.startswith("/container_vendor/")
    }

    candidates: dict[tuple[str, str], tuple[str, str]] = {}
    for key, ent in key_to_entry.items():
        cls = classify_prune_candidate(ent, extra_candidates)
        if cls is not None:
            candidates[key] = cls

    proposed: set[tuple[str, str]] = set(candidates.keys())
    blocked: dict[tuple[str, str], list[str]] = {}

    # Step 4: Fixed-point iterative closure (any blocked item becomes retained and re-evaluated!)
    iterations = 0
    while True:
        iterations += 1
        retained_keys = set(key_to_entry.keys()) - proposed

        # Build retained Gate 1 reference map partitioned by (namespace, elf_class, lib_name)
        # so 32-bit ELF32 in /container_vendor/vendor/lib/ never falsely matches 64-bit host ELF64,
        # and host OHOS /vendor/lib64/* binaries do not resolve libraries from isolated /container_vendor/.
        elf_needed_refs: dict[tuple[str, int, str], list[str]] = {}
        for rk in retained_keys:
            rent = key_to_entry[rk]
            if rent.is_elf and rent.dt_needed:
                rns = elf_namespace_of(rent)
                for dep in rent.dt_needed:
                    elf_needed_refs.setdefault((rns, rent.elf_class, dep), []).append(rent.full_path)

        # Build retained symlink target set (excluding dead-subtree internal symlinks)
        symlink_refs: dict[str, list[str]] = {}
        for lnk in symlinks:
            if (lnk.partition, lnk.path) in dead_tree_symlinks:
                continue
            tgt = lnk.link_target
            if tgt and tgt != "-":
                if tgt.startswith("/"):
                    norm_t = tgt
                else:
                    parent = os.path.dirname(lnk.path)
                    norm_t = os.path.normpath(os.path.join(parent, tgt))
                symlink_refs.setdefault(norm_t, []).append(lnk.full_path)
                symlink_refs.setdefault(full_mount_path(lnk.partition, norm_t), []).append(lnk.full_path)

        # Build retained Gate 2 config reference maps
        cfg_path_refs: dict[str, list[str]] = {}
        cfg_file_refs: dict[str, list[str]] = {}
        cfg_svc_refs: dict[str, list[str]] = {}
        for rk in retained_keys:
            toks = cfg_tokens.get(rk)
            if not toks:
                continue
            src_label = key_to_entry[rk].full_path
            p_set, f_set, s_set = toks
            for p_ref in p_set:
                cfg_path_refs.setdefault(p_ref, []).append(src_label)
            for f_ref in f_set:
                cfg_file_refs.setdefault(f_ref, []).append(src_label)
            for s_ref in s_set:
                cfg_svc_refs.setdefault(s_ref, []).append(src_label)

        # Build retained Gate 1B (HDI LoadHdiImpl passthrough) & Gate 2B (ELF .rodata / .abc) reference maps
        hdi_passthrough_refs: dict[str, list[str]] = {}
        g2b_exact_paths: dict[str, list[str]] = {}
        g2b_dir_prefixes: dict[str, list[str]] = {}
        g2b_rel_subpaths: dict[str, list[str]] = {}
        g2b_config_names: dict[str, list[str]] = {}
        g2b_suffix_patterns: dict[str, list[str]] = {}
        g2b_config_stems: dict[str, list[str]] = {}
        for rk in retained_keys:
            src_label = key_to_entry[rk].full_path
            hset = elf_hdi_refs_by_key.get(rk)
            if hset:
                for tgt_lib in hset:
                    hdi_passthrough_refs.setdefault(tgt_lib, []).append(src_label)
            g2b = bin_g2b_refs_by_key.get(rk)
            if g2b is not None:
                ep_s, dp_s, rs_s, cn_s, sp_s, st_s = g2b
                for v in ep_s:
                    g2b_exact_paths.setdefault(v, []).append(src_label)
                for v in dp_s:
                    g2b_dir_prefixes.setdefault(v, []).append(src_label)
                for v in rs_s:
                    g2b_rel_subpaths.setdefault(v, []).append(src_label)
                for v in cn_s:
                    g2b_config_names.setdefault(v, []).append(src_label)
                for v in sp_s:
                    g2b_suffix_patterns.setdefault(v, []).append(src_label)
                for v in st_s:
                    g2b_config_stems.setdefault(v, []).append(src_label)

        newly_blocked: dict[tuple[str, str], list[str]] = {}
        for ck in sorted(proposed):
            ent = key_to_entry[ck]
            reasons: list[str] = []
            cns = elf_namespace_of(ent)

            # Hard Gate 2 Protection Check
            prot = check_protected_asset(ent)
            if prot is not None:
                reasons.append(f"GATE2_{prot}")

            # Gate 1: ELF DT_NEEDED / SONAME / dlopen allowlist / retained symlink check
            lib_keys = {ent.basename}
            if ent.soname:
                lib_keys.add(ent.soname)
            for lk in sorted(lib_keys):
                if ent.is_elf:
                    refs = elf_needed_refs.get((cns, ent.elf_class, lk), [])
                    if refs:
                        reasons.append(
                            f"GATE1_ELF_DT_NEEDED_REF({lk}, ns={cns}, elf{32 if ent.elf_class == 1 else 64}, "
                            f"count={len(refs)}, by={refs[:5]})"
                        )
                    if cns == "host_ohos":
                        hdi_by = hdi_passthrough_refs.get(lk, [])
                        if hdi_by:
                            reasons.append(
                                f"GATE1B_BLOCKED_HDI_PASSTHROUGH(target={lk}, "
                                f"count={len(hdi_by)}, by={sorted(set(hdi_by))[:5]})"
                            )
                if cns == "host_ohos" and lk in dlopen_allowlist:
                    reasons.append(f"GATE1_DLOPEN_ALLOWLIST({lk})")

            if ent.path in symlink_refs or ent.full_path in symlink_refs:
                srefs = sorted(set(symlink_refs.get(ent.path, []) + symlink_refs.get(ent.full_path, [])))
                reasons.append(f"GATE1_RETAINED_SYMLINK_REF(by={srefs[:5]})")

            # Gate 2: Declarative config path / unqualified basename / service-name reference check
            path_hits: set[str] = set()
            for p_cand in (ent.path, ent.full_path):
                if p_cand in cfg_path_refs:
                    path_hits.update(cfg_path_refs[p_cand])
            # Unqualified basename references (e.g., `sh foo.sh`, `dlopen("libx.so")`, `service_name`)
            # Never match isolated /container_vendor/ copies via unqualified host names unless explicitly referenced.
            if cns == "host_ohos" and ent.basename in cfg_file_refs:
                if (
                    ent.is_executable
                    or ent.path.endswith((".sh", ".cfg", ".hap", ".so", ".ko", ".om", ".omc", ".json", ".xml", ".para", ".rc", ".erofs"))
                    or ".so." in ent.basename
                ):
                    path_hits.update(cfg_file_refs[ent.basename])
            if cns == "host_ohos" and ent.is_executable and ent.basename in cfg_svc_refs:
                path_hits.update(cfg_svc_refs[ent.basename])
            for svc_name in cfg_services.get(ck, []):
                if svc_name in cfg_svc_refs:
                    path_hits.update(cfg_svc_refs[svc_name])

            if path_hits:
                reasons.append(
                    f"GATE2_CONFIG_REF(count={len(path_hits)}, by={sorted(path_hits)[:5]})"
                )

            # Gate 2B: ELF .rodata / .abc hardcoded path/dir/subpath/basename/stem guard
            # Strictly scoped to host_ohos .conf/.xml/.json/.cfg/.para/.dac (excludes .om/.omc)
            if cns == "host_ohos" and ent.path.lower().endswith(GATE2B_CONFIG_EXTS):
                g2b_hits: set[str] = set()
                g2b_match_kinds: list[str] = []
                for p_cand in (ent.full_path, ent.path):
                    if p_cand in g2b_exact_paths:
                        g2b_hits.update(g2b_exact_paths[p_cand])
                        g2b_match_kinds.append(f"exact:{p_cand}")
                    cur_dir = os.path.dirname(p_cand)
                    while cur_dir and cur_dir != "/":
                        if cur_dir in g2b_dir_prefixes:
                            g2b_hits.update(g2b_dir_prefixes[cur_dir])
                            g2b_match_kinds.append(f"dir:{cur_dir}")
                        nxt = os.path.dirname(cur_dir)
                        if nxt == cur_dir:
                            break
                        cur_dir = nxt
                parts_rel = ent.path.lstrip("/").split("/")
                for idx in range(len(parts_rel) - 1):
                    sub = "/".join(parts_rel[idx:])
                    if sub in g2b_rel_subpaths:
                        g2b_hits.update(g2b_rel_subpaths[sub])
                        g2b_match_kinds.append(f"subpath:{sub}")
                if ent.basename in g2b_config_names:
                    g2b_hits.update(g2b_config_names[ent.basename])
                    g2b_match_kinds.append(f"basename:{ent.basename}")
                for suf, s_by in g2b_suffix_patterns.items():
                    if ent.basename.endswith(suf):
                        g2b_hits.update(s_by)
                        g2b_match_kinds.append(f"suffix:{suf}")
                if not g2b_hits:
                    for stem, st_by in g2b_config_stems.items():
                        if ent.basename.startswith(stem + "_") or ent.basename.startswith(stem + "."):
                            g2b_hits.update(st_by)
                            g2b_match_kinds.append(f"stem:{stem}")
                            break
                if g2b_hits:
                    reasons.append(
                        f"GATE2B_BLOCKED_ELF_REF(match={','.join(sorted(set(g2b_match_kinds))[:3])}, "
                        f"count={len(g2b_hits)}, by={sorted(g2b_hits)[:5]})"
                    )

            # Gate 3: SHA-256 must be verified (non-empty 64-hex)
            if not ent.sha256 or len(ent.sha256) != 64:
                reasons.append("GATE3_MISSING_SHA256")

            if reasons:
                newly_blocked[ck] = reasons

        if not newly_blocked:
            break
        for ck, rlist in newly_blocked.items():
            proposed.remove(ck)
            blocked[ck] = rlist

    # Build deterministic Gate 3 prune manifest entries
    prune_safe_items: list[dict[str, Any]] = []
    category_totals: dict[str, dict[str, int]] = {}
    partition_totals: dict[str, dict[str, int]] = {}
    for ck in sorted(proposed):
        ent = key_to_entry[ck]
        cat, creason = candidates[ck]
        prune_safe_items.append({
            "partition": ent.partition,
            "path": ent.path,
            "full_path": ent.full_path,
            "size_bytes": ent.size,
            "sha256": ent.sha256,
            "category": cat,
            "candidate_reason": creason,
            "decision": "PRUNE_SAFE",
            "gate1": {"dt_needed_refs": 0, "hdi_passthrough_refs": 0, "dlopen_refs": 0, "symlink_refs": 0, "pass": True},
            "gate2": {"config_refs": 0, "elf_rodata_refs": 0, "protected": False, "pass": True},
            "gate3": {"sha256_verified": True, "reversible_manifest": True, "pass": True},
        })
        ct = category_totals.setdefault(cat, {"files": 0, "bytes": 0})
        ct["files"] += 1
        ct["bytes"] += ent.size
        pt = partition_totals.setdefault(ent.partition, {"files": 0, "bytes": 0})
        pt["files"] += 1
        pt["bytes"] += ent.size

    blocked_items: list[dict[str, Any]] = []
    gate1b_blocked_cnt = 0
    gate2b_blocked_cnt = 0
    for ck in sorted(blocked.keys()):
        ent = key_to_entry[ck]
        cat, creason = candidates[ck]
        rlist = blocked[ck]
        has_g2b = any(r.startswith("GATE2B_BLOCKED_ELF_REF") for r in rlist)
        has_g1b = any(r.startswith("GATE1B_BLOCKED_HDI_PASSTHROUGH") for r in rlist)
        if has_g1b:
            gate1b_blocked_cnt += 1
        if has_g2b:
            gate2b_blocked_cnt += 1
        decision = "BLOCKED_ELF_REF" if has_g2b else ("BLOCKED_HDI_REF" if has_g1b else "BLOCKED")
        blocked_items.append({
            "partition": ent.partition,
            "path": ent.path,
            "full_path": ent.full_path,
            "size_bytes": ent.size,
            "sha256": ent.sha256,
            "category": cat,
            "candidate_reason": creason,
            "decision": decision,
            "block_reasons": rlist,
        })

    return {
        "closure_iterations": iterations,
        "total_regular_files_scanned": len(key_to_entry),
        "total_elf_files_parsed": sum(1 for e in key_to_entry.values() if e.is_elf),
        "total_config_files_scanned": len(cfg_tokens),
        "total_gate1b_hdi_callers_indexed": len(elf_hdi_refs_by_key),
        "total_gate2b_binaries_indexed": len(bin_g2b_refs_by_key),
        "candidates_total": len(candidates),
        "prune_safe_count": len(prune_safe_items),
        "prune_safe_bytes": sum(x["size_bytes"] for x in prune_safe_items),
        "blocked_count": len(blocked_items),
        "blocked_bytes": sum(x["size_bytes"] for x in blocked_items),
        "gate1b_hdi_passthrough_blocked_count": gate1b_blocked_cnt,
        "gate2b_elf_rodata_blocked_count": gate2b_blocked_cnt,
        "category_totals": category_totals,
        "partition_totals": partition_totals,
        "prune_safe": prune_safe_items,
        "blocked": blocked_items,
    }


# ---------------------------------------------------------------------------
# SELinux file_contexts Matcher & 6 Nested EROFS Unpack Audit
# ---------------------------------------------------------------------------

def parse_file_contexts_lines(lines: list[str]) -> list[tuple[re.Pattern[str], str, str]]:
    """Compile OHOS/Android file_contexts regexes (last-match-wins per libselinux)."""
    rules: list[tuple[re.Pattern[str], str, str]] = []
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        pat_str = parts[0]
        ctx = parts[-1]
        if not ctx.startswith("u:"):
            continue
        try:
            compiled = re.compile(f"^(?:{pat_str})$")
            rules.append((compiled, pat_str, ctx))
        except re.error:
            continue
    return rules


def lookup_file_context(rules: list[tuple[re.Pattern[str], str, str]], target_path: str) -> tuple[str | None, bool]:
    """Return (matched_context, is_generic_catchall)."""
    matched: str | None = None
    matched_pat: str = ""
    for rx, pat_str, ctx in rules:
        if rx.match(target_path):
            matched = ctx
            matched_pat = pat_str
    is_generic = matched_pat in ("/vendor(/.*)?", "/system(/.*)?", "/(.*)?", "/.*")
    return matched, is_generic


def audit_nested_erofs_images(
    vendor_entries: list[FileEntry],
    retained_vendor_full_paths: set[str],
    file_contexts_rules: list[tuple[re.Pattern[str], str, str]],
    dump_erofs: Path | None,
    fsck_erofs: Path | None,
    erofs_export: Path | None,
    scratch_dir: Path,
) -> dict[str, Any]:
    """
    Discover ALL nested *.erofs images in vendor_b, audit every internal entry for:
      - dump.erofs superblock & fsck.erofs integrity
      - path traversal / symlink escape
      - unpack target conflicts against retained vendor_b AND sibling nested archives
      - executable & library security.selinux xattr presence (non-empty, non-unlabeled)
      - vendor file_contexts coverage for unpacked target paths
      - full fs_config (uid/gid/mode) accounting
    """
    nested_files = sorted(
        [e for e in vendor_entries if e.ftype == "reg" and e.path.endswith(".erofs")],
        key=lambda x: x.path,
    )
    sidecar_dir_erofs = [e for e in nested_files if e.path.startswith("/etc/sidecar/")]

    claimed_targets: dict[str, str] = {}
    archive_reports: list[dict[str, Any]] = []
    global_conflicts: list[dict[str, Any]] = []
    global_xattr_missing: list[dict[str, Any]] = []
    global_path_escapes: list[dict[str, Any]] = []

    for ent in nested_files:
        name = ent.basename
        policy = EXPECTED_NESTED_EROFS.get(
            name,
            {
                "unpack_policy": "UNPACK_TO_VENDOR_FLAT",
                "target_prefix": f"/vendor/sidecar_unpacked/{Path(name).stem}",
                "reason": "Discovered nested EROFS archive",
            },
        )
        target_prefix = policy["target_prefix"].rstrip("/")
        rep: dict[str, Any] = {
            "name": name,
            "vendor_path": ent.path,
            "full_path": ent.full_path,
            "size_bytes": ent.size,
            "size_mib": round(ent.size / (1024 * 1024), 2),
            "sha256": ent.sha256,
            "unpack_policy": policy["unpack_policy"],
            "target_prefix": target_prefix,
            "policy_reason": policy["reason"],
        }

        if ent.local_file is None or not ent.local_file.is_file():
            rep["error"] = "local_erofs_file_unavailable"
            archive_reports.append(rep)
            continue

        # 1. Superblock & fsck.erofs integrity check
        if dump_erofs and dump_erofs.is_file():
            rep["superblock"] = inspect_erofs_superblock(dump_erofs, ent.local_file)
        if fsck_erofs and fsck_erofs.is_file():
            fchk = run_tool([str(fsck_erofs), str(ent.local_file)], check=False)
            rep["fsck_erofs_pass"] = (fchk.returncode == 0)
        else:
            rep["fsck_erofs_pass"] = None

        # 2. Enumerate internal entries with xattrs + uid/gid/mode
        sub_scratch = scratch_dir / f"nested_{Path(name).stem}"
        sub_scratch.mkdir(parents=True, exist_ok=True)
        inner_entries: list[FileEntry] = []
        if erofs_export and erofs_export.is_file():
            m_tsv = sub_scratch / "manifest.tsv"
            run_tool([str(erofs_export), str(ent.local_file), "--manifest", str(m_tsv)])
            inner_entries = parse_erofs_export_tsv(name, m_tsv, None)
        elif dump_erofs and dump_erofs.is_file() and fsck_erofs and fsck_erofs.is_file():
            ext_d = sub_scratch / "ext"
            ext_d.mkdir(parents=True, exist_ok=True)
            run_tool([str(fsck_erofs), f"--extract={ext_d}", "--overwrite", str(ent.local_file)])
            inner_entries = walk_erofs_via_dump_and_extract(name, dump_erofs, ent.local_file, ext_d)

        reg_cnt = sum(1 for x in inner_entries if x.ftype == "reg")
        dir_cnt = sum(1 for x in inner_entries if x.ftype == "dir")
        lnk_cnt = sum(1 for x in inner_entries if x.ftype == "lnk")
        logical_bytes = sum(x.size for x in inner_entries if x.ftype == "reg")

        exec_or_lib_total = 0
        exec_or_lib_xattr_ok = 0
        exec_or_lib_fc_matched = 0
        missing_xattr_list: list[dict[str, str]] = []
        missing_fc_list: list[dict[str, str]] = []
        conflicts_list: list[dict[str, str]] = []
        escapes_list: list[dict[str, str]] = []
        fs_config_complete = True

        for ie in inner_entries:
            if ie.path == "/":
                continue
            # Path traversal check
            if ".." in ie.path.split("/") or "\x00" in ie.path:
                esc = {"archive": name, "inner_path": ie.path, "reason": "path_traversal"}
                escapes_list.append(esc)
                global_path_escapes.append(esc)
                continue
            # Symlink escape check (flag symlinks escaping out of archive root via relative ..)
            if ie.ftype == "lnk" and ie.link_target and ie.link_target != "-":
                if not ie.link_target.startswith("/"):
                    rel_parent = os.path.dirname(ie.path).lstrip("/")
                    joined = os.path.normpath(os.path.join(rel_parent, ie.link_target))
                    if joined == ".." or joined.startswith("../"):
                        esc = {
                            "archive": name,
                            "inner_path": ie.path,
                            "link_target": ie.link_target,
                            "reason": "relative_symlink_escape",
                        }
                        escapes_list.append(esc)
                        global_path_escapes.append(esc)

            unpacked_target = target_prefix + ie.path
            # Target conflict check (only for UNPACK_TO_VENDOR_FLAT archives)
            if policy["unpack_policy"] == "UNPACK_TO_VENDOR_FLAT":
                if unpacked_target in retained_vendor_full_paths and ie.ftype != "dir":
                    c = {
                        "archive": name,
                        "inner_path": ie.path,
                        "target_path": unpacked_target,
                        "conflict_with": "vendor_b_retained",
                    }
                    conflicts_list.append(c)
                    global_conflicts.append(c)
                elif unpacked_target in claimed_targets and ie.ftype != "dir":
                    c = {
                        "archive": name,
                        "inner_path": ie.path,
                        "target_path": unpacked_target,
                        "conflict_with": claimed_targets[unpacked_target],
                    }
                    conflicts_list.append(c)
                    global_conflicts.append(c)
                elif ie.ftype != "dir":
                    claimed_targets[unpacked_target] = name

            # fs_config completeness check
            if ie.uid < 0 or ie.gid < 0 or ie.mode <= 0:
                fs_config_complete = False

            # Executable & shared library xattr + file_contexts check
            is_exec_or_lib = ie.ftype == "reg" and (
                ie.is_executable or ".so" in ie.basename
            )
            if is_exec_or_lib:
                exec_or_lib_total += 1
                scon = ie.selinux_ctx
                if not scon or scon == "-" or ":unlabeled:" in scon:
                    mx = {
                        "archive": name,
                        "inner_path": ie.path,
                        "target_path": unpacked_target,
                        "inner_xattr": scon,
                    }
                    missing_xattr_list.append(mx)
                    global_xattr_missing.append(mx)
                else:
                    exec_or_lib_xattr_ok += 1

                fc_ctx, fc_is_generic = lookup_file_context(file_contexts_rules, unpacked_target)
                needs_explicit_rule = (
                    fc_ctx is None
                    or (ie.is_executable and (fc_is_generic or "_exec:" not in fc_ctx))
                    or (".so" in ie.basename and fc_is_generic)
                )
                if not needs_explicit_rule:
                    exec_or_lib_fc_matched += 1
                else:
                    rec_ctx = scon if (scon and scon != "-" and ":unlabeled:" not in scon) else (
                        "u:object_r:dijun_sidecar_exec:s0" if ie.is_executable else "u:object_r:vendor_lib_file:s0"
                    )
                    missing_fc_list.append({
                        "inner_path": ie.path,
                        "target_path": unpacked_target,
                        "inner_xattr": scon,
                        "outer_fc_fallback": fc_ctx or "NONE",
                        "recommended_fc_rule": f"{re.escape(unpacked_target)} {rec_ctx}",
                    })

        sidecar_forbidden_hits: list[str] = []
        sidecar_forbidden_bytes = 0
        if name == "sidecar_m4_unified.erofs":
            sidecar_forbidden_hits = audit_sidecar_forbidden_assets(
                [ie.path for ie in inner_entries if ie.ftype != "dir"]
            )
            hit_set = set(sidecar_forbidden_hits)
            sidecar_forbidden_bytes = sum(
                ie.size for ie in inner_entries
                if ie.ftype == "reg" and ie.path.lstrip("/") in hit_set
            )
            rep["sidecar_forbidden_assets_count"] = len(sidecar_forbidden_hits)
            rep["sidecar_forbidden_assets_bytes"] = sidecar_forbidden_bytes
            rep["sidecar_forbidden_assets_hits"] = sidecar_forbidden_hits
            rep["sidecar_slimming_gate_pass"] = (len(sidecar_forbidden_hits) == 0)

        rep.update({
            "inner_total_entries": len(inner_entries),
            "inner_regular_files": reg_cnt,
            "inner_directories": dir_cnt,
            "inner_symlinks": lnk_cnt,
            "inner_logical_bytes": logical_bytes,
            "exec_and_lib_count": exec_or_lib_total,
            "exec_and_lib_inner_xattr_ok": exec_or_lib_xattr_ok,
            "exec_and_lib_missing_inner_xattr": len(missing_xattr_list),
            "exec_and_lib_fc_matched": exec_or_lib_fc_matched,
            "exec_and_lib_fc_delta_needed": len(missing_fc_list),
            "fs_config_uid_gid_mode_complete": fs_config_complete,
            "target_conflicts_count": len(conflicts_list),
            "target_conflicts": conflicts_list[:20],
            "path_escapes_count": len(escapes_list),
            "path_escapes": escapes_list[:20],
            "missing_inner_xattrs_sample": missing_xattr_list[:20],
            "file_contexts_delta_sample": missing_fc_list[:20],
            "unpack_ready_with_fc_delta": (
                rep.get("fsck_erofs_pass") is not False
                and len(conflicts_list) == 0
                and len(escapes_list) == 0
                and len(missing_xattr_list) == 0
                and fs_config_complete
            ),
        })
        archive_reports.append(rep)

    return {
        "vendor_erofs_total_count": len(nested_files),
        "sidecar_dir_erofs_count": len(sidecar_dir_erofs),
        "exact_six_sidecar_erofs_verified": (
            len(sidecar_dir_erofs) == 6
            and {e.basename for e in sidecar_dir_erofs} == set(EXPECTED_NESTED_EROFS.keys())
        ),
        "total_nested_blob_bytes": sum(e.size for e in nested_files),
        "total_nested_blob_mib": round(sum(e.size for e in nested_files) / (1024 * 1024), 2),
        "global_target_conflicts": len(global_conflicts),
        "global_missing_inner_xattrs": len(global_xattr_missing),
        "global_path_escapes": len(global_path_escapes),
        "sidecar_forbidden_assets_hits": [
            h for ar in archive_reports for h in ar.get("sidecar_forbidden_assets_hits", [])
        ],
        "sidecar_forbidden_assets_bytes": sum(
            int(ar.get("sidecar_forbidden_assets_bytes", 0)) for ar in archive_reports
        ),
        "archives": archive_reports,
    }


# ---------------------------------------------------------------------------
# Auxiliary P1-3 Integrity Audits (.ko scattering, init imports, forbidden daemons)
# ---------------------------------------------------------------------------

def audit_ko_scattering(all_entries: list[FileEntry]) -> dict[str, Any]:
    scattered: list[dict[str, Any]] = []
    by_basename: dict[str, list[dict[str, Any]]] = {}
    for e in all_entries:
        if e.partition == "vendor_dlkm_b":
            continue
        if e.ftype == "reg" and e.path.endswith(".ko"):
            item = {
                "partition": e.partition,
                "path": e.path,
                "full_path": e.full_path,
                "basename": e.basename,
                "size_bytes": e.size,
                "sha256": e.sha256,
            }
            scattered.append(item)
            by_basename.setdefault(e.basename, []).append(item)

    self_duplicates = {
        k: v for k, v in sorted(by_basename.items()) if len(v) > 1
    }
    return {
        "scattered_ko_outside_vendor_dlkm_count": len(scattered),
        "scattered_ko_total_bytes": sum(x["size_bytes"] for x in scattered),
        "self_duplicate_ko_names": sorted(self_duplicates.keys()),
        "self_duplicate_ko_details": self_duplicates,
        "relocation_target_partition": "vendor_dlkm_b",
        "scattered_ko_list": scattered,
    }


def audit_init_cfgs_and_forbidden_daemons(all_entries: list[FileEntry]) -> dict[str, Any]:
    """
    Check:
      1. init.O1_asic.cfg zero duplicate/redundant import /vendor/etc/init/*.cfg
      2. Zero duplicate imports in any init cfg
      3. Zero enabled/auto-started forbidden store or container background daemons
      4. Flag unconditional post-fs mounts of hyper_fusion.erofs / container_engine_r5.erofs
    """
    o1_asic_duplicate_imports: list[str] = []
    o1_asic_vendor_init_imports: list[str] = []
    any_cfg_duplicate_imports: list[dict[str, Any]] = []
    forbidden_daemon_status: list[dict[str, Any]] = []
    unconditional_mount_findings: list[dict[str, Any]] = []
    unconditional_binfmt_starts: list[dict[str, Any]] = []

    cfg_entries = [
        e for e in all_entries
        if e.ftype == "reg" and e.path.endswith(".cfg") and e.local_file is not None
    ]

    # Collect all unconditional job start commands across all cfgs
    unconditional_starts: dict[str, list[str]] = {}
    for ent in cfg_entries:
        assert ent.local_file is not None
        try:
            obj = json.loads(ent.local_file.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, ValueError):
            continue
        if not isinstance(obj, dict):
            continue

        # Imports audit
        imps = obj.get("import", [])
        if isinstance(imps, list):
            seen: set[str] = set()
            dups: list[str] = []
            for imp in imps:
                if not isinstance(imp, str):
                    continue
                if imp in seen:
                    dups.append(imp)
                seen.add(imp)
                if ent.basename == "init.O1_asic.cfg" and imp.startswith("/vendor/etc/init/"):
                    o1_asic_vendor_init_imports.append(imp)
            if dups:
                any_cfg_duplicate_imports.append({"cfg": ent.full_path, "duplicates": dups})
                if ent.basename == "init.O1_asic.cfg":
                    o1_asic_duplicate_imports.extend(dups)

        # Jobs audit
        jobs = obj.get("jobs", [])
        if isinstance(jobs, list):
            for job in jobs:
                if not isinstance(job, dict):
                    continue
                jname = str(job.get("name", ""))
                jcond = str(job.get("condition", ""))
                cmds = job.get("cmds", [])
                if not isinstance(cmds, list):
                    continue
                # Determine if job runs unconditionally at boot
                is_unconditional_boot = (
                    jname in ("pre-init", "init", "early-fs", "fs", "post-fs", "late-fs", "post-fs-data", "boot", "post-init")
                    or jcond == "bootevent.boot.completed=true"
                    or jname == "param:bootevent.boot.completed=true"
                )
                for cmd in cmds:
                    if not isinstance(cmd, str):
                        continue
                    c_strip = cmd.strip()
                    if is_unconditional_boot:
                        m_st = re.match(r"^start\s+([A-Za-z0-9_.-]+)$", c_strip)
                        if m_st:
                            sname = m_st.group(1)
                            unconditional_starts.setdefault(sname, []).append(f"{ent.full_path}@{jname}")
                            if sname == "dijun_binfmt_register":
                                unconditional_binfmt_starts.append({
                                    "cfg": ent.full_path,
                                    "job": jname,
                                    "cmd": c_strip,
                                })
                        for fm in FORBIDDEN_UNCONDITIONAL_MOUNTS:
                            if fm in c_strip and c_strip.startswith("mount "):
                                unconditional_mount_findings.append({
                                    "cfg": ent.full_path,
                                    "job": jname,
                                    "cmd": c_strip,
                                    "image": fm,
                                })

        # Services audit
        svcs = obj.get("services", [])
        if isinstance(svcs, list):
            for svc in svcs:
                if not isinstance(svc, dict):
                    continue
                sname = str(svc.get("name", ""))
                if sname in FORBIDDEN_BG_DAEMONS:
                    disabled_val = svc.get("disabled", 0)
                    is_disabled = (disabled_val == 1 or disabled_val is True)
                    start_mode = str(svc.get("start-mode", "normal"))
                    ondemand = bool(svc.get("ondemand", False))
                    forbidden_daemon_status.append({
                        "service": sname,
                        "cfg": ent.full_path,
                        "disabled": is_disabled,
                        "start_mode": start_mode,
                        "ondemand": ondemand,
                    })

    # Correlate forbidden daemons with unconditional job starts (including orphaned starts)
    forbidden_violations: list[dict[str, Any]] = []
    seen_forbidden_svcs: set[str] = set()
    for item in forbidden_daemon_status:
        sname = item["service"]
        seen_forbidden_svcs.add(sname)
        starts = unconditional_starts.get(sname, [])
        item["unconditional_job_starts"] = starts
        if (not item["disabled"]) or len(starts) > 0:
            item["status"] = "VIOLATION"
            forbidden_violations.append(item)
        else:
            item["status"] = "PASS_DISABLED"
    for sname in sorted(FORBIDDEN_BG_DAEMONS - seen_forbidden_svcs):
        starts = unconditional_starts.get(sname, [])
        if starts:
            orphan_item = {
                "service": sname,
                "cfg": "(external_or_missing_service_decl)",
                "disabled": False,
                "start_mode": "unknown",
                "ondemand": False,
                "unconditional_job_starts": starts,
                "status": "VIOLATION",
            }
            forbidden_daemon_status.append(orphan_item)
            forbidden_violations.append(orphan_item)

    return {
        "init_o1_asic_redundant_vendor_imports": o1_asic_vendor_init_imports,
        "init_o1_asic_duplicate_imports": o1_asic_duplicate_imports,
        "init_o1_asic_import_gate_pass": (
            len(o1_asic_vendor_init_imports) == 0 and len(o1_asic_duplicate_imports) == 0
        ),
        "any_cfg_duplicate_imports": any_cfg_duplicate_imports,
        "forbidden_daemons_checked": forbidden_daemon_status,
        "forbidden_daemon_violations": forbidden_violations,
        "unconditional_container_mounts": unconditional_mount_findings,
        "unconditional_binfmt_starts": unconditional_binfmt_starts,
        "zero_forbidden_bg_daemons_pass": len(forbidden_violations) == 0,
        "zero_unconditional_container_mounts_pass": len(unconditional_mount_findings) == 0,
    }


# ---------------------------------------------------------------------------
# Fail-Closed --apply-plan Engine (Safe Staging Prune + Nested EROFS Unpack)
# ---------------------------------------------------------------------------

def apply_prune_and_unpack_plan(
    manifest_path: Path,
    staging_dir: Path,
    out_dir: Path,
    nested_erofs_dir: Path | None,
    file_contexts_path: Path | None,
    dump_erofs: Path | None,
    fsck_erofs: Path | None,
    erofs_export: Path | None,
    scratch_dir: Path,
    strip_sidecar_forbidden: bool = False,
) -> dict[str, Any]:
    """
    Fail-Closed staging applier:
      1. Validates manifest schema, every PRUNE_SAFE entry path (zero .. / symlink escape),
         protected allowlist re-check, and exact SHA-256 match against staged file.
      2. Refuses any unapproved or hash-mismatched deletion.
      3. Copies/prunes into isolated out_dir (NEVER mutates source images).
      4. Optionally unpacks approved nested EROFS images into out_dir/vendor_b/... with
         strict conflict detection, path-escape blocking, xattr & fs_config preservation.
    """
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest.get("prune_safe", [])
    if not isinstance(entries, list):
        raise ValueError("Invalid prune_manifest.json: missing 'prune_safe' list")

    # Guard against out_dir overlapping staging_dir (would destroy staging_dir before copy!)
    stage_real = staging_dir.resolve()
    out_real = out_dir.resolve()
    if out_real == stage_real or stage_real in out_real.parents or out_real in stage_real.parents:
        raise ValueError(
            f"Fail-Closed: out_dir ({out_real}) must not equal or overlap staging_dir ({stage_real})"
        )

    # Pre-validate ALL manifest entries before mutating anything (atomic Fail-Closed!)
    validated_removals: list[tuple[str, str, Path, str, int]] = []
    seen_removals: set[tuple[str, str]] = set()
    for item in entries:
        if item.get("decision") != "PRUNE_SAFE":
            raise ValueError(f"Refusing non-PRUNE_SAFE manifest item: {item.get('path')}")
        part = str(item.get("partition", ""))
        raw_p = str(item.get("path", ""))
        exp_sha = str(item.get("sha256", ""))
        if not part or "/" in part or ".." in part:
            raise ValueError(f"Invalid partition name in manifest: {part!r}")
        if ".." in raw_p.split("/") or "\x00" in raw_p:
            raise ValueError(f"Path traversal rejected in manifest: {raw_p!r}")
        rel_p = validate_safe_relpath(raw_p.lstrip("/"))
        if (part, rel_p) in seen_removals:
            raise ValueError(f"Duplicate prune_safe entry rejected in manifest: {part}:/{rel_p}")
        seen_removals.add((part, rel_p))
        # Re-check protected allowlist (defense in depth!)
        dummy_ent = FileEntry(
            partition=part,
            path="/" + rel_p,
            ftype="reg",
            mode=0o100644,
            uid=0,
            gid=0,
            size=int(item.get("size_bytes", 0)),
            sha256=exp_sha,
            selinux_ctx="-",
            link_target="-",
        )
        prot = check_protected_asset(dummy_ent)
        if prot is not None:
            raise ValueError(f"Fail-Closed: protected asset blocked at apply-time ({prot}): {part}:{raw_p}")

        part_root = staging_dir / part
        if not part_root.is_dir():
            raise ValueError(f"Missing staged partition directory: {part_root}")
        target = check_no_symlink_components(part_root, rel_p)
        if not target.is_file() or target.is_symlink():
            raise ValueError(f"Staged target missing or not a regular file: {target}")
        actual_sha = sha256_file(target)
        if actual_sha != exp_sha:
            raise ValueError(
                f"SHA-256 mismatch for {part}:/{rel_p}: expected {exp_sha}, got {actual_sha}"
            )
        validated_removals.append((part, rel_p, target, actual_sha, target.stat().st_size))

    # Pre-flight ALL nested EROFS archives BEFORE mutating out_dir (100% atomic Fail-Closed!)
    pre_unpacked_plans: list[dict[str, Any]] = []
    skipped_archives: list[dict[str, Any]] = []
    fs_config_lines = ["# target_path\tuid\tgid\tmode_oct\tselinux_ctx"]
    fc_delta_lines = ["# Auto-generated file_contexts delta for unpacked nested EROFS"]

    if nested_erofs_dir is not None:
        fc_rules: list[tuple[re.Pattern[str], str, str]] = []
        if file_contexts_path and file_contexts_path.is_file():
            fc_rules = parse_file_contexts_lines(
                file_contexts_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            )
        vendor_stage = staging_dir / "vendor_b"
        removed_vendor_paths = {"/vendor/" + rel_p for part, rel_p, _, _, _ in validated_removals if part == "vendor_b"}
        existing_vendor_paths: set[str] = set()
        if vendor_stage.is_dir():
            for r, ds, fs in os.walk(vendor_stage, followlinks=False):
                rp = Path(r)
                for fn in fs:
                    fp = rp / fn
                    vpath = "/vendor/" + fp.relative_to(vendor_stage).as_posix()
                    if vpath not in removed_vendor_paths:
                        existing_vendor_paths.add(vpath)
                for dn in list(ds):
                    dp = rp / dn
                    if dp.is_symlink():
                        ds.remove(dn)
                        vpath = "/vendor/" + dp.relative_to(vendor_stage).as_posix()
                        if vpath not in removed_vendor_paths:
                            existing_vendor_paths.add(vpath)

        claimed_unpacked: set[str] = set()
        for erofs_path in sorted(nested_erofs_dir.glob("*.erofs")):
            name = erofs_path.name
            policy = EXPECTED_NESTED_EROFS.get(
                name,
                {
                    "unpack_policy": "UNPACK_TO_VENDOR_FLAT",
                    "target_prefix": f"/vendor/sidecar_unpacked/{erofs_path.stem}",
                },
            )
            if policy["unpack_policy"] != "UNPACK_TO_VENDOR_FLAT":
                skipped_archives.append({
                    "name": name,
                    "action": "SKIPPED_EXTERNAL_ONDEMAND",
                    "policy": policy["unpack_policy"],
                })
                continue

            sub_tmp = scratch_dir / f"apply_unpack_{erofs_path.stem}"
            sub_tmp.mkdir(parents=True, exist_ok=True)
            ext_d = sub_tmp / "ext"
            ext_d.mkdir(parents=True, exist_ok=True)

            if not fsck_erofs or not fsck_erofs.is_file():
                raise RuntimeError("fsck.erofs is required for nested EROFS unpack")
            run_tool([str(fsck_erofs), str(erofs_path)])
            run_tool([str(fsck_erofs), f"--extract={ext_d}", "--overwrite", str(erofs_path)])

            if erofs_export and erofs_export.is_file():
                m_tsv = sub_tmp / "manifest.tsv"
                run_tool([str(erofs_export), str(erofs_path), "--manifest", str(m_tsv)])
                inner_entries = parse_erofs_export_tsv(name, m_tsv, ext_d)
            elif dump_erofs and dump_erofs.is_file():
                inner_entries = walk_erofs_via_dump_and_extract(name, dump_erofs, erofs_path, ext_d)
            else:
                raise RuntimeError("Either erofs-export or dump.erofs is required for nested EROFS unpack")

            stripped_entries: list[dict[str, Any]] = []
            if name == "sidecar_m4_unified.erofs":
                sc_hits = audit_sidecar_forbidden_assets(
                    [ie.path for ie in inner_entries if ie.ftype != "dir"]
                )
                if sc_hits:
                    if not strip_sidecar_forbidden:
                        raise ValueError(
                            f"Fail-Closed Sidecar forbidden asset blocked ({len(sc_hits)}): {sc_hits[:5]}"
                        )
                    hit_set = set(sc_hits)
                    filtered_entries: list[FileEntry] = []
                    for ie in inner_entries:
                        norm_p = ie.path.lstrip("/")
                        if ie.ftype != "dir" and norm_p in hit_set:
                            stripped_entries.append({
                                "archive": name,
                                "path": norm_p,
                                "size_bytes": ie.size,
                            })
                            continue
                        filtered_entries.append(ie)
                    inner_entries = filtered_entries

            target_prefix = policy["target_prefix"].rstrip("/")
            if not target_prefix.startswith("/vendor/"):
                raise ValueError(f"Unpack target must remain inside /vendor/: {target_prefix}")
            rel_prefix = validate_safe_relpath(target_prefix[len("/vendor/"):])

            # Pre-flight Fail-Closed checks: traversal, relative symlink escapes, conflicts, fs_config, xattrs!
            for ie in inner_entries:
                if ie.path == "/":
                    continue
                if ".." in ie.path.split("/") or "\x00" in ie.path:
                    raise ValueError(f"Nested EROFS path traversal blocked: {name}:{ie.path}")
                validate_safe_relpath(ie.path.lstrip("/"))
                if ie.ftype == "lnk" and ie.link_target and ie.link_target != "-":
                    if "\x00" in ie.link_target:
                        raise ValueError(f"Nested EROFS NUL symlink blocked: {name}:{ie.path}")
                    if not ie.link_target.startswith("/"):
                        rel_parent = os.path.dirname(ie.path).lstrip("/")
                        joined = os.path.normpath(os.path.join(rel_parent, ie.link_target))
                        if joined == ".." or joined.startswith("../"):
                            raise ValueError(
                                f"Fail-Closed relative symlink escape blocked: {name}:{ie.path} -> {ie.link_target}"
                            )
                if ie.uid < 0 or ie.gid < 0 or ie.mode <= 0:
                    raise ValueError(f"Fail-Closed incomplete fs_config on {name}:{ie.path}")
                full_tgt = target_prefix + ie.path
                if ie.ftype != "dir":
                    if full_tgt in existing_vendor_paths:
                        raise ValueError(f"Unpack conflict with existing vendor_b file: {full_tgt}")
                    if full_tgt in claimed_unpacked:
                        raise ValueError(f"Unpack conflict between nested EROFS archives: {full_tgt}")
                    claimed_unpacked.add(full_tgt)
                else:
                    if full_tgt in existing_vendor_paths:
                        raise ValueError(f"Unpack directory conflict with existing vendor_b entry: {full_tgt}")
                is_exec_or_lib = ie.ftype == "reg" and (ie.is_executable or ".so" in ie.basename)
                if is_exec_or_lib:
                    if not ie.selinux_ctx or ie.selinux_ctx == "-" or ":unlabeled:" in ie.selinux_ctx:
                        raise ValueError(
                            f"Fail-Closed xattr missing/unlabeled on {name}:{ie.path} ({ie.selinux_ctx})"
                        )
                    if fc_rules:
                        fc_ctx, fc_is_generic = lookup_file_context(fc_rules, full_tgt)
                        if fc_ctx is None or (ie.is_executable and (fc_is_generic or "_exec:" not in fc_ctx)):
                            fc_delta_lines.append(f"{re.escape(full_tgt)} {ie.selinux_ctx}")

            pre_unpacked_plans.append({
                "name": name,
                "target_prefix": target_prefix,
                "rel_prefix": rel_prefix,
                "ext_d": ext_d,
                "inner_entries": inner_entries,
                "stripped_entries": stripped_entries,
            })

    # ALL pre-flight checks passed -> commit to out_dir safely (preserving symlinks without following)
    if out_dir.exists():
        safe_remove_tree(out_dir)
    shutil.copytree(staging_dir, out_dir, symlinks=True)

    pruned_records: list[dict[str, Any]] = []
    pruned_bytes = 0
    for part, rel_p, _, actual_sha, sz in validated_removals:
        out_target = check_no_symlink_components(out_dir / part, rel_p)
        out_target.unlink()
        pruned_bytes += sz
        pruned_records.append({
            "partition": part,
            "path": "/" + rel_p,
            "size_bytes": sz,
            "sha256": actual_sha,
        })

    unpack_summary: dict[str, Any] = {"performed": False, "archives": []}
    if nested_erofs_dir is not None:
        vendor_out = out_dir / "vendor_b"
        vendor_out.mkdir(parents=True, exist_ok=True)
        unpacked_archives: list[dict[str, Any]] = list(skipped_archives)
        all_stripped_sidecar: list[dict[str, Any]] = []

        for plan in pre_unpacked_plans:
            name = plan["name"]
            target_prefix = plan["target_prefix"]
            rel_prefix = plan["rel_prefix"]
            ext_d = plan["ext_d"]
            inner_entries = plan["inner_entries"]
            plan_stripped = plan.get("stripped_entries", [])
            all_stripped_sidecar.extend(plan_stripped)
            files_unpacked = 0
            # Unpack directories first, then regular files, then symlinks (prevents intra-archive symlink shadow)
            ordered_entries = (
                [x for x in inner_entries if x.ftype == "dir"]
                + [x for x in inner_entries if x.ftype == "reg"]
                + [x for x in inner_entries if x.ftype == "lnk"]
            )
            for ie in ordered_entries:
                if ie.path == "/":
                    continue
                rel_inner = validate_safe_relpath(ie.path.lstrip("/"))
                dst = check_no_symlink_components(vendor_out, rel_prefix + "/" + rel_inner)
                full_tgt = target_prefix + ie.path
                fs_config_lines.append(
                    f"{full_tgt}\t{ie.uid}\t{ie.gid}\t{oct(stat.S_IMODE(ie.mode))[2:]:>04s}\t{ie.selinux_ctx}"
                )
                if ie.ftype == "dir":
                    dst.mkdir(parents=True, exist_ok=True)
                elif ie.ftype == "reg":
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    src = ext_d / rel_inner
                    shutil.copy2(src, dst)
                    files_unpacked += 1
                elif ie.ftype == "lnk":
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(ie.link_target, dst)

            unpacked_archives.append({
                "name": name,
                "action": "UNPACKED",
                "target_prefix": target_prefix,
                "files_unpacked": files_unpacked,
            })

        (out_dir / "unpack_fs_config.tsv").write_text("\n".join(fs_config_lines) + "\n", encoding="utf-8")
        (out_dir / "unpack_file_contexts.delta").write_text("\n".join(fc_delta_lines) + "\n", encoding="utf-8")
        unpack_summary = {
            "performed": True,
            "archives": unpacked_archives,
            "stripped_sidecar_assets": all_stripped_sidecar,
            "stripped_sidecar_count": len(all_stripped_sidecar),
            "stripped_sidecar_bytes": sum(int(x["size_bytes"]) for x in all_stripped_sidecar),
        }

    receipt = {
        "schema": "dijun.mod10c.fsp13.apply_receipt.v1",
        "pruned_count": len(pruned_records),
        "pruned_bytes": pruned_bytes,
        "pruned": pruned_records,
        "unpack": unpack_summary,
    }
    (out_dir / "apply_receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


# ---------------------------------------------------------------------------
# Audit Orchestrator & Markdown Summary Generator
# ---------------------------------------------------------------------------

def render_markdown_summary(report: dict[str, Any]) -> str:
    p = report["three_gate_prune"]
    n = report["nested_erofs_audit"]
    k = report["ko_scattering_audit"]
    ic = report["init_and_daemon_audit"]
    slp = report.get("super_lp_accounting", {})

    lines: list[str] = [
        "# dijun #10C FS P1-3 Real R3 Image Audit Summary",
        "",
        f"- **Audit Timestamp (UTC)**: `{report['audit_utc']}`",
        f"- **Images Source**: `{report['images_dir']}` (100% read-only, zero in-place modification)",
        f"- **Audit Backend**: `{report['backend']}`",
        f"- **Elapsed Seconds**: `{report['elapsed_sec']}s`",
        "",
        "## 1. EROFS Partition Superblock Baseline (`dump.erofs -s/-S`)",
        "",
        "| Partition | Image Bytes | Original Logical Bytes | Inodes | Regular Files | UUID | Compression |",
        "| :--- | ---: | ---: | ---: | ---: | :--- | :--- |",
    ]
    for pname, sb in sorted(report["partition_superblocks"].items()):
        lines.append(
            f"| `{pname}` | `{sb.get('file_bytes', 0):,}` | `{sb.get('total_original_bytes', 0):,}` "
            f"| `{sb.get('inode_count', 0):,}` | `{sb.get('regular_file_count', 0):,}` "
            f"| `{sb.get('uuid', '-')}` | `{sb.get('compr_algs', '-')}` |"
        )

    file_reclaim_b = p["prune_safe_bytes"]
    container_reclaim_b = slp.get("container_hmos_b_reclaimable_bytes", 0)
    combined_reclaim_b = file_reclaim_b + container_reclaim_b

    lines.extend([
        "",
        "## 2. Three-Gate Dead-Asset Prune Accounting (Fail-Closed)",
        "",
        f"- **Regular Files Scanned**: `{p['total_regular_files_scanned']:,}` "
        f"(ELFs parsed: `{p['total_elf_files_parsed']:,}`, Declarative configs scanned: `{p['total_config_files_scanned']:,}`)",
        f"- **Fixed-Point Closure Iterations**: `{p['closure_iterations']}`",
        f"- **PRUNE_SAFE (4 EROFS Partitions)**: **`{p['prune_safe_count']:,}` files / `{file_reclaim_b:,} B` (`{file_reclaim_b / (1024*1024):.2f} MiB`)**",
        f"- **LP `container_hmos_b` On-Demand Zeroing (`super.img` Slot 1)**: **`{container_reclaim_b:,} B` (`{container_reclaim_b / (1024*1024):.2f} MiB`)**",
        f"- **Combined Exact Reclaimable (4 EROFS + `container_hmos_b` LP)**: **`{combined_reclaim_b:,} B` (`{combined_reclaim_b / (1024**3):.3f} GiB` / `{combined_reclaim_b / (1024*1024):.2f} MiB`)**",
        f"- **Gate-Blocked (Protected / Referenced)**: `{p['blocked_count']:,}` files / `{p['blocked_bytes']:,} B` "
        f"(Gate 1B HDI passthrough: `{p.get('gate1b_hdi_passthrough_blocked_count', 0)}`, "
        f"Gate 2B ELF .rodata/.abc: `{p.get('gate2b_elf_rodata_blocked_count', 0)}`)",
        "",
        "### Per-Category `PRUNE_SAFE` Breakdown",
        "",
        "| Category | Files | Reclaimable Bytes | MiB |",
        "| :--- | ---: | ---: | ---: |",
    ])
    for cat, stats in sorted(p["category_totals"].items(), key=lambda kv: -kv[1]["bytes"]):
        lines.append(
            f"| `{cat}` | `{stats['files']:,}` | `{stats['bytes']:,}` | `{stats['bytes'] / (1024*1024):.2f}` |"
        )

    lines.extend([
        "",
        "### Gate-Blocked Items (Zero False-Positive Deletion Proof)",
        "",
        "| Partition | Path | Size (B) | Gate Block Reason |",
        "| :--- | :--- | ---: | :--- |",
    ])
    for bi in p["blocked"][:60]:
        rsn = "; ".join(bi["block_reasons"]).replace("|", "/")
        lines.append(f"| `{bi['partition']}` | `{bi['path']}` | `{bi['size_bytes']:,}` | `{rsn}` |")
    if len(p["blocked"]) > 60:
        lines.append(f"| ... | `(+{len(p['blocked']) - 60} more in JSON report)` | - | - |")

    lines.extend([
        "",
        "## 3. Nested `.erofs` Inventory & Zero-Loss `xattr` Unpack Audit",
        "",
        f"- **`vendor_b` Total `*.erofs` Found**: `{n['vendor_erofs_total_count']}` "
        f"(`/etc/sidecar/`: `{n['sidecar_dir_erofs_count']}`, exact 6 match: `{n['exact_six_sidecar_erofs_verified']}`)",
        f"- **Nested EROFS Combined Size**: `{n['total_nested_blob_bytes']:,} B` (`{n['total_nested_blob_mib']:.2f} MiB`)",
        f"- **Target Conflicts**: `{n['global_target_conflicts']}` | **Missing Inner Xattrs**: `{n['global_missing_inner_xattrs']}` | **Path Escapes**: `{n['global_path_escapes']}`",
        "",
        "| Archive | Blob Bytes | MiB | Inner Reg Files | Exec/Lib | Inner Xattr OK | FC Delta Needed | Policy | Target Prefix |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |",
    ])
    for a in n["archives"]:
        lines.append(
            f"| `{a['name']}` | `{a['size_bytes']:,}` | `{a['size_mib']:.2f}` "
            f"| `{a.get('inner_regular_files', 0):,}` | `{a.get('exec_and_lib_count', 0):,}` "
            f"| `{a.get('exec_and_lib_inner_xattr_ok', 0):,}` | `{a.get('exec_and_lib_fc_delta_needed', 0):,}` "
            f"| `{a['unpack_policy']}` | `{a['target_prefix']}` |"
        )

    lines.extend([
        "",
        "## 4. `.ko` Scattering, `init.O1_asic.cfg` Imports & Forbidden Background Daemons",
        "",
        f"- **Scattered `.ko` Outside `vendor_dlkm_b`**: `{k['scattered_ko_outside_vendor_dlkm_count']}` files (`{k['scattered_ko_total_bytes']:,} B`), self-duplicates: `{k['self_duplicate_ko_names']}`",
        f"- **`init.O1_asic.cfg` Duplicate / Redundant `/vendor/etc/init/*.cfg` Imports**: `{len(ic['init_o1_asic_redundant_vendor_imports'])}` redundant, `{len(ic['init_o1_asic_duplicate_imports'])}` duplicate (`PASS={ic['init_o1_asic_import_gate_pass']}`)",
        f"- **Forbidden Background Daemon Violations**: `{len(ic['forbidden_daemon_violations'])}` (`PASS={ic['zero_forbidden_bg_daemons_pass']}`)",
        f"- **Unconditional Container `post-fs` Mounts (`hyper_fusion`/`container_engine_r5`)**: `{len(ic['unconditional_container_mounts'])}` (`PASS={ic['zero_unconditional_container_mounts_pass']}`)",
        "",
    ])
    if ic["forbidden_daemon_violations"]:
        lines.append("### Forbidden Daemon Findings")
        for v in ic["forbidden_daemon_violations"]:
            lines.append(f"- `{v['service']}` in `{v['cfg']}`: disabled=`{v['disabled']}`, unconditional_starts=`{v['unconditional_job_starts']}`")
        lines.append("")
    if ic["unconditional_container_mounts"]:
        lines.append("### Unconditional Container Mount Findings (To Remove in #10C/#11.4)")
        for m in ic["unconditional_container_mounts"]:
            lines.append(f"- `{m['image']}` mounted in `{m['cfg']}@{m['job']}`: `{m['cmd']}`")
        lines.append("")

    md = "\n".join(lines) + "\n"
    assert "\u00b7" not in md, "Middle dot U+00B7 forbidden in Markdown output"
    return md


def audit_images_or_staged(
    images: dict[str, Path] | None,
    staged_roots: dict[str, Path] | None,
    super_img: Path | None,
    dump_erofs: Path | None,
    fsck_erofs: Path | None,
    erofs_export: Path | None,
    scratch_dir: Path,
    extra_candidates: set[tuple[str, str]],
    dlopen_allowlist: set[str],
    staged_xattr_maps: dict[str, dict[str, str]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    t0 = time.monotonic()
    scratch_dir.mkdir(parents=True, exist_ok=True)
    all_entries: list[FileEntry] = []
    part_superblocks: dict[str, Any] = {}
    backend_used = "staged_dir"

    if images:
        assert dump_erofs is not None and fsck_erofs is not None
        use_export = erofs_export is not None and erofs_export.is_file()
        backend_used = "dump.erofs+fsck.erofs+erofs-export" if use_export else "dump.erofs+fsck.erofs"

        def _load_one_image(item: tuple[str, Path]) -> tuple[str, dict[str, Any], list[FileEntry]]:
            pname, img_p = item
            sb = inspect_erofs_superblock(dump_erofs, img_p)
            p_scratch = scratch_dir / pname
            ext_d = p_scratch / "ext"
            ext_d.mkdir(parents=True, exist_ok=True)
            run_tool([str(fsck_erofs), f"--extract={ext_d}", "--overwrite", str(img_p)])
            if use_export:
                tsv_p = p_scratch / f"{pname}.tsv"
                assert erofs_export is not None
                run_tool([str(erofs_export), str(img_p), "--manifest", str(tsv_p)])
                ents = parse_erofs_export_tsv(pname, tsv_p, ext_d)
            else:
                ents = walk_erofs_via_dump_and_extract(pname, dump_erofs, img_p, ext_d)
            return pname, sb, ents

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(images))) as ex:
            for pname, sb, ents in ex.map(_load_one_image, sorted(images.items())):
                part_superblocks[pname] = sb
                all_entries.extend(ents)
    elif staged_roots:
        for pname, rdir in sorted(staged_roots.items()):
            xmap = (staged_xattr_maps or {}).get(pname)
            ents = scan_staged_directory(pname, rdir, xmap)
            all_entries.extend(ents)
            part_superblocks[pname] = {
                "image": str(rdir.name),
                "file_bytes": sum(e.size for e in ents if e.ftype == "reg"),
                "total_original_bytes": sum(e.size for e in ents if e.ftype == "reg"),
                "inode_count": len(ents),
                "regular_file_count": sum(1 for e in ents if e.ftype == "reg"),
                "uuid": "staged-dir",
                "compr_algs": "none",
            }
    else:
        raise ValueError("Either images or staged_roots must be provided")

    # 1. Three-Gate Dead-Asset Prune Closure
    prune_res = run_three_gate_closure(all_entries, extra_candidates, dlopen_allowlist)

    # 2. Parse vendor & system file_contexts for nested EROFS unpack verification
    fc_lines: list[str] = []
    for e in all_entries:
        if e.ftype == "reg" and e.basename == "file_contexts" and e.local_file is not None:
            fc_lines.extend(e.local_file.read_text(encoding="utf-8", errors="ignore").splitlines())
    fc_rules = parse_file_contexts_lines(fc_lines)

    # Retained vendor_b full paths (after removing PRUNE_SAFE vendor entries)
    pruned_vendor_paths = {
        x["full_path"] for x in prune_res["prune_safe"] if x["partition"] == "vendor_b"
    }
    vendor_entries = [e for e in all_entries if e.partition == "vendor_b"]
    retained_vendor_full = {
        e.full_path for e in vendor_entries
        if e.ftype != "dir" and e.full_path not in pruned_vendor_paths
    }

    # 3. 6 Nested EROFS Unpack & Xattr Audit
    nested_res = audit_nested_erofs_images(
        vendor_entries=vendor_entries,
        retained_vendor_full_paths=retained_vendor_full,
        file_contexts_rules=fc_rules,
        dump_erofs=dump_erofs,
        fsck_erofs=fsck_erofs,
        erofs_export=erofs_export,
        scratch_dir=scratch_dir,
    )

    # 4. Auxiliary P1-3 Integrity Audits
    ko_res = audit_ko_scattering(all_entries)
    init_res = audit_init_cfgs_and_forbidden_daemons(all_entries)

    # 5. Optional super.img LP accounting
    super_lp = read_super_lp_summary(super_img, scratch_dir) if super_img else {"present": False}

    elapsed = round(time.monotonic() - t0, 2)
    audit_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    full_report = {
        "schema": "dijun.mod10c.fsp13.audit_report.v1",
        "audit_utc": audit_utc,
        "images_dir": str(next(iter(images.values())).parent) if images else "staged_roots",
        "backend": backend_used,
        "elapsed_sec": elapsed,
        "partition_superblocks": part_superblocks,
        "three_gate_prune": prune_res,
        "nested_erofs_audit": nested_res,
        "sidecar_forbidden_assets_audit": {
            "blacklist_count": len(SIDECAR_FORBIDDEN_ASSETS),
            "hits_count": len(nested_res.get("sidecar_forbidden_assets_hits", [])),
            "hits_bytes": int(nested_res.get("sidecar_forbidden_assets_bytes", 0)),
            "hits": nested_res.get("sidecar_forbidden_assets_hits", []),
        },
        "ko_scattering_audit": ko_res,
        "init_and_daemon_audit": init_res,
        "super_lp_accounting": super_lp,
    }

    prune_manifest = {
        "schema": "dijun.mod10c.fsp13.prune_manifest.v1",
        "audit_utc": audit_utc,
        "prune_safe_count": prune_res["prune_safe_count"],
        "prune_safe_bytes": prune_res["prune_safe_bytes"],
        "blocked_count": prune_res["blocked_count"],
        "category_totals": prune_res["category_totals"],
        "partition_totals": prune_res["partition_totals"],
        "prune_safe": prune_res["prune_safe"],
    }
    return full_report, prune_manifest


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def discover_default_tools(script_path: Path) -> tuple[Path | None, Path | None, Path | None]:
    workspace = None
    for anc in script_path.resolve().parents:
        if (anc / "tools/erofs-utils-1.9.4/dump.erofs").exists():
            workspace = anc
            break
    if workspace is None:
        return None, None, None
    dump_p = workspace / "tools/erofs-utils-1.9.4/dump.erofs"
    fsck_p = workspace / "tools/erofs-utils-1.9.4/fsck.erofs"
    exp_env = os.environ.get("DIJUN_EROFS_EXPORT", "")
    exp_p: Path | None = None
    if exp_env and Path(exp_env).is_file():
        exp_p = Path(exp_env)
    elif (workspace / "tools/erofs-utils-1.9.4/erofs-export").is_file():
        exp_p = workspace / "tools/erofs-utils-1.9.4/erofs-export"
    else:
        which_exp = shutil.which("erofs-export")
        if which_exp:
            exp_p = Path(which_exp)
    return (
        dump_p if dump_p.exists() else None,
        fsck_p if fsck_p.exists() else None,
        exp_p,
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="dijun #10C FS P1-3 Three-Gate Dead-Asset Pruner & 6 Nested EROFS Audit/Unpack Engine"
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--audit-images", action="store_true", help="Read-only audit of EROFS partition images")
    mode.add_argument("--apply-plan", action="store_true", help="Fail-Closed staging prune + optional nested EROFS unpack")

    ap.add_argument("--images-dir", type=Path, help="Directory containing {system_b,vendor_b,sys_prod_b,chip_prod_b}.img")
    ap.add_argument("--staged-root", action="append", default=[], help="Partition staged dir as part_name=/abs/path")
    ap.add_argument("--super-img", type=Path, default=None, help="Optional super.img for LP container_hmos_b accounting")
    ap.add_argument("--dump-erofs", type=Path, default=None)
    ap.add_argument("--fsck-erofs", type=Path, default=None)
    ap.add_argument("--erofs-export", type=Path, default=None)
    ap.add_argument("--no-erofs-export", action="store_true", help="Force pure dump.erofs+fsck.erofs mode")
    ap.add_argument("--scratch-dir", type=Path, default=None, help="NVMe temporary scratch directory")
    ap.add_argument("--out-report", type=Path, default=None, help="Output JSON audit report path")
    ap.add_argument("--out-manifest", type=Path, default=None, help="Output Gate-3 prune_manifest.json path")
    ap.add_argument("--out-markdown", type=Path, default=None, help="Output Markdown audit summary path")
    ap.add_argument("--candidate-extra", type=Path, default=None, help="JSON list of [partition, path] extra candidates")

    # --apply-plan options
    ap.add_argument("--manifest", type=Path, default=None, help="Input prune_manifest.json for --apply-plan")
    ap.add_argument("--staging-dir", type=Path, default=None, help="Input staged root containing <partition>/ subdirs")
    ap.add_argument("--out-dir", type=Path, default=None, help="Isolated output directory for --apply-plan")
    ap.add_argument("--nested-erofs-dir", type=Path, default=None, help="Optional directory containing nested .erofs to unpack")
    ap.add_argument("--file-contexts", type=Path, default=None, help="Optional file_contexts for unpack delta check")
    ap.add_argument(
        "--strip-sidecar-forbidden",
        action="store_true",
        help="Strip SIDECAR_FORBIDDEN_ASSETS when unpacking sidecar_m4_unified.erofs (default: Fail-Closed error)",
    )

    args = ap.parse_args(argv)

    def_dump, def_fsck, def_exp = discover_default_tools(Path(__file__))
    dump_erofs = args.dump_erofs or def_dump
    fsck_erofs = args.fsck_erofs or def_fsck
    erofs_export = None if args.no_erofs_export else (args.erofs_export or def_exp)

    owns_scratch = args.scratch_dir is None
    nvme_base_created: Path | None = None
    if args.scratch_dir is not None:
        scratch_dir = args.scratch_dir
        scratch_dir.mkdir(parents=True, exist_ok=True)
    else:
        nvme_root: Path | None = None
        for anc in Path(__file__).resolve().parents:
            if (anc / "AGENTS.md").is_file() and (anc / "outputs").is_dir():
                nvme_root = anc / ".build_tmp/mod10c-fsp13-11p4"
                break
        if nvme_root is None:
            nvme_root = Path.home() / ".cache/paeonia-tmp/mod10c-fsp13-11p4"
        if not nvme_root.exists():
            nvme_base_created = nvme_root
        nvme_root.mkdir(parents=True, exist_ok=True)
        scratch_dir = Path(tempfile.mkdtemp(prefix="mod10c_fsp13_", dir=str(nvme_root)))

    try:
        if args.audit_images:
            images: dict[str, Path] | None = None
            staged_roots: dict[str, Path] | None = None
            super_img = args.super_img

            if args.images_dir is not None:
                images = {}
                for pname in ("system_b", "vendor_b", "sys_prod_b", "chip_prod_b"):
                    cand = args.images_dir / f"{pname}.img"
                    if cand.is_file():
                        images[pname] = cand
                if not images:
                    raise SystemExit(f"No partition EROFS images found in {args.images_dir}")
                if super_img is None and (args.images_dir / "super.img").is_file():
                    super_img = args.images_dir / "super.img"
            elif args.staged_root:
                staged_roots = {}
                for spec in args.staged_root:
                    pname, pdir = spec.split("=", 1)
                    staged_roots[pname] = Path(pdir)
            else:
                raise SystemExit("--audit-images requires --images-dir or --staged-root")

            extra_cands: set[tuple[str, str]] = set()
            if args.candidate_extra and args.candidate_extra.is_file():
                raw_ec = json.loads(args.candidate_extra.read_text(encoding="utf-8"))
                for pair in raw_ec:
                    extra_cands.add((str(pair[0]), normalize_erofs_path(str(pair[1]))))

            report, manifest = audit_images_or_staged(
                images=images,
                staged_roots=staged_roots,
                super_img=super_img,
                dump_erofs=dump_erofs,
                fsck_erofs=fsck_erofs,
                erofs_export=erofs_export,
                scratch_dir=scratch_dir,
                extra_candidates=extra_cands,
                dlopen_allowlist=set(DEFAULT_DLOPEN_ALLOWLIST),
            )

            if args.out_report:
                args.out_report.parent.mkdir(parents=True, exist_ok=True)
                args.out_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            if args.out_manifest:
                args.out_manifest.parent.mkdir(parents=True, exist_ok=True)
                args.out_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            if args.out_markdown:
                args.out_markdown.parent.mkdir(parents=True, exist_ok=True)
                args.out_markdown.write_text(render_markdown_summary(report), encoding="utf-8")

            p = report["three_gate_prune"]
            n = report["nested_erofs_audit"]
            slp = report["super_lp_accounting"]
            comb = p["prune_safe_bytes"] + slp.get("container_hmos_b_reclaimable_bytes", 0)
            print(
                f"MOD10C_FSP13_AUDIT_OK prune_safe_files={p['prune_safe_count']} "
                f"prune_safe_bytes={p['prune_safe_bytes']} blocked_files={p['blocked_count']} "
                f"container_lp_reclaim_bytes={slp.get('container_hmos_b_reclaimable_bytes', 0)} "
                f"combined_reclaim_bytes={comb} nested_erofs={n['sidecar_dir_erofs_count']} "
                f"elapsed_sec={report['elapsed_sec']}"
            )
            return 0

        # --apply-plan
        if not args.manifest or not args.staging_dir or not args.out_dir:
            raise SystemExit("--apply-plan requires --manifest, --staging-dir, and --out-dir")
        receipt = apply_prune_and_unpack_plan(
            manifest_path=args.manifest,
            staging_dir=args.staging_dir,
            out_dir=args.out_dir,
            nested_erofs_dir=args.nested_erofs_dir,
            file_contexts_path=args.file_contexts,
            dump_erofs=dump_erofs,
            fsck_erofs=fsck_erofs,
            erofs_export=erofs_export,
            scratch_dir=scratch_dir,
            strip_sidecar_forbidden=args.strip_sidecar_forbidden,
        )
        print(
            f"MOD10C_FSP13_APPLY_OK pruned_files={receipt['pruned_count']} "
            f"pruned_bytes={receipt['pruned_bytes']} unpacked={receipt['unpack']['performed']}"
        )
        return 0
    finally:
        if owns_scratch:
            safe_remove_tree(scratch_dir)
            if nvme_base_created is not None:
                try:
                    nvme_base_created.rmdir()
                except OSError:
                    pass


if __name__ == "__main__":
    raise SystemExit(main())
