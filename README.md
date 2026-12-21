**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS/builder

[![CI](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS/builder?include_prereleases&label=Release)](https://github.com/PaeoniaOS/builder/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.github.io/docs/tools/builder)

**Device Recipe Validator, BYOF Synthesis Planner, Filesystem Tooling (`fs-tools`), and Hotbind Test Harness**

> **Official Documentation**: [Builder & BYOF Guide — PaeoniaOS Docs Portal](https://paeoniaos.github.io/docs/tools/builder)  
> **Project Scope & Compliance**: **Bringing HarmonyOS to more devices.** PaeoniaOS is **not a standalone operating system**; it is an open-source project porting HarmonyOS & OpenHarmony to non-native hardware (BSP, verification, recovery, and tooling). Currently under active development with zero proprietary firmware or prebuilt commercial images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

---

## 1. Repository Layout

| Directory / File | Role |
| :--- | :--- |
| [`uniohos_builder/`](uniohos_builder/) | Python CLI package (`validate-device`, `open-base-info`, `byof-plan`) with zero third-party dependencies. |
| [`schemas/device.schema.json`](schemas/device.schema.json) | Canonical JSON Schema (`draft/2020-12`) for `PaeoniaOS/devices` device recipes. |
| [`examples/`](examples/) | Reference declarative recipes (such as `dijun-reference.yaml`). |
| [`fs-tools/`](fs-tools/) | Unified 16-worker EROFS packer (`64 KiB` cluster, hot code `>= 64 KiB` uncompressed, no hole padding; `erofs_v2_64k_packer.py`), `HMFS` UAPI `ioctl` headers, and C filesystem helpers. |
| [`harness/`](harness/) | Single-subsystem `MS_BIND` [`hotbind_test_harness.sh`](harness/hotbind_test_harness.sh) (`--dry-run` by default). |
| [`tests/`](tests/) & [`scripts/`](scripts/) | Unit tests (`test_builder.py`) and repository compliance gate (`check_hygiene.py`). |

---

## 2. Core Capabilities & Hygiene Contract

1. **Declarative `device.yaml` Validation (`validate-device`)**:
   Validates device recipes from [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) against [`schemas/device.schema.json`](schemas/device.schema.json), checking `zero_remote_blobs == true`, `zero_neverallow == true`, and multi-form-factor fields (phone, tablet, laptop, SBC; multi-device `bsp_profile`, optional `device_overlay_repo`, `dtbo_target`).
2. **Approach A Pure Open-Source Rootfs Specification (`open-base-info`)**:
   Prints the `Apache-2.0` OpenHarmony-based `uniohos-open-base-<arch>.erofs` specification (`arm64` / `x86_64`). Prebuilt rootfs releases and automated build recipes are planned in upcoming milestones.
3. **Approach B Local BYOF Synthesis Planner (`byof-plan`)**:
   Generates a reproducible 5-step `--dry-run` local synthesis plan combining user-owned local device partitions with open-source adaptation layers (zero vendor blobs hosted remotely). Automated local extraction and end-to-end assembly scripts are under development.
4. **Storage & Hotbind Tooling (`fs-tools/` & `harness/`)**:
   Single source for generic unified 16-worker EROFS packing rules (`64 KiB` cluster, hot code `>= 64 KiB` uncompressed; `erofs_v2_64k_packer.py`), user-space `HMFS` UAPI `ioctl` headers, and the single-subsystem `MS_BIND` `hotbind_test_harness.sh` (`--dry-run` by default). Device-specific `fstab` and mount scripts live in `PaeoniaOS-Devices/<vendor>-<soc>-bsp/profiles/<vendor>/<codename>/fs/`.

### Dual-Slot & Windows Batch Hygiene Contract

- Board flasher kits support `_a`/`_b` slot selection, physical-partition-first ordering (`super` flashed last), and `--skip-recovery`.
- Windows `.bat`/`.cmd` scripts strictly enforce pure 7-bit ASCII, zero UTF-8 BOM, strict `CRLF`, zero `chcp 65001`, and zero quoted `set /p` caret escapes.

---

## 3. Quick Start (CLI & Tests)

```bash
pip install -e .

# Validate the reference device recipe (Xiaomi 15S Pro / dijun)
paeonia-builder validate-device examples/dijun-reference.yaml

# Inspect Approach A pure open-source rootfs metadata
paeonia-builder open-base-info --arch arm64

# Dry-run Approach B local BYOF synthesis plan (100% offline, zero remote blobs)
paeonia-builder byof-plan --device examples/dijun-reference.yaml --dry-run

# Run unit tests (compat alias `uniohos-builder` also installed; or run `python3 -m uniohos_builder`)
python3 -m unittest discover -s tests -v
```

---

## 4. Related Repositories

- **Official Documentation Portal**: [Builder & BYOF Reference](https://paeoniaos.github.io/docs/tools/builder)
- **Validated Device Manifests**: [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- **Runtime & Silicon Consumers**: [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core) and [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

---

## 5. License & Compliance

- Licensed under the [Apache License, Version 2.0](LICENSE) (selected utility headers/sources under `fs-tools/` carry compatible `MIT` or dual `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX headers).
- **Compliance & Contributing**: Source and configuration only (zero proprietary binaries); commits require DCO 1.1 sign-off (`git commit -s`); run `python3 scripts/check_hygiene.py` before opening a PR. See [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
- **Non-Affiliation**: PaeoniaOS is not a standalone operating system; it is an independent open-source project porting HarmonyOS & OpenHarmony to non-native hardware, not affiliated with any silicon or device vendor; brand names are used solely for hardware compatibility identification.
