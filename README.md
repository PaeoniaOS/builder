**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS/builder

[![CI](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS/builder?include_prereleases&label=Release)](https://github.com/PaeoniaOS/builder/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.com/tools/builder)

**Device Recipe Validator, BYOF Synthesis Planner, Filesystem Tooling (`fs-tools`), and Hotbind Test Harness**

> **Official Documentation**: [Builder & BYOF Guide — PaeoniaOS Docs Portal](https://paeoniaos.com/tools/builder)  
> **Project Scope & Compliance**: **Bringing HarmonyOS to more devices.** PaeoniaOS is **not a standalone operating system**; it is an open-source project porting HarmonyOS & OpenHarmony to non-native hardware (BSP, verification, recovery, and tooling). Currently under active development with zero proprietary firmware or prebuilt commercial images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

---

## 1. Repository Layout

| Directory / File | Role |
| :--- | :--- |
| [`uniohos_builder/`](uniohos_builder/) | Python CLI package (`validate-device`, `open-base-info`, `ohos-plan`, `byof-plan`, `ws-init` / `paeonia-ws`) with zero third-party dependencies. |
| [`ohos-port-patches/`](ohos-port-patches/) | Neutral staging guide for cross-chip OpenHarmony upstream base patches and symlink build helpers. |
| [`schemas/device.schema.json`](schemas/device.schema.json) | Canonical JSON Schema (`draft/2020-12`) for `PaeoniaOS/devices` device recipes. |
| [`examples/`](examples/) | Reference declarative recipes (such as `dijun-reference.yaml`). |
| [`fs-tools/`](fs-tools/) | Unified 16-worker EROFS packer (`64 KiB` cluster, hot code `>= 64 KiB` uncompressed, no hole padding; `erofs_v2_64k_packer.py`), `HMFS` UAPI `ioctl` headers, and C filesystem helpers. |
| [`harness/`](harness/) | Single-subsystem `MS_BIND` [`hotbind_test_harness.sh`](harness/hotbind_test_harness.sh) (`--dry-run` by default). |
| [`tests/`](tests/) & [`scripts/`](scripts/) | Unit tests (`test_builder.py`) and repository compliance gate (`check_hygiene.py`). |

---

## 2. Core Capabilities & Hygiene Contract

1. **Declarative `device.yaml` Validation (`validate-device`)**:
   Validates device recipes from [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) against [`schemas/device.schema.json`](schemas/device.schema.json), checking `zero_remote_blobs == true`, `zero_neverallow == true`, and multi-form-factor fields (phone, tablet, laptop, SBC; multi-device `bsp_profile`, optional `device_overlay_repo`, `dtbo_target`).
2. **Approach A Pure Open-Source Rootfs Specification & Planner (`open-base-info` / `ohos-plan`)**:
   Prints the `Apache-2.0` OpenHarmony-based `paeonia-ohos-open-base-<arch>.erofs` specification (legacy compat alias: `uniohos-open-base-<arch>.erofs`, `arm64` / `x86_64`) and generates a dry-run `southbound-oss` top-layer assembly plan asserting zero proprietary donor dependencies.
3. **Approach B Local BYOF Synthesis Planner (`byof-plan`)**:
   Generates a reproducible 5-step `--dry-run` local synthesis plan supporting optional `system_patch_mode` (`bind-mount` preferred without repacking `system.img`, or `repack` / `hybrid` 16-worker EROFS fallback), `container_backend` (`donor-android-container` on `hmos-donor`, `waydroid-lepton-oss`, or `none`), and `unpacker` (`native` or external user-installed read-only `haucet-readonly` subprocess; zero vendor blobs or GPL-3.0 binaries hosted remotely).
4. **Two-Stage Container Roadmap & Upstream Tool Attribution**:
   Long-term open-source container research references `Waydroid 1.6.3`, `Lepton`, `Redroid`, and MIT-licensed `hapsigner-rs`. Optional external read-only firmware unpacking acknowledges [`ljlVink/haucet`](https://github.com/ljlVink/haucet) (`GPL-3.0-only`); see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). PaeoniaOS (`Apache-2.0`) does not embed, redistribute, or relicense `haucet` binaries or source code.
5. **Storage & Hotbind Tooling (`fs-tools/` & `harness/`)**:
   Single source for generic unified 16-worker EROFS packing rules (`64 KiB` cluster, hot code `>= 64 KiB` uncompressed; `erofs_v2_64k_packer.py`), user-space `HMFS` UAPI `ioctl` headers, and the single-subsystem `MS_BIND` `hotbind_test_harness.sh` (`--dry-run` by default). Device-specific `fstab` and mount scripts live in `PaeoniaOS-Devices/<vendor>-<soc>-bsp/profiles/<vendor>/<codename>/fs/`.
6. **2+2 Multi-Repo Workspace Checkout & Symlink Planner (`ws-init` / `paeonia-ws`)**:
   Zero-dependency planner covering 7 chipsets / 10 devices (or any `--device-yaml`), emitting checkout manifests for `PaeoniaOS/{core,builder,gki-sdk,ohos-kernel-drivers,mesa-ohos}`, optional vendor common repos (e.g. `qualcomm-common`), `<soc>-{bsp,kernel}`, and `<device>-{overlay,firmware}`, plus optional OpenHarmony `device/soc`, `device/board`, and `vendor` symlink layouts (`--dry-run` by default; strict path-traversal rejection).

### Dual-Slot & Windows Batch Hygiene Contract

- Board flasher kits support `_a`/`_b` slot selection, physical-partition-first ordering (`super` flashed last), and `--skip-recovery`.
- Windows `.bat`/`.cmd` scripts strictly enforce pure 7-bit ASCII, zero UTF-8 BOM, strict `CRLF`, zero `chcp 65001`, and zero quoted `set /p` caret escapes.

---

## 3. Quick Start (CLI & Tests)

```bash
pip install -e .

# Validate the reference device recipe (Xiaomi 15S Pro / dijun)
paeonia-builder validate-device examples/dijun-reference.yaml

# Inspect Approach A pure open-source rootfs metadata (paeonia-ohos-open-base-<arch>.erofs)
paeonia-builder open-base-info --arch arm64

# Generate dry-run pure open-source OpenHarmony top-layer plan (zero donor assertion)
paeonia-builder ohos-plan --arch arm64 --dry-run

# Dry-run Approach B local BYOF synthesis plan (100% offline, zero remote blobs)
paeonia-builder byof-plan --device examples/dijun-reference.yaml --dry-run

# Dry-run 2+2 multi-repo workspace checkout & OpenHarmony symlink layout
paeonia-ws --list-devices
paeonia-builder ws-init --device oneplus/opd2513 --layout ohos-symlink --dry-run

# Run unit tests & hygiene gate (compat alias `uniohos-builder` also installed; or run `python3 -m uniohos_builder`)
python3 -m unittest discover -s tests -v
python3 scripts/check_hygiene.py
```

---

## 4. Related Repositories

- **Official Documentation Portal**: [Builder & BYOF Reference](https://paeoniaos.com/tools/builder)
- **Validated Device Manifests**: [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- **Runtime & Silicon Consumers**: [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core) and [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

---

## 5. License & Compliance

- Licensed under the [Apache License, Version 2.0](LICENSE) (selected utility headers/sources under `fs-tools/` carry compatible `MIT` or dual `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX headers). See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for external optional tool attributions (`ljlVink/haucet`, `GPL-3.0-only`, not bundled) and open-source container references (`Waydroid 1.6.3` / `Lepton` / `Redroid` / `hapsigner-rs`).
- **Compliance & Contributing**: Source and configuration only (zero proprietary binaries); commits require DCO 1.1 sign-off (`git commit -s`). See [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
- **Non-Affiliation**: PaeoniaOS is not a standalone operating system; it is an independent open-source project porting HarmonyOS & OpenHarmony to non-native hardware, not affiliated with any silicon or device vendor; brand names are used solely for hardware compatibility identification.
