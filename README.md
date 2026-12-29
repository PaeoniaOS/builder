**English** | [简体中文](README.zh-CN.md)

<div align="center">

<img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/paeonia-icon.svg" width="68" alt="PaeoniaOS" />

# PaeoniaOS/builder

Device recipe validator, Route A and local BYOF planners, EROFS/HMFS tooling, and MS_BIND hot-mount debugging tools.

[![CI](https://img.shields.io/github/actions/workflow/status/PaeoniaOS/builder/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/PaeoniaOS/builder?include_prereleases&style=flat-square&label=Release&color=23644C)](https://github.com/PaeoniaOS/builder/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C?style=flat-square)](LICENSE) [![Docs](https://img.shields.io/badge/Docs-PaeoniaOS-D62846?style=flat-square)](https://paeoniaos.com/tools/builder)

[Flagship Hub](https://github.com/PaeoniaOS/PaeoniaOS) | [Docs](https://paeoniaos.com/tools/builder) | [Device Matrix](https://github.com/PaeoniaOS/devices) | [Contributing](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md)

</div>

> [!NOTE]
> PaeoniaOS brings HarmonyOS and OpenHarmony to non-native hardware and is not a standalone operating system. Repositories hold only open-source code, configs, and documentation; no firmware or prebuilt images are hosted. See [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/byof-build-flow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/byof-build-flow-light.svg" />
    <img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/byof-build-flow-light.svg" width="860" alt="PaeoniaOS local BYOF synthesis and Route A planning flow" />
  </picture>
</p>

## Layout

| Path | Role |
| :--- | :--- |
| [`uniohos_builder/`](uniohos_builder/) | Stdlib-only Python CLI implementing recipe validation, Route A/B planning, and multi-repo workspace layout. |
| [`ohos-port-patches/`](ohos-port-patches/) | Staging area and submission notes for shared OpenHarmony upstream base patches. |
| [`schemas/device.schema.json`](schemas/device.schema.json) | JSON Schema `draft/2020-12` contract for `PaeoniaOS/devices` manifests. |
| [`examples/`](examples/) | Reference device manifest (`dijun-reference.yaml`) for local testing. |
| [`fs-tools/`](fs-tools/) | 16-worker EROFS packer (`64 KiB` cluster, hot code kept uncompressed), `HMFS` headers, and C helpers. |
| [`harness/`](harness/) | Single-subsystem `MS_BIND` hot-mount debugging tool defaulting strictly to `--dry-run`. |
| [`tests/`](tests/), [`scripts/`](scripts/) | Unit test suite (`test_builder.py`) and repository hygiene check (`check_hygiene.py`). |

<details>
<summary>CLI contracts, container references, and external tools</summary>

- **`validate-device`**: Validates [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) YAML manifests against `schemas/device.schema.json`, enforcing `zero_remote_blobs == true`, `zero_neverallow == true`, `bsp_profile`, optional `device_overlay_repo`, and `dtbo_target`.
- **`open-base-info` / `ohos-plan` (Route A: Open Source)**: Outputs `paeonia-ohos-open-base-<arch>.erofs` specs (legacy alias `uniohos-open-base-<arch>.erofs`) and a dry-run `southbound-oss` plan for `arm64` or `x86_64` with zero proprietary donor dependency.
- **`byof-plan` (Route B: Local BYOF)**: Generates a 5-step `--dry-run` local synthesis plan supporting `system_patch_mode` (`bind-mount`, `repack`, `hybrid`), `container_backend` (`donor-android-container`, `waydroid-lepton-oss`, `none`), and `unpacker` (`native` or user-installed external `haucet-readonly`).
- **`ws-init` / `paeonia-ws`**: Plans 2+2 multi-repo checkouts and OpenHarmony `device/soc`, `device/board`, and `vendor` symlink trees across 10 SoCs and 14 devices (or any `--device-yaml`), defaulting to `--dry-run` and rejecting `..` traversal.
- **External attributions**: Container roadmap references `Waydroid 1.6.3`, `Lepton`, `Redroid`, and MIT `hapsigner-rs`. Optional external unpacking credits [`ljlVink/haucet`](https://github.com/ljlVink/haucet) (`GPL-3.0-only`); no `haucet` code or binaries are bundled or redistributed here (see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
- **Flashing and script hygiene**: Board `fstab` and mount scripts live in `PaeoniaOS-Devices/<vendor>-<soc>-bsp/profiles/<vendor>/<codename>/fs/`. Flasher kits write physical partitions first and `super` last (supporting `_a`/`_b` and `--skip-recovery`). Windows `.bat`/`.cmd` scripts must stay pure 7-bit ASCII, no BOM, `CRLF`, no `chcp 65001`, and no quoted `set /p` caret escapes.

</details>

## Quick Start

```bash
pip install -e .

paeonia-builder validate-device examples/dijun-reference.yaml
paeonia-builder open-base-info --arch arm64
paeonia-builder ohos-plan --arch arm64 --dry-run
paeonia-builder byof-plan --device examples/dijun-reference.yaml --dry-run
paeonia-ws --list-devices
paeonia-builder ws-init --device oneplus/opd2513 --layout ohos-symlink --dry-run

# Compat alias `uniohos-builder` and `python3 -m uniohos_builder` also work
python3 -m unittest discover -s tests -v
python3 scripts/check_hygiene.py
```

## Related

- [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) and [builder docs](https://paeoniaos.com/tools/builder)
- [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices), [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core), [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

## License

- [Apache-2.0](LICENSE) (selected `fs-tools/` files carry `MIT` or dual `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX headers). Third-party tool notices in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
- Source code and configuration only; no proprietary binaries. Please sign commits with `git commit -s` (DCO 1.1). Unofficial community project; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
