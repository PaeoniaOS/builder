**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS/builder

[![CI](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS/builder?include_prereleases&label=Release)](https://github.com/PaeoniaOS/builder/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.com/tools/builder)

Device recipe validator, dry-run build/BYOF planners, EROFS/HMFS tooling (`fs-tools`), and `MS_BIND` hotbind harness. Part of [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) ([docs](https://paeoniaos.com/tools/builder)).

> HarmonyOS & OpenHarmony porting project (not a standalone operating system). No firmware or prebuilt images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

## Layout

| Path | Contents |
| :--- | :--- |
| [`uniohos_builder/`](uniohos_builder/) | Stdlib-only Python CLI (`validate-device`, `open-base-info`, `ohos-plan`, `byof-plan`, `ws-init` / `paeonia-ws`). |
| [`ohos-port-patches/`](ohos-port-patches/) | Staging directory and guide for OpenHarmony upstream base patches. |
| [`schemas/device.schema.json`](schemas/device.schema.json) | JSON Schema (`draft/2020-12`) for `PaeoniaOS/devices` recipes. |
| [`examples/`](examples/) | Reference recipes (`dijun-reference.yaml`). |
| [`fs-tools/`](fs-tools/) | 16-worker EROFS packer (`64 KiB` cluster, hot code `>= 64 KiB` uncompressed; `erofs_v2_64k_packer.py`), `HMFS` UAPI `ioctl` headers, and C helpers. |
| [`harness/`](harness/) | Single-subsystem `MS_BIND` [`hotbind_test_harness.sh`](harness/hotbind_test_harness.sh) (`--dry-run` default). |
| [`tests/`](tests/), [`scripts/`](scripts/) | `test_builder.py` and `check_hygiene.py`. |

## What It Does & Contracts

- `validate-device` checks [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) YAML manifests against `schemas/device.schema.json` (`zero_remote_blobs == true`, `zero_neverallow == true`, `bsp_profile`, optional `device_overlay_repo`, `dtbo_target`).
- `open-base-info` / `ohos-plan` (Approach A) emit `paeonia-ohos-open-base-<arch>.erofs` specs (legacy alias: `uniohos-open-base-<arch>.erofs`, `arm64`/`x86_64`) and a dry-run `southbound-oss` plan with no proprietary donor dependency.
- `byof-plan` (Approach B) emits a 5-step `--dry-run` local synthesis plan supporting `system_patch_mode` (`bind-mount`, `repack`, `hybrid`), `container_backend` (`donor-android-container`, `waydroid-lepton-oss`, `none`), and `unpacker` (`native` or user-installed external `haucet-readonly`).
- `ws-init` / `paeonia-ws` plans 2+2 multi-repo checkouts and OpenHarmony `device/soc`, `device/board`, `vendor` symlinks across 9 chipsets / 13 devices (or any `--device-yaml`), defaulting to `--dry-run` and rejecting `..` traversal.
- Container roadmap references `Waydroid 1.6.3`, `Lepton`, `Redroid`, and MIT `hapsigner-rs`. Optional external unpacking credits [`ljlVink/haucet`](https://github.com/ljlVink/haucet) (`GPL-3.0-only`); no `haucet` code or binaries are bundled or redistributed here (see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
- Board `fstab` and mount scripts live in `PaeoniaOS-Devices/<vendor>-<soc>-bsp/profiles/<vendor>/<codename>/fs/`. Flasher kits flash physical partitions first and `super` last (supporting `_a`/`_b` and `--skip-recovery`). Windows `.bat`/`.cmd` scripts must stay pure 7-bit ASCII, no BOM, `CRLF`, no `chcp 65001`, no quoted `set /p` caret escapes.

## Usage & Tests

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

- [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) umbrella repo and [builder docs](https://paeoniaos.com/tools/builder)
- [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices), [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core), [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

## License

- [Apache-2.0](LICENSE) (some `fs-tools/` files carry `MIT` or dual `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX headers). Third-party tool notices in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
- Source and config only (no proprietary binaries). Commits require `git commit -s` (DCO 1.1). Unofficial project; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
