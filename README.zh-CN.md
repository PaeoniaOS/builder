[English](README.md) | **简体中文**

# PaeoniaOS/builder

[![CI 状态](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS/builder?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS/builder/releases) [![开源许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.com/zh/tools/builder)

机型配方校验、纯离线构建与 BYOF 规划、EROFS/HMFS 工具（`fs-tools`）与 `MS_BIND` 热调夹具。所属总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS)（[文档](https://paeoniaos.com/zh/tools/builder)）。

> HarmonyOS 与 OpenHarmony 移植项目（并非独立操作系统）。不托管固件或预编译镜像，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

## 目录结构

| 路径 | 内容 |
| :--- | :--- |
| [`uniohos_builder/`](uniohos_builder/) | 零第三方依赖 Python CLI（`validate-device`、`open-base-info`、`ohos-plan`、`byof-plan`、`ws-init` / `paeonia-ws`）。 |
| [`ohos-port-patches/`](ohos-port-patches/) | OpenHarmony 上游基础补丁暂存与说明目录。 |
| [`schemas/device.schema.json`](schemas/device.schema.json) | `PaeoniaOS/devices` 机型配方 JSON Schema（`draft/2020-12`）。 |
| [`examples/`](examples/) | 参考配方（`dijun-reference.yaml`）。 |
| [`fs-tools/`](fs-tools/) | 16 核单档 EROFS 打包器（`64 KiB` 簇、`>= 64 KiB` 热代码免压；`erofs_v2_64k_packer.py`）、`HMFS` UAPI `ioctl` 头文件与 C 辅助工具。 |
| [`harness/`](harness/) | 单子系统 `MS_BIND` 夹具 [`hotbind_test_harness.sh`](harness/hotbind_test_harness.sh)（默认 `--dry-run`）。 |
| [`tests/`](tests/)、[`scripts/`](scripts/) | `test_builder.py` 与 `check_hygiene.py`。 |

## 功能与约束

- `validate-device` 按 `schemas/device.schema.json` 校验 [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) 配方（`zero_remote_blobs == true`、`zero_neverallow == true`、`bsp_profile`、可选 `device_overlay_repo`、`dtbo_target`）。
- `open-base-info` / `ohos-plan`（方式 A）输出 `paeonia-ohos-open-base-<arch>.erofs` 规格（兼容旧名 `uniohos-open-base-<arch>.erofs`，支持 `arm64`/`x86_64`）与零闭源供体 `southbound-oss` 干跑计划。
- `byof-plan`（方式 B）输出 5 步 `--dry-run` 本地合成计划，支持 `system_patch_mode`（`bind-mount`、`repack`、`hybrid`）、`container_backend`（`donor-android-container`、`waydroid-lepton-oss`、`none`）与 `unpacker`（`native` 或用户自装外部 `haucet-readonly`）。
- `ws-init` / `paeonia-ws` 规划 9 芯片 / 13 机型（或 `--device-yaml`）的 2+2 多仓检出与 OpenHarmony `device/soc`、`device/board`、`vendor` 软链布局，默认 `--dry-run` 并拒绝 `..` 路径穿越。
- 开源容器路线参考 `Waydroid 1.6.3`、`Lepton`、`Redroid` 与 MIT `hapsigner-rs`。外部可选只读拆包工具致谢 [`ljlVink/haucet`](https://github.com/ljlVink/haucet)（`GPL-3.0-only`），本仓不内嵌、不分发其源码或二进制（见 [`THIRD_PARTY_NOTICES.zh-CN.md`](THIRD_PARTY_NOTICES.zh-CN.md)）。
- 板级 `fstab` 与挂载脚本位于 `PaeoniaOS-Devices/<厂商>-<芯片>-bsp/profiles/<厂商>/<代号>/fs/`。线刷脚本先刷物理分区、`super` 置末（支持 `_a`/`_b` 与 `--skip-recovery`）。Windows `.bat`/`.cmd` 必须纯 7-bit ASCII、无 BOM、`CRLF`、禁 `chcp 65001`、禁引号内 `set /p` `^` 转义。

## 使用与测试

```bash
pip install -e .

paeonia-builder validate-device examples/dijun-reference.yaml
paeonia-builder open-base-info --arch arm64
paeonia-builder ohos-plan --arch arm64 --dry-run
paeonia-builder byof-plan --device examples/dijun-reference.yaml --dry-run
paeonia-ws --list-devices
paeonia-builder ws-init --device oneplus/opd2513 --layout ohos-symlink --dry-run

# 兼容别名 `uniohos-builder` 与 `python3 -m uniohos_builder` 仍可用
python3 -m unittest discover -s tests -v
python3 scripts/check_hygiene.py
```

## 相关仓库

- 总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 与[文档](https://paeoniaos.com/zh/tools/builder)
- [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)、[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)、[`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

## 许可

- [Apache-2.0](LICENSE)（`fs-tools/` 部分文件带 `MIT` 或 `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX 头）。外部工具声明见 [`THIRD_PARTY_NOTICES.zh-CN.md`](THIRD_PARTY_NOTICES.zh-CN.md)。
- 仅收源码与配置，不含闭源二进制；提交附 `git commit -s`（DCO 1.1）。非官方项目，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
