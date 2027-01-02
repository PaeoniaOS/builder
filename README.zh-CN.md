[English](README.md) | **简体中文**

<div align="center">

<img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/paeonia-icon.svg" width="68" alt="PaeoniaOS" />

# PaeoniaOS/builder

机型配方校验、路线 A 与路线 B 本地构建规划、EROFS/HMFS 工具集与 MS_BIND 热挂载调试工具。

[![CI 状态](https://img.shields.io/github/actions/workflow/status/PaeoniaOS/builder/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS/builder?include_prereleases&style=flat-square&label=%E7%89%88%E6%9C%AC&color=23644C)](https://github.com/PaeoniaOS/builder/releases) [![许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C?style=flat-square)](LICENSE) [![官网文档](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS-D62846?style=flat-square)](https://paeoniaos.com/zh/tools/builder)

[总仓入口](https://github.com/PaeoniaOS/PaeoniaOS) | [官网文档](https://paeoniaos.com/zh/tools/builder) | [机型矩阵](https://github.com/PaeoniaOS/devices) | [参与贡献](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)

</div>

> [!NOTE]
> PaeoniaOS 并非独立操作系统，仅为 HarmonyOS 与 OpenHarmony 非原生硬件移植提供开源适配代码，不托管固件（[`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)）。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/byof-build-flow-zh-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/byof-build-flow-zh-light.svg" />
    <img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/byof-build-flow-zh-light.svg" width="860" alt="PaeoniaOS 路线 A 与路线 B 本地 BYOF 构建流程图" />
  </picture>
</p>

## 目录结构

| 路径 | 职责 |
| :--- | :--- |
| [`uniohos_builder/`](uniohos_builder/) | 零第三方依赖的 Python CLI，覆盖配方校验、路线 A/B 规划与多仓工作区布局。 |
| [`ohos-port-patches/`](ohos-port-patches/) | 跨芯片通用的 OpenHarmony 上游基础补丁暂存与说明目录。 |
| [`schemas/device.schema.json`](schemas/device.schema.json) | 面向 `PaeoniaOS/devices` 机型配方的 JSON Schema（`draft/2020-12`）。 |
| [`examples/`](examples/) | 供本地联调与自检使用的参考配方 `dijun-reference.yaml`。 |
| [`fs-tools/`](fs-tools/) | 16 核单档 EROFS 打包器、`HMFS` UAPI `ioctl` 头文件与 C 辅助工具。 |
| [`harness/`](harness/) | 默认运行在 `--dry-run` 模式的单子系统 `MS_BIND` 热挂载调试工具。 |
| [`tests/`](tests/) | 单元测试集 `test_builder.py`、`test_catalog_ssot.py`（仓库卫生门禁由 `PaeoniaOS/.github` 统一提供）。 |

<details>
<summary>命令契约、外部工具致谢与脚本规范</summary>

- **`validate-device`**：依据 `schemas/device.schema.json` 校验 [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) 配方，强制检查 `zero_remote_blobs == true`、`zero_neverallow == true`、`bsp_profile`、可选 `device_overlay_repo` 与 `dtbo_target`。
- **`open-base-info` / `ohos-plan`（路线 A：纯开源）**：**仅作离线声明校验与步骤规划器，不执行真实编译或镜像打包**；生成 `paeonia-ohos-open-base-<arch>.erofs` 规格（兼容旧名 `uniohos-open-base-<arch>.erofs`，支持 `arm64`/`x86_64`）与零闭源供体依赖的 `southbound-oss` 干跑计划。
- **`byof-plan`（路线 B：本地 BYOF）**：**仅作离线声明校验与步骤规划器，不执行真实编译或镜像打包**；输出 5 步 `--dry-run` 本地合成计划，支持 `system_patch_mode`（`bind-mount`、`repack`、`hybrid`）、`container_backend`（`donor-android-container`、`waydroid-lepton-oss`、`none`）与 `unpacker`（`native` 或用户自装外部 `haucet-readonly`）。
- **`ws-init` / `paeonia-ws`（兼容别名）**：多仓工作区初始化已收口至旗舰主仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 的 `./paeonia`，`paeonia-ws` 仅作兼容别名；动态读取 [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) 权威设备台账 `catalog/devices.json`（支持 `--catalog`、`PAEONIA_DEVICES_CATALOG`、同级目录探测与离线快照回退，或任意 `--device-yaml`），默认**仅拉取公开仓**（显式传 `--include-private` 才纳入私有或未建仓），默认 `--dry-run` 并拦截 `..` 路径穿越与软链逃逸。
- **外部工具与参考项目**：开源 Android 容器运行时路线参考 [Waydroid](https://github.com/waydroid/waydroid)（`GPL-3.0-only`）、`Lepton`、[Redroid](https://github.com/remote-android/redroid-doc)（`Apache-2.0`）与 MIT `hapsigner-rs`。可选外部只读拆包工具致谢 [`ljlVink/haucet`](https://github.com/ljlVink/haucet)（`GPL-3.0-only`），本仓不内嵌也不分发其源码或二进制（见 [`THIRD_PARTY_NOTICES.zh-CN.md`](THIRD_PARTY_NOTICES.zh-CN.md)）。
- **刷写顺序与脚本编码**：板级 `fstab` 与挂载脚本位于 `PaeoniaOS-Devices/<厂商>-<芯片>-bsp/profiles/<厂商>/<代号>/fs/`。线刷脚本先刷物理分区、`super` 置末（支持 `_a`/`_b` 与 `--skip-recovery`）。Windows `.bat`/`.cmd` 脚本必须保持纯 7-bit ASCII、无 BOM、`CRLF`、禁 `chcp 65001`、禁引号内 `set /p` `^` 转义。

</details>

## 快速开始

`ohos-plan` 与 `byof-plan` **仅为离线声明校验与步骤规划器，不执行真实编译或镜像打包**。多仓工作区初始化已收口至 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 的 `./paeonia`，`paeonia-ws` 仅作兼容别名且默认仅拉取公开仓。

CI 范围：自动校验仓库卫生、`pyproject.toml` 入口、`tests/test_builder.py` 规划与 Schema 单测、`harness --dry-run`、`fs-tools` Python 语法与单测及 `fs-tools` C 测试；镜像合成、真实 EROFS 重打包、`hotbind` 执行与本地设备/固件输入不在 CI 验证。

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

paeonia-builder validate-device examples/dijun-reference.yaml
paeonia-builder open-base-info --arch arm64
paeonia-builder ohos-plan --arch arm64 --dry-run
paeonia-builder byof-plan --device examples/dijun-reference.yaml --dry-run
paeonia-ws --list-devices
paeonia-builder ws-init --device xiaomi/dijun --layout ohos-symlink --dry-run
# 仅在具备对应私有仓访问权限时才显式追加 --include-private

sh harness/hotbind_test_harness.sh --dry-run
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s fs-tools/tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -O -B ../.github/scripts/hygiene_gate.py --root . --profile default
```

## 参考资料与致谢

- [OpenHarmony](https://www.openharmony.cn/)（`Apache-2.0`）、[Linux EROFS](https://docs.kernel.org/filesystems/erofs.html)（`GPL-2.0-only`）与 [`erofs-utils`](https://git.kernel.org/pub/scm/linux/kernel/git/xiang/erofs-utils.git)（`GPL-2.0-or-later` / `Apache-2.0`）。
- [Waydroid](https://github.com/waydroid/waydroid)（`GPL-3.0-only`）与 [Redroid](https://github.com/remote-android/redroid-doc)（`Apache-2.0`）：开源容器架构参考。
- [`ljlVink/haucet`](https://github.com/ljlVink/haucet)（`GPL-3.0-only`）：可选外部用户自装只读拆包工具（不随仓分发）。
- [LLVM / Clang](https://llvm.org/)（`Apache-2.0 WITH LLVM-exception`）与 [SPDX License List](https://spdx.org/licenses/)。

## 相关仓库

- 总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 与[构建文档](https://paeoniaos.com/zh/tools/builder)
- [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)、[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)、[`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

## 许可

- [Apache-2.0](LICENSE)（`fs-tools/` 部分文件带 `MIT` 或 `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX 头）。外部工具声明见 [`THIRD_PARTY_NOTICES.zh-CN.md`](THIRD_PARTY_NOTICES.zh-CN.md)。
合规与 DCO 1.1：[`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) | [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
