[English](README.md) | **简体中文**

# PaeoniaOS/builder

[![CI 状态](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS/builder?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS/builder/releases) [![开源许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.com/zh/tools/builder)

**面向 HarmonyOS / OpenHarmony 移植的机型配方校验、本地 BYOF 合成规划、文件系统工具链（`fs-tools`）与真机热调夹具（PaeoniaOS）**

> **官方文档专题**：[Builder 构建与 BYOF 规划文档：PaeoniaOS 文档站](https://paeoniaos.com/zh/tools/builder)  
> **项目定位与合规说明**：**把鸿蒙带到更多设备。** PaeoniaOS **并非独立操作系统**，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的开源项目（提供硬件适配层、内核校验、图形恢复与测试工具）。当前处于早期迭代阶段，公开仓库不托管闭源固件或商业预编译镜像；完整合规与非官方关联说明见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

---

## 1. 仓库目录结构

| 目录 / 文件 | 核心职责 |
| :--- | :--- |
| [`uniohos_builder/`](uniohos_builder/) | 零第三方依赖 Python CLI 包（`validate-device`、`open-base-info`、`ohos-plan`、`byof-plan`、`ws-init` / `paeonia-ws`）。 |
| [`ohos-port-patches/`](ohos-port-patches/) | 面向各芯片维护者的跨芯片 OpenHarmony 上游基础补丁与软链构建辅助导引目录。 |
| [`schemas/device.schema.json`](schemas/device.schema.json) | 面向 [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) 的声明式机型 JSON Schema（`draft/2020-12`）。 |
| [`examples/`](examples/) | 参考声明式机型配方示例（如 `dijun-reference.yaml`）。 |
| [`fs-tools/`](fs-tools/) | 统一 16 核单档 EROFS 打包规则（`64 KiB` 簇、`>= 64 KiB` 热代码免压、无空洞对齐；`erofs_v2_64k_packer.py`）、`HMFS` UAPI `ioctl` 头文件与 C 文件系统工具。 |
| [`harness/`](harness/) | 单子系统 `MS_BIND` 热挂载夹具 [`hotbind_test_harness.sh`](harness/hotbind_test_harness.sh)（默认 `--dry-run`）。 |
| [`tests/`](tests/) 与 [`scripts/`](scripts/) | 单元测试套件（`test_builder.py`）与仓库卫生门禁（`check_hygiene.py`）。 |

---

## 2. 核心功能与工程契约

1. **声明式机型配方校验（`validate-device`）**：
   依据 [`schemas/device.schema.json`](schemas/device.schema.json) 校验 [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) 中的机型配方，核验零远程闭源下载（`zero_remote_blobs == true`）、策略零冲突（`zero_neverallow == true`），并支持手机、平板、笔记本、开发板及同芯片多机型字段（`bsp_profile`、可选 `device_overlay_repo`、`dtbo_target`）。
2. **方式 A：纯开源 OpenHarmony 基座规格与规划（`open-base-info` / `ohos-plan`）**：
   输出 `Apache-2.0` 的 `paeonia-ohos-open-base-<arch>.erofs` 构建规格清单（兼容旧名 `uniohos-open-base-<arch>.erofs`，支持 `arm64` 与 `x86_64`），并可通过 `ohos-plan` 生成通用南向（`southbound-oss`）组装步骤、HDI/VDI 校验与零闭源供体断言的干跑计划。
3. **方式 B：本地 BYOF 固件合成规划（`byof-plan`）**：
   生成 5 步 `--dry-run` 纯离线合成规划（社区仓库 0 字节闭源托管、零内嵌 GPL-3.0 二进制），支持 `system_patch_mode`（`bind-mount` 优先不重压 `system.img`，或 `repack`/`hybrid` 16 核混合 EROFS 兜底）、`container_backend`（`hmos-donor` 可选 `donor-android-container`，或 `waydroid-lepton-oss` / `none`）与 `unpacker`（`native` 或用户自装外部只读 `haucet-readonly` 子进程）。
4. **远期开源容器参考与外部工具鸣谢**：
   远期开源安卓容器路线参考 `Waydroid 1.6.3`、`Lepton`、`Redroid` 与 MIT 协议 `hapsigner-rs`；外部可选只读拆包工具正式鸣谢 [`ljlVink/haucet`](https://github.com/ljlVink/haucet)（`GPL-3.0-only`），详见 [`THIRD_PARTY_NOTICES.zh-CN.md`](THIRD_PARTY_NOTICES.zh-CN.md)。PaeoniaOS（`Apache-2.0`）不内嵌、不二次分发、不重授权其二进制或源码。
5. **文件系统工具链与真机热调夹具（`fs-tools/` 与 `harness/`）**：
   统一维护 16 核单档 EROFS 打包规则（`64 KiB` 簇、`>= 64 KiB` 热代码免压、无空洞对齐；`erofs_v2_64k_packer.py`）、用户态 `HMFS` UAPI `ioctl` 头文件，以及单子系统 `MS_BIND` 热挂载验证夹具 `harness/hotbind_test_harness.sh`（默认 `--dry-run`）。板级 `fstab` 与挂载脚本位于 `PaeoniaOS-Devices/<厂商>-<芯片>-bsp/profiles/<厂商>/<代号>/fs/`。
6. **2+2 多仓工作区一键检出与软链装配规划（`ws-init` / `paeonia-ws`）**：
   内置 7 大芯片组 / 10 台在研机型映射表（亦支持 `--device-yaml`），输出 `PaeoniaOS/{core,builder,gki-sdk,ohos-kernel-drivers,mesa-ohos}`、厂商跨代仓（如 `qualcomm-common`）、芯片双仓 `<soc>-{bsp,kernel}` 与机型双仓 `<device>-{overlay,firmware}` 清单及 OpenHarmony `device/soc`、`device/board`、`vendor` 软链映射计划（默认 `--dry-run`，严格拦截 `..` 目录穿越）。

### 双槽线刷与 Windows 批处理纯 ASCII 契约

- 板级线刷套件原生支持 `_a`/`_b` 槽位选择、物理分区优先刷写（`super` 最后刷入）以及 `--skip-recovery`。
- Windows `.bat`/`.cmd` 批处理脚本强制执行 100% 纯 7-bit ASCII、零 UTF-8 BOM、严格 `CRLF` 换行、禁用 `chcp 65001` 与禁用引号内 `set /p` `^` 转义字符。

---

## 3. 快速上手（CLI 与单测）

```bash
pip install -e .

# 校验参考机型配方（Xiaomi 15S Pro / dijun）
paeonia-builder validate-device examples/dijun-reference.yaml

# 查看方式 A 纯开源根文件系统规格（paeonia-ohos-open-base-<arch>.erofs）
paeonia-builder open-base-info --arch arm64

# 纯离线预演纯开源 OpenHarmony 顶层计划（零闭源供体断言）
paeonia-builder ohos-plan --arch arm64 --dry-run

# 纯离线预演方式 B 本地 BYOF 合成计划
paeonia-builder byof-plan --device examples/dijun-reference.yaml --dry-run

# 预演 2+2 多仓工作区检出与 OpenHarmony 软链映射计划
paeonia-ws --list-devices
paeonia-builder ws-init --device oneplus/opd2513 --layout ohos-symlink --dry-run

# 运行单测与合规自检（兼容别名 `uniohos-builder` 已同步保留；免安装可运行 python3 -m uniohos_builder）
python3 -m unittest discover -s tests -v
python3 scripts/check_hygiene.py
```

---

## 4. 相关仓库

- **官方文档站点**：[Builder 构建与 BYOF 规划专题](https://paeoniaos.com/zh/tools/builder)
- **声明式机型总表**：[`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- **核心运行态与芯片仓**：[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core) 与 [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

---

## 5. 开源许可证与合规

- 采用 [Apache License, Version 2.0](LICENSE) 开源发布（`fs-tools/` 中部分工具源码/头文件带有兼容的 `MIT` 或双许可 `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX 声明）。外部可选只读工具鸣谢（`ljlVink/haucet`，`GPL-3.0-only`，不内嵌不分发）与远期开源容器参考（`Waydroid 1.6.3` / `Lepton` / `Redroid` / `hapsigner-rs`）见 [`THIRD_PARTY_NOTICES.zh-CN.md`](THIRD_PARTY_NOTICES.zh-CN.md)。
- **开源合规与贡献**：仅接收纯文本源码与配置（不含任何闭源固件或编译二进制），提交须附带 DCO 1.1 签名（`git commit -s`），详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
- **项目定位与非官方声明**：PaeoniaOS 并非独立操作系统，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的独立开源项目，与各芯片及终端厂商无隶属或背书关系，文中品牌名称仅用于硬件兼容说明。
