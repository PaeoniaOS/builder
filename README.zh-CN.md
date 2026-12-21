[English](README.md) | **简体中文**

# PaeoniaOS/builder

[![CI 状态](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/builder/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS/builder?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS/builder/releases) [![开源许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.github.io/docs/zh/tools/builder)

**面向 HarmonyOS / OpenHarmony 移植的机型配方校验、本地 BYOF 合成规划、文件系统工具链（`fs-tools`）与真机热调夹具（PaeoniaOS）**

> **官方文档专题**：[Builder 构建与 BYOF 规划文档：PaeoniaOS 文档站](https://paeoniaos.github.io/docs/zh/tools/builder)  
> **项目定位与合规说明**：**把鸿蒙带到更多设备。** PaeoniaOS **并非独立操作系统**，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的开源项目（提供硬件适配层、内核校验、图形恢复与测试工具）。当前处于早期迭代阶段，公开仓库不托管闭源固件或商业预编译镜像；完整合规与非官方关联说明见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

---

## 1. 仓库目录结构

| 目录 / 文件 | 核心职责 |
| :--- | :--- |
| [`uniohos_builder/`](uniohos_builder/) | 零第三方依赖 Python CLI 包（`validate-device`、`open-base-info`、`byof-plan`）。 |
| [`schemas/device.schema.json`](schemas/device.schema.json) | 面向 [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) 的声明式机型 JSON Schema（`draft/2020-12`）。 |
| [`examples/`](examples/) | 参考声明式机型配方示例（如 `dijun-reference.yaml`）。 |
| [`fs-tools/`](fs-tools/) | 统一 16 核单档 EROFS 打包规则（`64 KiB` 簇、`>= 64 KiB` 热代码免压、无空洞对齐；`erofs_v2_64k_packer.py`）、`HMFS` UAPI `ioctl` 头文件与 C 文件系统工具。 |
| [`harness/`](harness/) | 单子系统 `MS_BIND` 热挂载夹具 [`hotbind_test_harness.sh`](harness/hotbind_test_harness.sh)（默认 `--dry-run`）。 |
| [`tests/`](tests/) 与 [`scripts/`](scripts/) | 单元测试套件（`test_builder.py`）与仓库卫生门禁（`check_hygiene.py`）。 |

---

## 2. 核心功能与工程契约

1. **声明式机型配方校验（`validate-device`）**：
   依据 [`schemas/device.schema.json`](schemas/device.schema.json) 校验 [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) 中的机型配方，核验零远程闭源下载（`zero_remote_blobs == true`）、策略零冲突（`zero_neverallow == true`），并支持手机、平板、笔记本、开发板及同芯片多机型字段（`bsp_profile`、可选 `device_overlay_repo`、`dtbo_target`）。
2. **方式 A：纯开源 OpenHarmony 基座规格（`open-base-info`）**：
   输出 `Apache-2.0` 的 `uniohos-open-base-<arch>.erofs` 构建规格清单（支持 `arm64` 与 `x86_64`）；完整构建配方与预编译测试镜像计划在后续版本发布。
3. **方式 B：本地 BYOF 固件合成规划（`byof-plan`）**：
   生成 5 步 `--dry-run` 纯离线合成规划（社区仓库 0 字节闭源托管）；端到端本地提取与全自动镜像拼装流水线正在持续补齐。
4. **文件系统工具链与真机热调夹具（`fs-tools/` 与 `harness/`）**：
   统一维护 16 核单档 EROFS 打包规则（`64 KiB` 簇、`>= 64 KiB` 热代码免压、无空洞对齐；`erofs_v2_64k_packer.py`）、用户态 `HMFS` UAPI `ioctl` 头文件，以及单子系统 `MS_BIND` 热挂载验证夹具 `harness/hotbind_test_harness.sh`（默认 `--dry-run`）。板级 `fstab` 与挂载脚本位于 `PaeoniaOS-Devices/<厂商>-<芯片>-bsp/profiles/<厂商>/<代号>/fs/`。

### 双槽线刷与 Windows 批处理纯 ASCII 契约

- 板级线刷套件原生支持 `_a`/`_b` 槽位选择、物理分区优先刷写（`super` 最后刷入）以及 `--skip-recovery`。
- Windows `.bat`/`.cmd` 批处理脚本强制执行 100% 纯 7-bit ASCII、零 UTF-8 BOM、严格 `CRLF` 换行、禁用 `chcp 65001` 与禁用引号内 `set /p` `^` 转义字符。

---

## 3. 快速上手（CLI 与单测）

```bash
pip install -e .

# 校验参考机型配方（Xiaomi 15S Pro / dijun）
paeonia-builder validate-device examples/dijun-reference.yaml

# 查看方式 A 纯开源根文件系统规格
paeonia-builder open-base-info --arch arm64

# 纯离线预演方式 B 本地 BYOF 合成计划
paeonia-builder byof-plan --device examples/dijun-reference.yaml --dry-run

# 运行单测（兼容别名 `uniohos-builder` 已同步保留；免安装可运行 python3 -m uniohos_builder）
python3 -m unittest discover -s tests -v
```

---

## 4. 相关仓库

- **官方文档站点**：[Builder 构建与 BYOF 规划专题](https://paeoniaos.github.io/docs/zh/tools/builder)
- **声明式机型总表**：[`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- **核心运行态与芯片仓**：[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core) 与 [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

---

## 5. 开源许可证与合规

- 采用 [Apache License, Version 2.0](LICENSE) 开源发布（`fs-tools/` 中部分工具源码/头文件带有兼容的 `MIT` 或双许可 `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX 声明）。
- **开源合规与贡献**：仅接收纯文本源码与配置（不含任何闭源固件或编译二进制），提交须附带 DCO 1.1 签名（`git commit -s`），提交 PR 前可运行 `python3 scripts/check_hygiene.py` 自检，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
- **项目定位与非官方声明**：PaeoniaOS 并非独立操作系统，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的独立开源项目，与各芯片及终端厂商无隶属或背书关系，文中品牌名称仅用于硬件兼容说明。
