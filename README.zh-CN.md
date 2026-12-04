[English](README.md) | **简体中文**

# UniOHOS/builder

**UniOHOS 机型配方校验、本地 BYOF 合成规划、文件系统工具链（`fs-tools`）与真机热调夹具**

> **开发阶段与合规说明**：UniOHOS 处于早期迭代阶段，接口与目录结构仍可能调整。公开仓库仅存放开源代码、构建配方与文档，不托管任何闭源固件或商业预编译镜像；完整合规与非官方关联说明见 [`LEGAL.zh-CN.md`](https://github.com/UniOHOS/.github/blob/main/LEGAL.zh-CN.md)。

---

## 核心功能

1. **声明式机型配方校验（`validate-device`）**：
   依据 [`schemas/device.schema.json`](schemas/device.schema.json) 校验 [`UniOHOS/devices`](https://github.com/UniOHOS/devices) 中的机型配方，核验零远程闭源下载、策略合规项，并支持手机、平板、笔记本、开发板及同芯片多机型字段（`bsp_profile`、可选 `device_overlay_repo`、`dtbo_target`）。
2. **方式 A：纯开源 OpenHarmony 基座规格（`open-base-info`）**：
   输出 `Apache-2.0` 的 `uniohos-open-base-<arch>.erofs` 构建规格清单（支持 `arm64` 与 `x86_64`）；完整构建配方与预编译测试镜像计划在后续版本发布。
3. **方式 B：本地 BYOF 固件合成规划（`byof-plan`）**：
   生成 5 步 `--dry-run` 纯离线合成规划（社区仓库 0 字节闭源托管）；端到端本地提取与全自动镜像拼装流水线正在持续补齐。
4. **文件系统工具链与真机热调夹具（`fs-tools/` 与 `harness/`）**：
   统一维护通用 `64KB PTE_CONT` Tier-0 EROFS 打包与对齐规则（`erofs_v2_64k_packer.py`）、用户态 `HMFS` UAPI `ioctl` 头文件，以及单子系统 `MS_BIND` 热挂载验证夹具 `harness/hotbind_test_harness.sh`（默认 `--dry-run`）。板级 `fstab` 与挂载脚本位于 `UniOHOS-Devices/<厂商>-<芯片>-bsp/profiles/<厂商>/<代号>/fs/`。

---

## 快速上手

```bash
pip install -e .

# 校验参考机型配方（Xiaomi 15S Pro / dijun）
uniohos-builder validate-device examples/dijun-reference.yaml

# 查看方式 A 纯开源根文件系统规格
uniohos-builder open-base-info --arch arm64

# 纯离线预演方式 B 本地 BYOF 合成计划
uniohos-builder byof-plan --device examples/dijun-reference.yaml --dry-run

# 运行单测与合规自检（免安装也可运行 python3 -m uniohos_builder）
python3 -m unittest discover -s tests -v
python3 scripts/check_hygiene.py
```

## 开源许可证与合规

- 采用 [Apache License, Version 2.0](LICENSE) 开源发布（`fs-tools/` 中部分工具源码/头文件带有兼容的 `MIT` 或双许可 `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX 声明）。
- **开源合规与贡献**：仅接收纯文本源码与配置（不含任何闭源固件或编译二进制），提交须附带 DCO 1.1 签名（`git commit -s`），详见 [`LEGAL.zh-CN.md`](https://github.com/UniOHOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/UniOHOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
- **非官方声明**：本项目为独立开源社区维护，与各芯片及终端厂商无隶属或背书关系，文中品牌名称仅用于硬件兼容说明。
