[English](README.md) | **简体中文**

# UniOHOS/builder

**UniOHOS 系统构建工具、本地 BYOF 合成规划器、文件系统工具链（`fs-tools`）与真机热调夹具**

> **开发阶段、合规脱敏说明与共建邀请**
>
> 当前项目仍处于**早期积极完善阶段**，相关文档、接口与仓库结构后续可能会发生重大变更，暂不具备生产稳定性，使用前请充分知悉相关风险。
>
> 同时，出于开源许可证、第三方商标与合规性考虑，公开仓库中的部分代码、配置与路径已作**脱敏、参数化或裁剪处理**，不包含任何闭源固件或不适合公开托管的内容；开发者在自有设备上构建或适配时，需结合自身环境阅读相关代码并自行修订、配置或补充后方可正常使用。十分欢迎各位开发者通过 Issue、Discussions 与 Pull Request 积极加入 UniOHOS，一起完善各模块与更多机型支持。

> **法律与商标非官方免责声明**
>
> **UniOHOS** 是面向鸿蒙生态移植开发与多硬件平台适配的独立非营利开源技术社区。
> 1. **非官方声明**：本社区与华为技术有限公司（Huawei）、开放原子开源基金会（OpenAtom Foundation）、小米科技有限责任公司（Xiaomi）、高通（Qualcomm）、联发科（MediaTek）、Arm Limited 或任何终端制造商**均无隶属、合作、授权或官方背书关系**。文档中提及的 `OpenHarmony`、`HarmonyOS`、`鸿蒙`、`Xiaomi`、`HyperOS`、`XRING`、`玄戒`、`Snapdragon`、`Dimensity` 等名称均为各自权利人的商标，此处仅依据商标法「指示性合理使用（Nominative Fair Use）」原则客观描述兼容硬件与接口规格。
> 2. **零专有二进制托管原则**：`UniOHOS` 与 `UniOHOS-Devices` 旗下所有 Git 源码仓库仅存放原创开源代码、构建配方与文档；**绝不存储、托管或再分发任何提取自商业零售设备的专有系统镜像、闭源动态库、闭源内核模块、可信应用、闭源固件或商业应用包**。

---

## 核心功能

1. **声明式机型配方校验（`validate-device`）**：
   依据 [`schemas/device.schema.json`](schemas/device.schema.json) 校验 [`UniOHOS/devices`](https://github.com/UniOHOS/devices) 中的机型配方，核验零远程闭源下载、工程阶段合法性与策略合规项，并原生支持同芯多机型字段（`bsp_profile`、可选 `device_overlay_repo`、`dtbo_target`）。
2. **方式 A：纯开源 OpenHarmony 基座构建规格（`open-base-info`）**：
   输出 `Apache-2.0` 的 `uniohos-open-base-arm64.erofs` 构建规格清单（配方随本仓提供，预编译测试镜像计划通过后续 CI Release 发布）。
3. **方式 B：本地 BYOF 固件合成规划器（`byof-plan`）**：
   `v0.1.0` 提供 5 步 `--dry-run` 纯离线合成规划（社区服务器 0 字节闭源托管）；端到端本地原厂提取与全自动镜像拼装流水线欢迎开发者通过 PR 持续补齐。
4. **文件系统工具链与真机热调夹具（`fs-tools/` 与 `harness/`）**：
   全社区唯一源：通用 `64KB PTE_CONT` Tier-0 EROFS 打包与对齐规则（`erofs_v2_64k_packer.py`）、纯用户态 `HMFS` UAPI `ioctl` 头文件，以及单子系统 `MS_BIND` 热挂载验证夹具 `harness/hotbind_test_harness.sh`（默认 `--dry-run` 安全预演）；各机型的 `fstab` 与板级挂载脚本存放于 `UniOHOS-Devices/<厂商>-<芯片>-bsp/profiles/<厂商>/<代号>/fs/`。

---

## 快速上手

```bash
pip install -e .

# 校验参考机型配方（Xiaomi 15S Pro / dijun）
uniohos-builder validate-device examples/dijun-reference.yaml

# 查看方式 A 纯开源根文件系统构建规格
uniohos-builder open-base-info

# 纯离线预演方式 B 本地 BYOF 合成计划
uniohos-builder byof-plan --device examples/dijun-reference.yaml --dry-run

# 运行单测与合规自检（免安装也可运行 python3 -m uniohos_builder）
python3 -m unittest discover -s tests -v
python3 scripts/check_hygiene.py
```

## 开源许可证

采用 [Apache License, Version 2.0](LICENSE) 开源发布（`fs-tools/` 中部分工具源码/头文件带有兼容的 `MIT` 或双许可 `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX 声明）。
