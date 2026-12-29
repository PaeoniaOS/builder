[English](THIRD_PARTY_NOTICES.md) | **简体中文**

# 第三方声明与外部工具鸣谢（`PaeoniaOS/builder`）

`PaeoniaOS/builder` 基于 **Apache License, Version 2.0**（`Apache-2.0`）开源发布。

## 1. 外部可选只读拆包工具（`GPL-3.0-only`，不内嵌不分发）

- **上游项目**：[`ljlVink/haucet`](https://github.com/ljlVink/haucet)
- **上游协议**：`GPL-3.0-only`
- **调用边界**：仅作为独立、可选、由用户自行安装的外部 CLI 以子进程方式执行只读操作（`online`、`unpack`、`partition-info`、`oeminfo`、`entropy`）；在 `unpacker: "haucet-readonly"` 模式下明确拒绝 `erofs repack` 与 `fastboot` 等写入/刷写命令。
- **不捆绑声明**：PaeoniaOS（`Apache-2.0`）**不内嵌、不链接、不二次分发、不重授权** `haucet` 的任何二进制文件或源码。需要使用该模式的开发者请自行从上游仓库按 `GPL-3.0-only` 条款安装。

## 2. 远期开源容器与签名工具参考

- **[Waydroid](https://github.com/waydroid/waydroid)（`1.6.3`）**（`GPL-3.0-only`，仅作远期架构参考，不捆绑进 `PaeoniaOS/builder`）。
- **`Lepton` 与 [Redroid](https://github.com/remote-android/redroid-doc)**（`Apache-2.0`，预留 `container-oss` 接口槽的远期开源容器参考路线）。
- **`hapsigner-rs`**（`MIT`，纯开源 OpenHarmony 工作流参考签名工具链方向）。
