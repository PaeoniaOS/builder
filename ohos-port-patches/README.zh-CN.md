[English](README.md) | **简体中文**

# OpenHarmony 上游基础补丁与软链构建导引（`ohos-port-patches/`）

本目录作为中立的标准承接目录，供各芯片与机型维护者自主提交**跨芯片通用的 OpenHarmony 上游基础补丁**以及**软链构建辅助脚本**（配合旗舰主仓 `PaeoniaOS/PaeoniaOS` 的 `./paeonia` 使用；`paeonia-ws` / `paeonia-builder ws-init --layout ohos-symlink` 仅作兼容别名）。

## 1. 建议目录约定

- `patches/<ohos-component>/<seq>-<topic>.patch`：由对应维护者自主提交的跨芯片最小上游基础补丁；
- `scripts/`：辅助 `device/soc`、`device/board`、`vendor` 软链编排与构建的纯文本脚本。

本目录默认不预塞任何他人代码或未授权补丁，全部内容由各芯片维护者通过 PR 自主提交与评审。

## 2. 提交与合规提示

- 每次提交请附带 DCO 1.1 `Signed-off-by:` 签署行，新增辅助脚本顶部须标注标准 SPDX 协议头；
- 补丁与脚本需兼容 `Apache-2.0`（或目标上游 OpenHarmony 组件协议），严禁混入闭源二进制、固件镜像或个人宿主机绝对路径；
- `paeonia-ws` 多仓工作区初始化用法见仓库根目录 [`README.zh-CN.md`](../README.zh-CN.md)。
