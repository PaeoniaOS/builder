[English](README.md) | **简体中文**

# 单子系统热挂载测试夹具（`harness/`）

`hotbind_test_harness.sh` 用于在已解锁的开发测试机上通过 `MS_BIND` 对单个子系统执行快速内环验证，避免每次修改都重新打包数 GB 的 `super` 镜像。

- 默认严格运行在 `--dry-run` 只读预演模式（不改动设备状态）；
- 支持一键卸载还原与面向 OLED 测试设备的息屏保护建议。
