**English** | [简体中文](README.zh-CN.md)

# Hotbind Test Harness (`harness/`)

`hotbind_test_harness.sh` enables fast single-subsystem `MS_BIND` inner-loop testing on an unlocked development device without repacking full multi-gigabyte `super` images.

- Defaults strictly to `--dry-run` (zero device mutation).
- Supports automatic rollback and optional screen-off guard for OLED test devices.
