**English** | [简体中文](THIRD_PARTY_NOTICES.zh-CN.md)

# Third-Party Notices & External Tool Attributions (`PaeoniaOS/builder`)

`PaeoniaOS/builder` is licensed under the **Apache License, Version 2.0** (`Apache-2.0`).

## 1. External Optional Read-Only Firmware Unpacker (`GPL-3.0-only`, NOT Bundled)

- **Project**: [`ljlVink/haucet`](https://github.com/ljlVink/haucet)
- **License**: `GPL-3.0-only`
- **Integration Boundary**: Independent, optional, user-installed external CLI invoked purely out-of-process for read-only operations (`online`, `unpack`, `partition-info`, `oeminfo`, `entropy`). Write, repack, and flashing commands (`erofs repack`, `fastboot`) are explicitly rejected under `unpacker: "haucet-readonly"`.
- **Non-Bundling Statement**: PaeoniaOS (`Apache-2.0`) **does NOT embed, vendor, link, redistribute, or relicense** any `haucet` binary or source code. Users who choose `haucet-readonly` install it separately on their own machine directly from upstream under `GPL-3.0-only`.

## 2. Long-Term Open-Source Container & Signing References

- **[Waydroid](https://github.com/waydroid/waydroid) (`1.6.3`)** (`GPL-3.0-only`, upstream architectural reference only; not bundled in `PaeoniaOS/builder`).
- **`Lepton` & [Redroid](https://github.com/remote-android/redroid-doc)** (`Apache-2.0`, upstream open-source Linux Android container references for the reserved `container-oss` phase).
- **`hapsigner-rs`** (`MIT`, referenced signing toolchain direction for pure open-source OpenHarmony workflows).
