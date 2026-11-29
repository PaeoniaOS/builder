**English** | [简体中文](README.zh-CN.md)

# UniOHOS/builder

**System Build CLI, Local BYOF Synthesis Planner, Filesystem Tooling (`fs-tools`), and Hotbind Test Harness**

> **Early Development & Compliance Sanitization Notice**
>
> UniOHOS is currently under **active early development**. Documentation, interfaces, and repository layouts may undergo major breaking changes and are **not yet considered stable**; please understand the risks before testing or relying on any component.
>
> For open-source license, trademark, and compliance reasons, parts of the code, configurations, and paths in these public repositories have been **sanitized, parameterized, or omitted**, and no proprietary firmware or non-public workarounds are included. Developers building on their own hardware will need to review the source and locally configure, revise, or supplement relevant sections to use them properly. Developers and device porters are warmly welcome to join via Issues, Discussions, and Pull Requests to improve the ecosystem together.

> **Legal & Trademark Notice**
>
> **UniOHOS** is an independent, non-profit open-source community dedicated to OpenHarmony ecosystem porting and multi-platform hardware adaptation.
> 1. **Non-Affiliation**: UniOHOS is **NOT** affiliated with, endorsed by, sponsored by, or authorized by Huawei Technologies Co., Ltd., the OpenAtom Foundation, Xiaomi Corporation, Qualcomm Incorporated, MediaTek Inc., Arm Limited, or any device manufacturer. Product and technology names such as `OpenHarmony`, `HarmonyOS`, `Xiaomi`, `HyperOS`, `XRING`, `Snapdragon`, `Dimensity`, and `Arm` are trademarks of their respective owners and are referenced strictly under **Nominative Fair Use** to describe hardware compatibility and interface specifications.
> 2. **Zero Proprietary Binary Hosting**: UniOHOS and UniOHOS-Devices Git repositories host **ONLY** original open-source source code, build recipes, and documentation. **Zero bytes** of proprietary system images, closed-source shared libraries, closed-source kernel modules, trusted applications, proprietary firmware, or commercial packages are stored, hosted, or redistributed.

---

## Core Capabilities

1. **Declarative `device.yaml` Validation (`validate-device`)**:
   Validates any device recipe from [`UniOHOS/devices`](https://github.com/UniOHOS/devices) against [`schemas/device.schema.json`](schemas/device.schema.json), enforcing universal compliance invariants (`zero_remote_blobs == true`, `zero_neverallow == true`, valid `engineering_stage`) and supporting multi-device-per-SoC fields (`bsp_profile`, optional `device_overlay_repo`, `dtbo_target`).
2. **Approach A Pure Open-Source Rootfs Specification (`open-base-info`)**:
   Outputs the `Apache-2.0` OpenHarmony-based `uniohos-open-base-arm64.erofs` build manifest for Stage 1 / Stage 2 hardware bring-up (recipe included here; prebuilt test image planned for a follow-up CI Release).
3. **Approach B Local BYOF Synthesis Planner (`byof-plan`)**:
   In `v0.1.0`, generates a reproducible 5-step `--dry-run` local synthesis plan for combining user-owned local device partitions with open-source adaptation layers — **0 bytes** of vendor firmware are hosted remotely. Full automated local extraction and end-to-end image assembly are planned to be completed iteratively via community PRs.
4. **Storage & Hotbind Tooling (`fs-tools/` & `harness/`)**:
   Single source for generic `64KB PTE_CONT` Tier-0 EROFS packing rules (`erofs_v2_64k_packer.py`), pure user-space `HMFS` UAPI `ioctl` headers, and the single-subsystem `MS_BIND` `hotbind_test_harness.sh` (`--dry-run` by default). Device-specific `fstab` and mount scripts live in `UniOHOS-Devices/<vendor>-<soc>-bsp/profiles/<vendor>/<codename>/fs/`.

---

## Quick Start

```bash
pip install -e .

# Validate the reference device recipe (Xiaomi 15S Pro / dijun)
uniohos-builder validate-device examples/dijun-reference.yaml

# Inspect Approach A pure open-source rootfs recipe metadata
uniohos-builder open-base-info

# Dry-run Approach B local BYOF synthesis plan (100% offline, zero remote blobs)
uniohos-builder byof-plan --device examples/dijun-reference.yaml --dry-run

# Run unit tests & hygiene gate (also runnable without install via python3 -m uniohos_builder)
python3 -m unittest discover -s tests -v
python3 scripts/check_hygiene.py
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (selected utility headers/sources under `fs-tools/` carry compatible `MIT` / dual `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)` SPDX headers).
