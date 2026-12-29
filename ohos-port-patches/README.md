**English** | [简体中文](README.zh-CN.md)

# OpenHarmony Port Patches & Symlink Helpers (`ohos-port-patches/`)

This directory is reserved as a neutral staging area for chip and board maintainers to independently contribute **cross-chip OpenHarmony upstream base patches** and **symlink-mode build helper scripts** (complementing `PaeoniaOS/PaeoniaOS` `./paeonia`; `paeonia-ws` / `paeonia-builder ws-init --layout ohos-symlink` remains a compatibility alias).

## 1. Intended Directory Convention

- `patches/<ohos-component>/<seq>-<topic>.patch`: Minimal, cross-chip upstream base patches submitted by their respective maintainers.
- `scripts/`: Pure-text helper scripts assisting symlinked `device/soc`, `device/board`, and `vendor` builds.

No pre-populated third-party patches are bundled here. Maintainers submit and review their own patches through pull requests.

## 2. Contribution & Compliance Notes

- Include DCO 1.1 `Signed-off-by:` trailers on every commit and SPDX headers on new helper scripts.
- Keep patches compatible with `Apache-2.0` (or the target upstream OpenHarmony component license) and free of proprietary binaries, firmware blobs, or personal workstation paths.
- See the root [`README.md`](../README.md) for `paeonia-ws` workspace initialization usage.
