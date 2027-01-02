# AGENTS.md (PaeoniaOS/builder)

## 1. Identity & Real Status
- **Repository**: `PaeoniaOS/builder` - Declarative device recipe validator, Route A/B planners, EROFS/HMFS fs-tools, and hotbind harness.
- **Real Status**: `Host-Tested-Only` (CI and clean-container host checks only; downstream hardware bring-up is out-of-band).
- **Scope**: Tooling and source components for porting; **not** a standalone operating system, with **zero** vendor closed-source images, firmware, or proprietary binaries committed.

## 2. Directory Ownership & Key Symbols
- `uniohos_builder/`: stdlib PEP 420 namespace package (`cli.py`, `ws.py`, `ws_validation.py`, `ws_executor.py`, `catalog_loader.py`, `validator.py`, `yaml_loader.py`; zero `__init__.py`, zero bare `assert`).
- `schemas/device.schema.json` (authoritative schema incl. `"tv"` and optional `soc.external_upstream`), `schemas/devices.snapshot.json` (offline fallback snapshot), `examples/dijun-reference.yaml`, `ohos-port-patches/`.
- `fs-tools/`: `tools/erofs_v2_64k_packer.py`, `tools/dijun_fs_v2_tool.c`, `tests/test_fs_v2_suite.c`.
- `harness/hotbind_test_harness.sh`, `tests/test_builder.py`, `tests/test_catalog_ssot.py`.

## 3. Clean-Container Verified Commands & CI Boundary
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O -B ../.github/scripts/hygiene_gate.py --root . --profile default
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest discover -s fs-tools/tests -v
sh harness/hotbind_test_harness.sh --dry-run
```
- **CI Verifies**: hygiene, pyproject.toml entrypoints, tests/test_builder.py planner/schema unit tests, harness --dry-run, fs-tools Python syntax/unit tests, and fs-tools C suite checks.
- **CI Does NOT Verify**: image synthesis, real EROFS repacking, hotbind execution, or local device/firmware inputs.

## 4. Hard Invariants
- **DCO 1.1**: Every commit requires `Signed-off-by: Name <email>` (`git commit -s`); preserve single-branch `main`.
- **License Boundary**: `Apache-2.0` (selected `fs-tools/` files carry `MIT` or `Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note)`). Never mix `GPL-2.0-only` code into `Apache-2.0`/`MIT` directories or vice versa.
- **Zero Blobs & Zero Private URLs**: No vendor firmware/binaries/closed-source images, no workstation paths, and no uncreated/private repository 404 URLs.
- **No Middot Punctuation**: Keep docs, comments, and templates free of middot characters (`U+00B7` and `U+30FB`).
- **Cross-Repo Doc Sync**: On push/PR changes affecting layout, CLI, or status, sync this `README.md`/`README.zh-CN.md`, `PaeoniaOS/docs`, `PaeoniaOS/PaeoniaOS` (`manifests/devices.toml`), `PaeoniaOS/devices`, and org profile READMEs.

## 5. Anti-Hallucination & Known Limits
- **`[PLAN_ONLY]`**: `open-base-info`, `ohos-plan`, `byof-plan`, and `ws-init --dry-run` are declarative offline planners only; they do not compile OS images or run builds.
- `ws-init` (`paeonia-ws`) defaults to public repositories only; optional `haucet` unpacking is external user-installed `GPL-3.0-only` (never vendored).
- `fs-tools/tests/test_storage_b40_donor130_regression.py` skips donor-image tests unless `DIJUN_B40_EXTRACT` is set.
- Do not invent unexported scripts, unverified commands, or synthetic device test results; cite exact paths and exit codes.

## 6. PR Discipline
- Keep PRs in **Draft** until local self-checks, DCO sign-off, and cross-repo doc updates are complete.
- Do not insert bare `@username` or `@org/team` mentions in PR text, templates, or code comments.
- Preserve Scheme 1 single-user `.github/CODEOWNERS` routing (no `@.../team-*` entries).
