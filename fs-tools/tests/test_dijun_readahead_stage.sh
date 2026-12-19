#!/bin/sh
# SPDX-License-Identifier: MIT
# Comprehensive POSIX / Toybox compatibility & mock-sysfs test suite for dijun_readahead_stage.sh (FS P0-4).
# Usage: sh test_dijun_readahead_stage.sh <scratch_dir>

set -eu

if [ $# -lt 1 ] || [ -z "$1" ]; then
    echo "Usage: $0 <scratch_dir>" >&2
    exit 2
fi

SCRATCH="$1"
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TARGET="${SCRIPT_DIR}/../scripts/dijun_readahead_stage.sh"
CFG="${SCRIPT_DIR}/../configs/init.dijun.storage_readahead.cfg"
M4_CFG="${SCRIPT_DIR}/../../perf-standby/configs/init.dijun.m4.cfg"

[ -f "$TARGET" ] || { echo "FAIL: missing $TARGET" >&2; exit 1; }
PASS_CNT=0

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pass() {
    PASS_CNT=$((PASS_CNT + 1))
    echo "PASS [$PASS_CNT]: $*"
}

read_val() {
    _v=""
    IFS= read -r _v < "$1" || true
    printf '%s' "$_v"
}

count_substr_lines() {
    _hay="$1"
    _needle="$2"
    _c=0
    while IFS= read -r _ln; do
        case "$_ln" in
            *"$_needle"*) _c=$((_c + 1)) ;;
        esac
    done <<EOF
$_hay
EOF
    printf '%s' "$_c"
}

# T1: POSIX syntax check + Toybox hygiene static scan
sh -n "$TARGET" || fail "sh -n failed"
if grep -nE '\blocal\b|\[\[|\bawk\b|\bsed\b|\bperl\b|\\\||erofs_worker|sdc86/queue|sdd86/queue' "$TARGET" | grep -vE '^[0-9]+:[[:space:]]*#' >/dev/null 2>&1; then
    fail "forbidden bashism or legacy partition queue write found in $TARGET"
fi
if [ -f "$CFG" ] && grep -q '/sys/block/sdc/queue/read_ahead_kb' "$CFG"; then
    fail "hardcoded sdc write still present in $CFG"
fi
if [ -f "$M4_CFG" ] && grep -q '/sys/block/sdc/queue/read_ahead_kb' "$M4_CFG"; then
    fail "hardcoded sdc write still present in $M4_CFG"
fi
if [ -f "$M4_CFG" ] && ! grep -q 'dijun_readahead_stage.sh --apply --stage early-fs' "$M4_CFG"; then
    fail "missing dynamic dijun_readahead_stage.sh call in $M4_CFG"
fi
pass "POSIX sh -n and Toybox/config hygiene scan"

# T2: Built-in --self-test
mkdir -p "$SCRATCH/t2_builtin"
OUT=$(sh "$TARGET" --self-test "$SCRATCH/t2_builtin")
case "$OUT" in
    *"DIJUN_READAHEAD_STAGE_SELFTEST_PASS"*) ;;
    *) fail "built-in self-test bad output: $OUT" ;;
esac
pass "built-in --self-test (sdc, sdd, missing)"

# Helper to build mock sysfs for T3/T4/T5
make_mock_tree() {
    _root="$1"
    _disk="$2"
    _other="$3"
    _part="$4"
    _link_rel="$5"
    _link_tgt="$6"
    mkdir -p "$_root/dev/block/by-name" \
             "$_root/dev/block/bootdevice/by-name" \
             "$_root/sys/block/dm-0/queue" \
             "$_root/sys/block/dm-1/queue" \
             "$_root/sys/block/${_disk}/queue" \
             "$_root/sys/block/${_other}/queue" \
             "$_root/sys/block/zram0/queue" \
             "$_root/sys/devices/soc/e1a40000.dwc_ufs/block/${_disk}/${_part}" \
             "$_root/sys/class/block"
    : > "$_root/sys/devices/soc/e1a40000.dwc_ufs/block/${_disk}/${_part}/partition"
    ln -sf "/sys/devices/soc/e1a40000.dwc_ufs/block/${_disk}/${_part}" "$_root/sys/class/block/${_part}"
    ln -sf "$_link_tgt" "${_root}${_link_rel}"
    printf '128\n' > "$_root/sys/block/dm-0/queue/read_ahead_kb"
    printf '128\n' > "$_root/sys/block/dm-1/queue/read_ahead_kb"
    printf '128\n' > "$_root/sys/block/${_disk}/queue/read_ahead_kb"
    printf '555\n' > "$_root/sys/block/${_other}/queue/read_ahead_kb"
    printf '128\n' > "$_root/sys/block/zram0/queue/read_ahead_kb"
}

# T3: Normal LUN mapping userdata -> /dev/block/sdc86 (single write per node)
T3="$SCRATCH/t3_sdc"
make_mock_tree "$T3" "sdc" "sdd" "sdc86" "/dev/block/by-name/userdata" "/dev/block/sdc86"
O_E=$(sh "$TARGET" --apply --sys-root "$T3" --stage early-fs)
[ "$(count_substr_lines "$O_E" "WRITE_OK ${T3}/sys/block/sdc/queue/read_ahead_kb <= 2048")" -eq 1 ] || fail "T3 early-fs sdc write count != 1: $O_E"
[ "$(count_substr_lines "$O_E" "sdd")" -eq 0 ] || fail "T3 touched sdd: $O_E"
[ "$(read_val "$T3/sys/block/sdc/queue/read_ahead_kb")" = "2048" ] || fail "T3 early sdc != 2048"
[ "$(read_val "$T3/sys/block/sdd/queue/read_ahead_kb")" = "555" ] || fail "T3 early sdd modified"
O_B=$(sh "$TARGET" --apply --sys-root "$T3" --stage boot-completed)
[ "$(count_substr_lines "$O_B" "WRITE_OK ${T3}/sys/block/sdc/queue/read_ahead_kb <= 256")" -eq 1 ] || fail "T3 boot sdc write count != 1: $O_B"
[ "$(count_substr_lines "$O_B" "sdc86")" -eq 0 ] || fail "T3 wrote partition queue sdc86: $O_B"
[ "$(read_val "$T3/sys/block/dm-0/queue/read_ahead_kb")" = "128" ] || fail "T3 dm-0 != 128"
[ "$(read_val "$T3/sys/block/dm-1/queue/read_ahead_kb")" = "128" ] || fail "T3 dm-1 != 128"
[ "$(read_val "$T3/sys/block/sdc/queue/read_ahead_kb")" = "256" ] || fail "T3 sdc != 256"
[ "$(read_val "$T3/sys/block/sdd/queue/read_ahead_kb")" = "555" ] || fail "T3 sdd modified"
[ "$(read_val "$T3/sys/block/zram0/queue/read_ahead_kb")" = "0" ] || fail "T3 zram0 != 0"
pass "userdata -> /dev/block/sdc86 single-write early-fs & boot-completed"

# T4: Swapped LUN mapping userdata -> /dev/block/sdd86 AND Recovery style /dev/sdd86
T4="$SCRATCH/t4_sdd"
make_mock_tree "$T4" "sdd" "sdc" "sdd86" "/dev/block/by-name/userdata" "/dev/block/sdd86"
O_E4=$(sh "$TARGET" --apply --sys-root "$T4" --stage early-fs)
[ "$(count_substr_lines "$O_E4" "WRITE_OK ${T4}/sys/block/sdd/queue/read_ahead_kb <= 2048")" -eq 1 ] || fail "T4 early sdd write != 1"
[ "$(read_val "$T4/sys/block/sdc/queue/read_ahead_kb")" = "555" ] || fail "T4 sdc modified"
ln -sf "/dev/sdd86" "$T4/dev/block/by-name/userdata"
O_B4=$(sh "$TARGET" --apply --sys-root "$T4" --stage boot-completed)
[ "$(count_substr_lines "$O_B4" "WRITE_OK ${T4}/sys/block/sdd/queue/read_ahead_kb <= 256")" -eq 1 ] || fail "T4 boot sdd write != 1"
[ "$(read_val "$T4/sys/block/sdd/queue/read_ahead_kb")" = "256" ] || fail "T4 sdd != 256"
[ "$(read_val "$T4/sys/block/sdc/queue/read_ahead_kb")" = "555" ] || fail "T4 sdc modified on boot"
O_S4=$(sh "$TARGET" --sys-root "$T4" --status)
case "$O_S4" in
    *"userdata_part=sdd86"*"userdata_disk=sdd"*"userdata_ra=256"*"DIJUN_RA_STATUS_DONE"*) ;;
    *) fail "T4 status unexpected: $O_S4" ;;
esac
pass "swapped userdata -> /dev/block/sdd86 & /dev/sdd86 + --status"

# T5: bootdevice/by-name fallback + relative symlink + multi-hop symlink
T5="$SCRATCH/t5_rel"
make_mock_tree "$T5" "sdd" "sdc" "sdd86" "/dev/block/bootdevice/by-name/userdata" "../../sdd86"
: > "$T5/dev/block/sdd86"
O_E5=$(sh "$TARGET" --apply --sys-root "$T5" --stage early-fs)
case "$O_E5" in
    *"userdata_disk=sdd userdata_ra=2048"*) ;;
    *) fail "T5 relative bootdevice fallback failed: $O_E5" ;;
esac
# Multi-hop absolute symlink
mkdir -p "$T5/dev/block/platform/soc/e1a40000.dwc_ufs/by-name"
ln -sf "/dev/block/sdd86" "$T5/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/userdata"
ln -sf "/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/userdata" "$T5/dev/block/by-name/userdata"
O_B5=$(sh "$TARGET" --apply --sys-root "$T5" --stage boot-completed)
case "$O_B5" in
    *"userdata_disk=sdd userdata_ra=256"*) ;;
    *) fail "T5 multi-hop symlink failed: $O_B5" ;;
esac
pass "bootdevice/by-name relative symlink & multi-hop absolute symlink"

# T6: Direct /sys/block/<disk>/<part> (no /sys/class/block symlink) + suffix-strip fallback
T6="$SCRATCH/t6_sysblock"
mkdir -p "$T6/dev/block/by-name" "$T6/sys/block/sdd/queue" "$T6/sys/block/sdd/sdd86" "$T6/sys/block/sdc/queue"
ln -sf "/dev/block/sdd86" "$T6/dev/block/by-name/userdata"
printf '128\n' > "$T6/sys/block/sdd/queue/read_ahead_kb"
printf '444\n' > "$T6/sys/block/sdc/queue/read_ahead_kb"
sh "$TARGET" --apply --sys-root "$T6" --stage boot-completed >/dev/null
[ "$(read_val "$T6/sys/block/sdd/queue/read_ahead_kb")" = "256" ] || fail "T6 sys/block/sdd/sdd86 failed"
[ "$(read_val "$T6/sys/block/sdc/queue/read_ahead_kb")" = "444" ] || fail "T6 sdc touched"
rmdir "$T6/sys/block/sdd/sdd86"
printf '128\n' > "$T6/sys/block/sdd/queue/read_ahead_kb"
sh "$TARGET" --apply --sys-root "$T6" --stage early-fs >/dev/null
[ "$(read_val "$T6/sys/block/sdd/queue/read_ahead_kb")" = "2048" ] || fail "T6 suffix fallback failed"
pass "direct /sys/block/<disk>/<part> & conservative sd suffix fallback"

# T7: Missing by-name, dangling link, symlink loop, target mismatch (Fail-Safe)
T7="$SCRATCH/t7_failsafe"
mkdir -p "$T7/dev/block/by-name" "$T7/sys/block/sdc/queue" "$T7/sys/block/sdd/queue" "$T7/sys/block/zram0/queue"
printf '321\n' > "$T7/sys/block/sdc/queue/read_ahead_kb"
printf '654\n' > "$T7/sys/block/sdd/queue/read_ahead_kb"
printf '128\n' > "$T7/sys/block/zram0/queue/read_ahead_kb"
# Missing
O7A=$(sh "$TARGET" --apply --sys-root "$T7" --stage boot-completed)
case "$O7A" in *"userdata_disk=none userdata_ra=skipped"*) ;; *) fail "T7A: $O7A" ;; esac
# Dangling nonexistent disk sdz99
ln -sf "/dev/block/sdz99" "$T7/dev/block/by-name/userdata"
O7B=$(sh "$TARGET" --apply --sys-root "$T7" --stage early-fs)
case "$O7B" in *"userdata_disk=none userdata_ra=skipped"*) ;; *) fail "T7B: $O7B" ;; esac
# Symlink loop
ln -sf "/dev/block/by-name/loop_b" "$T7/dev/block/by-name/userdata"
ln -sf "/dev/block/by-name/userdata" "$T7/dev/block/by-name/loop_b"
O7C=$(sh "$TARGET" --apply --sys-root "$T7" --stage early-fs)
case "$O7C" in *"userdata_disk=none userdata_ra=skipped"*) ;; *) fail "T7C: $O7C" ;; esac
[ "$(read_val "$T7/sys/block/sdc/queue/read_ahead_kb")" = "321" ] || fail "T7 sdc touched"
[ "$(read_val "$T7/sys/block/sdd/queue/read_ahead_kb")" = "654" ] || fail "T7 sdd touched"
[ "$(read_val "$T7/sys/block/zram0/queue/read_ahead_kb")" = "0" ] || fail "T7 zram0 not set"
pass "missing by-name, dangling link, and symlink loop Fail-Safe"

# T8: Paths with spaces in --sys-root, spaces & metacharacters & traversal in symlink target
T8="$SCRATCH/t8 with space"
make_mock_tree "$T8" "sdd" "sdc" "sdd86" "/dev/block/by-name/userdata" "/dev/block/sdd86"
sh "$TARGET" --apply --sys-root "$T8" --stage boot-completed >/dev/null
[ "$(read_val "$T8/sys/block/sdd/queue/read_ahead_kb")" = "256" ] || fail "T8 space in sys-root failed"
printf '777\n' > "$T8/sys/block/sdd/queue/read_ahead_kb"
for bad_tgt in \
    "/dev/block/sdd 86" \
    "/dev/block/sdd86;echo_pwn" \
    "/dev/block/\$(id)" \
    "/dev/block/../etc/passwd" \
    "/etc/passwd" \
    "/dev/block/sub/sdd86" \
    "../../../etc/passwd"; do
    ln -sf "$bad_tgt" "$T8/dev/block/by-name/userdata"
    OBAD=$(sh "$TARGET" --apply --sys-root "$T8" --stage early-fs)
    case "$OBAD" in
        *"userdata_disk=none userdata_ra=skipped"*) ;;
        *) fail "T8 failed to reject bad target '$bad_tgt': $OBAD" ;;
    esac
done
[ "$(read_val "$T8/sys/block/sdd/queue/read_ahead_kb")" = "777" ] || fail "T8 bad target modified sdd"
pass "spaces in sys-root + rejection of spaces/metacharacters/path traversal"

# T9: userdata on dm-0 deduplication (single write, 256 at boot-completed)
T9="$SCRATCH/t9_dm"
mkdir -p "$T9/dev/block/by-name" "$T9/sys/block/dm-0/queue" "$T9/sys/block/dm-1/queue"
ln -sf "/dev/block/dm-0" "$T9/dev/block/by-name/userdata"
printf '128\n' > "$T9/sys/block/dm-0/queue/read_ahead_kb"
printf '128\n' > "$T9/sys/block/dm-1/queue/read_ahead_kb"
O9E=$(sh "$TARGET" --apply --sys-root "$T9" --stage early-fs)
[ "$(count_substr_lines "$O9E" "WRITE_OK ${T9}/sys/block/dm-0/queue/read_ahead_kb")" -eq 1 ] || fail "T9 early dm-0 double write: $O9E"
O9B=$(sh "$TARGET" --apply --sys-root "$T9" --stage boot-completed)
[ "$(count_substr_lines "$O9B" "WRITE_OK ${T9}/sys/block/dm-0/queue/read_ahead_kb")" -eq 1 ] || fail "T9 boot dm-0 double write: $O9B"
[ "$(read_val "$T9/sys/block/dm-0/queue/read_ahead_kb")" = "256" ] || fail "T9 dm-0 userdata != 256"
[ "$(read_val "$T9/sys/block/dm-1/queue/read_ahead_kb")" = "128" ] || fail "T9 dm-1 != 128"
pass "userdata on dm-0 single-write deduplication"

# T10: --dry-run and FORCE_DRY_RUN=1 zero side effects
T10="$SCRATCH/t10_dry"
make_mock_tree "$T10" "sdd" "sdc" "sdd86" "/dev/block/by-name/userdata" "/dev/block/sdd86"
sh "$TARGET" --dry-run --sys-root "$T10" --stage early-fs >/dev/null
FORCE_DRY_RUN=1 sh "$TARGET" --apply --sys-root "$T10" --stage early-fs >/dev/null
[ "$(read_val "$T10/sys/block/sdd/queue/read_ahead_kb")" = "128" ] || fail "T10 dry-run mutated sdd"
[ "$(read_val "$T10/sys/block/dm-0/queue/read_ahead_kb")" = "128" ] || fail "T10 dry-run mutated dm-0"
pass "--dry-run and FORCE_DRY_RUN=1 zero side effects"

# T11: Kernel-style relative /sys/class/block symlink, dangling primary fallback to bootdevice, nvme generic parent, and sys-root escape rejection
T11="$SCRATCH/t11_adversarial"
mkdir -p "$T11/dev/block/by-name" \
         "$T11/dev/block/bootdevice/by-name" \
         "$T11/sys/block/sdd/queue" \
         "$T11/sys/block/sdc/queue" \
         "$T11/sys/block/nvme0n1/queue" \
         "$T11/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86" \
         "$T11/sys/devices/pci0/nvme0/block/nvme0n1/nvme0n1p86" \
         "$T11/sys/class/block"
: > "$T11/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86/partition"
: > "$T11/sys/devices/pci0/nvme0/block/nvme0n1/nvme0n1p86/partition"
ln -sf "../../devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86" "$T11/sys/class/block/sdd86"
ln -sf "../../devices/pci0/nvme0/block/nvme0n1/nvme0n1p86" "$T11/sys/class/block/nvme0n1p86"
# Primary by-name/userdata is dangling (sdz99), secondary bootdevice/by-name/userdata is valid (sdd86)
ln -sf "/dev/block/sdz99" "$T11/dev/block/by-name/userdata"
ln -sf "/dev/block/sdd86" "$T11/dev/block/bootdevice/by-name/userdata"
printf '128\n' > "$T11/sys/block/sdd/queue/read_ahead_kb"
printf '666\n' > "$T11/sys/block/sdc/queue/read_ahead_kb"
printf '128\n' > "$T11/sys/block/nvme0n1/queue/read_ahead_kb"
O11A=$(sh "$TARGET" --apply --sys-root "$T11" --stage boot-completed)
case "$O11A" in *"userdata_disk=sdd userdata_ra=256"*) ;; *) fail "T11A dangling primary fallback failed: $O11A" ;; esac
[ "$(read_val "$T11/sys/block/sdd/queue/read_ahead_kb")" = "256" ] || fail "T11A sdd != 256"
[ "$(read_val "$T11/sys/block/sdc/queue/read_ahead_kb")" = "666" ] || fail "T11A sdc modified"
# Generic non-sd parent device via sysfs relative symlink (nvme0n1p86 -> nvme0n1)
ln -sf "/dev/block/nvme0n1p86" "$T11/dev/block/by-name/userdata"
O11B=$(sh "$TARGET" --apply --sys-root "$T11" --stage early-fs)
case "$O11B" in *"userdata_disk=nvme0n1 userdata_ra=2048"*) ;; *) fail "T11B nvme parent failed: $O11B" ;; esac
[ "$(read_val "$T11/sys/block/nvme0n1/queue/read_ahead_kb")" = "2048" ] || fail "T11B nvme0n1 != 2048"
# sys/class/block escape outside --sys-root must be rejected
mkdir -p "$SCRATCH/outside_block/sdc/evil1"
: > "$SCRATCH/outside_block/sdc/evil1/partition"
ln -sf "../../../../outside_block/sdc/evil1" "$T11/sys/class/block/evil1"
ln -sf "/dev/block/evil1" "$T11/dev/block/by-name/userdata"
unlink "$T11/dev/block/bootdevice/by-name/userdata"
O11C=$(sh "$TARGET" --apply --sys-root "$T11" --stage early-fs)
case "$O11C" in *"userdata_disk=none userdata_ra=skipped"*) ;; *) fail "T11C escape not blocked: $O11C" ;; esac
[ "$(read_val "$T11/sys/block/sdc/queue/read_ahead_kb")" = "666" ] || fail "T11C sdc touched via escape"
pass "adversarial relative sysfs symlink, dangling primary fallback, nvme parent, and sys-root escape rejection"

# T12: Absolute /sys/class/block symlink with .. escape outside --sys-root must be rejected
T12="$SCRATCH/t12_abs_escape"
mkdir -p "$T12/dev/block/by-name" "$T12/sys/block/sdc/queue" "$T12/sys/class/block" "$SCRATCH/t12_outside/sdc/evil_abs1"
: > "$SCRATCH/t12_outside/sdc/evil_abs1/partition"
printf '666\n' > "$T12/sys/block/sdc/queue/read_ahead_kb"
ln -sf "/../t12_outside/sdc/evil_abs1" "$T12/sys/class/block/evil_abs1"
ln -sf "/dev/block/evil_abs1" "$T12/dev/block/by-name/userdata"
O12=$(sh "$TARGET" --apply --sys-root "$T12" --stage early-fs)
case "$O12" in *"userdata_disk=none userdata_ra=skipped"*) ;; *) fail "T12 abs escape not blocked: $O12" ;; esac
[ "$(read_val "$T12/sys/block/sdc/queue/read_ahead_kb")" = "666" ] || fail "T12 sdc modified via abs escape"
# Also reject absolute dev symlink with .. escaping --sys-root
mkdir -p "$SCRATCH/t12_outside/dev/block"
ln -sf "/dev/block/sdc86" "$SCRATCH/t12_outside/dev/block/userdata"
ln -sf "/../t12_outside/dev/block/userdata" "$T12/dev/block/by-name/userdata"
O12B=$(sh "$TARGET" --apply --sys-root "$T12" --stage early-fs)
case "$O12B" in *"userdata_disk=none userdata_ra=skipped"*) ;; *) fail "T12B dev abs escape not blocked: $O12B" ;; esac
[ "$(read_val "$T12/sys/block/sdc/queue/read_ahead_kb")" = "666" ] || fail "T12B sdc modified"
pass "absolute sysfs & dev symlink .. escape rejection under --sys-root"

# T13: Relative-to-absolute multi-hop symlink chain under --sys-root (without bootdevice fallback)
T13="$SCRATCH/t13_rel_to_abs"
mkdir -p "$T13/dev/block/by-name" "$T13/dev/block/alt/by-name" "$T13/sys/block/sdd/queue" "$T13/sys/devices/ufs/block/sdd/sdd86" "$T13/sys/class/block"
: > "$T13/sys/devices/ufs/block/sdd/sdd86/partition"
printf '128\n' > "$T13/sys/block/sdd/queue/read_ahead_kb"
ln -sf "../../devices/ufs/block/sdd/sdd86" "$T13/sys/class/block/sdd86"
ln -sf "/dev/block/sdd86" "$T13/dev/block/alt/by-name/userdata"
ln -sf "../alt/by-name/userdata" "$T13/dev/block/by-name/userdata"
O13=$(sh "$TARGET" --apply --sys-root "$T13" --stage early-fs)
case "$O13" in *"userdata_disk=sdd userdata_ra=2048"*) ;; *) fail "T13 rel-to-abs chain failed: $O13" ;; esac
[ "$(read_val "$T13/sys/block/sdd/queue/read_ahead_kb")" = "2048" ] || fail "T13 sdd != 2048"
pass "relative-to-absolute symlink chain under --sys-root"

# T14: Trailing slash in /sys/class/block/<part> target and trailing slash in --sys-root
T14="$SCRATCH/t14_trail"
mkdir -p "$T14/dev/block/by-name" "$T14/sys/block/nvme0n1/queue" "$T14/sys/devices/pci/block/nvme0n1/nvme0n1p86" "$T14/sys/class/block"
: > "$T14/sys/devices/pci/block/nvme0n1/nvme0n1p86/partition"
printf '128\n' > "$T14/sys/block/nvme0n1/queue/read_ahead_kb"
ln -sf "/sys/devices/pci/block/nvme0n1/nvme0n1p86/" "$T14/sys/class/block/nvme0n1p86"
ln -sf "/dev/block/nvme0n1p86" "$T14/dev/block/by-name/userdata"
O14=$(sh "$TARGET" --apply --sys-root "${T14}/" --stage early-fs)
case "$O14" in
    *"//sys/"*) fail "T14 emitted double slash: $O14" ;;
    *"userdata_disk=nvme0n1 userdata_ra=2048"*) ;;
    *) fail "T14 trailing slash failed: $O14" ;;
esac
[ "$(read_val "$T14/sys/block/nvme0n1/queue/read_ahead_kb")" = "2048" ] || fail "T14 nvme0n1 != 2048"
pass "trailing slash normalization on sysfs target and --sys-root"

# T15: Read-only read_ahead_kb produces zero stderr leak and exits 0
T15="$SCRATCH/t15_ro"
mkdir -p "$T15/dev/block/by-name" "$T15/sys/block/sdd/queue"
printf '128\n' > "$T15/sys/block/sdd/queue/read_ahead_kb"
chmod 0444 "$T15/sys/block/sdd/queue/read_ahead_kb"
ln -sf "/dev/block/sdd86" "$T15/dev/block/by-name/userdata"
O15_ERR="$SCRATCH/t15_stderr.log"
O15=$(sh "$TARGET" --apply --sys-root "$T15" --stage early-fs 2>"$O15_ERR")
chmod 0644 "$T15/sys/block/sdd/queue/read_ahead_kb"
[ ! -s "$O15_ERR" ] || fail "T15 leaked stderr on read-only node: $(cat "$O15_ERR")"
case "$O15" in *"userdata_disk=sdd userdata_ra=skipped"*) ;; *) fail "T15 unexpected: $O15" ;; esac
pass "read-only read_ahead_kb silent Fail-Safe without stderr leak"

# T16: platform/soc/e1a40000.dwc_ufs/by-name/userdata 3rd fallback + empty/'/' --self-test rejection
T16="$SCRATCH/t16_platform"
mkdir -p "$T16/dev/block/platform/soc/e1a40000.dwc_ufs/by-name" "$T16/sys/block/sdd/queue"
printf '128\n' > "$T16/sys/block/sdd/queue/read_ahead_kb"
ln -sf "/dev/block/sdd86" "$T16/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/userdata"
O16=$(sh "$TARGET" --apply --sys-root "$T16" --stage early-fs)
case "$O16" in *"userdata_disk=sdd userdata_ra=2048"*) ;; *) fail "T16 platform fallback failed: $O16" ;; esac
RC16A=0; sh "$TARGET" --self-test "" >/dev/null 2>&1 || RC16A=$?
[ "$RC16A" -eq 2 ] || fail "T16 empty --self-test rc=$RC16A expected 2"
RC16B=0; sh "$TARGET" --self-test "/" >/dev/null 2>&1 || RC16B=$?
[ "$RC16B" -eq 2 ] || fail "T16 root --self-test rc=$RC16B expected 2"
pass "platform/soc UFS fallback + empty/'/' --self-test rejection"

# T17: Empty RA_SYS_ROOT (production device mode) symlink loop rejection
T17="$SCRATCH/t17_prod_loop"
mkdir -p "$T17"
ABS_T17=$(cd "$T17" && pwd)
ln -sf "$ABS_T17/loop_b" "$ABS_T17/loop_a"
ln -sf "$ABS_T17/loop_a" "$ABS_T17/loop_b"
T17_LIB="$SCRATCH/t17_funcs.sh"
sed '/^while \[ \$# -gt 0 \]/,$d' "$TARGET" > "$T17_LIB"
RC17=0
OUT17=$(sh -c ". \"\$1\"; RA_SYS_ROOT=\"\"; ra_resolve_dev_link \"\$2\"" _ "$T17_LIB" "$ABS_T17/loop_a") || RC17=$?
[ "$RC17" -ne 0 ] && [ -z "$OUT17" ] || fail "T17 prod symlink loop not rejected: rc=$RC17 out='$OUT17'"
pass "production RA_SYS_ROOT='' symlink loop Fail-Safe rejection"

echo "ALL_DIJUN_READAHEAD_STAGE_TESTS_PASS total=${PASS_CNT} fail=0"
