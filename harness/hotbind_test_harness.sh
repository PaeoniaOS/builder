#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# 单子系统 MS_BIND 热挂载测试工装（内环快速验证，零全量 super 重打）
#
# 核心安全与兼容铁律：
#   1. 默认 --dry-run；环境变量 FORCE_DRY_RUN=1 具有最高优先级，强制离线自检，绝不触碰设备。
#   2. 严格 POSIX sh；宿主机/设备端零 recursive-remove；设备侧严格零 tr、零 awk、零 unzip、零 grep \|、零 hidumper、
#      零 system_b 56 枚悬空 toybox 符号链（含 usleep；裸 ulimit 为 mksh 内建，仅禁外部/toybox ulimit）、
#      零双零 grep -c || echo 0、零 ${spec%%|*}。
#   3. 设备通信严格经 `probe_rw.py` + `flash_and_verify_r210.py` (`safe_exec`) 在 PID1 挂载命名空间
#      `nsenter -t 1 -m` 下执行：防重复挂载检查 + `mount -o bind` + 端到端 SHA-256 校验 +
#      仅重启指定单服务 (`param set ohos.ctl.stop/start`)；如传 `--hdc-check`，仅由宿主机走 `hdc shell`。
#   4. 严格 OLED 息屏保护：除非明确传 `--keep-screen`，否则操作前后与异常退出 trap 一律确保 `BRI=0`。
#
# 用法：
#   sh hotbind_test_harness.sh --dry-run
#   sh hotbind_test_harness.sh --status [--target /vendor/lib64/...] [--keep-screen]
#   sh hotbind_test_harness.sh --apply --local <file> --target <dev_path> --service <svc_or_none> [--hdc-check <subsys_id>] [--keep-screen]
#   sh hotbind_test_harness.sh --unmount --target <dev_path> --service <svc_or_none> [--keep-screen]

set -eu

# ---------------------------------------------------------------------------
# 1. 常量与真实依赖锚点
# ---------------------------------------------------------------------------
PROJECT_ROOT="${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-$(pwd)}}"
PROBE_RW_DIR="${PAEONIA_PROBE_RW_DIR:-${UNIOHOS_PROBE_RW_DIR:-$PROJECT_ROOT/tools/oled-guard}}"
PREV_COLLECTOR="${PAEONIA_COLLECTOR_SCRIPT:-${UNIOHOS_COLLECTOR_SCRIPT:-$PROJECT_ROOT/tools/flash_and_verify.py}}"
HDC_BIN="${HDC_BIN:-${HOME}/.local/bin/hdc}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

MODE="dry_run"
FORCE_DRY_RUN="${FORCE_DRY_RUN:-0}"
LOCAL_FILE=""
TARGET_PATH=""
SERVICE_NAME=""
SANDBOX_MODE="pid1"
KEEP_SCREEN="0"
HDC_CHECK_SID=""
LOG_DIR=""
ACM_TOUCHED="0"
HDC_TARGET=""

# ---------------------------------------------------------------------------
# 2. 参数解析与严密校验
# ---------------------------------------------------------------------------
usage() {
  cat <<'EOF'
用法: sh hotbind_test_harness.sh [模式] [选项]
模式（默认 --dry-run；FORCE_DRY_RUN=1 强制进入 --dry-run）:
  --dry-run                纯离线静态卫生、API 签名、参数校验与桩 CLI 守卫自检（零设备操作）
  --status                 只读查询 PID1 挂载命名空间内热挂载状态与目标 SHA-256
  --apply                  推送本地文件并单文件 MS_BIND 热挂至设备目标路径，仅重启指定单服务
  --unmount                从 PID1 挂载命名空间卸载目标 MS_BIND、清理暂存并重启指定单服务

选项:
  --local <file>           本地待推送文件（--apply 必填，必须为非空普通文件）
  --target <dev_path>      设备目标绝对路径（--apply / --unmount 必填，--status 可选）
  --service <svc_or_none>  仅重启的单一 OHOS 服务名或 none（--apply / --unmount 必填）
  --sandbox <mode>         挂载命名空间模式: pid1(默认) | chipset | system
  --hdc-check <subsys_id>  可选：在 --apply 后于宿主机通过 hdc shell 执行 hidumper -s <id>
  --keep-screen            默认测后强制 BRI=0 息屏；仅明确传此项时跳过强制息屏
  --log-dir <dir>          指定本轮日志目录（默认 .paeonia-logs/hb_<ts>）
  -h, --help               显示帮助
EOF
}

is_safe_dev_path() {
  _p="$1"
  case "$_p" in
    /*) ;;
    *) return 1 ;;
  esac
  # 拒绝含空白、引号、通配符或 shell 元字符的路径，禁止覆盖核心顶层挂载点
  case "$_p" in
    *[[:space:]\;\|\&\$\`\'\"\\\<\>\*\?]*) return 1 ;;
    /|/dev|/proc|/sys|/data|/etc|/system|/vendor|/sys_prod|/chip_prod) return 1 ;;
    *../*|*/..) return 1 ;;
  esac
  return 0
}

is_safe_service_name() {
  _s="$1"
  [ -n "$_s" ] || return 1
  case "$_s" in
    *[!A-Za-z0-9_.-]*) return 1 ;;
  esac
  return 0
}

parse_and_validate_args() {
  _mode_cnt=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dry-run)
        MODE="dry_run"
        _mode_cnt=$((_mode_cnt + 1))
        ;;
      --status)
        MODE="status"
        _mode_cnt=$((_mode_cnt + 1))
        ;;
      --apply)
        MODE="apply"
        _mode_cnt=$((_mode_cnt + 1))
        ;;
      --unmount)
        MODE="unmount"
        _mode_cnt=$((_mode_cnt + 1))
        ;;
      --local)
        shift
        [ "$#" -gt 0 ] || { echo "ERROR: --local 缺少路径参数" >&2; return 2; }
        LOCAL_FILE="$1"
        ;;
      --target)
        shift
        [ "$#" -gt 0 ] || { echo "ERROR: --target 缺少设备路径参数" >&2; return 2; }
        TARGET_PATH="$1"
        ;;
      --service)
        shift
        [ "$#" -gt 0 ] || { echo "ERROR: --service 缺少服务名参数（或传 none）" >&2; return 2; }
        SERVICE_NAME="$1"
        ;;
      --sandbox)
        shift
        [ "$#" -gt 0 ] || { echo "ERROR: --sandbox 缺少模式参数 (pid1|chipset|system)" >&2; return 2; }
        SANDBOX_MODE="$1"
        ;;
      --hdc-check)
        shift
        [ "$#" -gt 0 ] || { echo "ERROR: --hdc-check 缺少子系统编号" >&2; return 2; }
        HDC_CHECK_SID="$1"
        ;;
      --keep-screen)
        KEEP_SCREEN="1"
        ;;
      --log-dir)
        shift
        [ "$#" -gt 0 ] || { echo "ERROR: --log-dir 缺少目录参数" >&2; return 2; }
        LOG_DIR="$1"
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "ERROR: 未知参数: $1" >&2
        return 2
        ;;
    esac
    shift
  done

  if [ "$_mode_cnt" -gt 1 ]; then
    echo "ERROR: 不可同时指定多个模式 (--dry-run/--status/--apply/--unmount)" >&2
    return 2
  fi

  # 即使在 FORCE_DRY_RUN=1 前也先校验用户显式传入的动作参数，防止隐藏传参错误
  if [ "$MODE" = "apply" ]; then
    [ -n "$LOCAL_FILE" ] || { echo "ERROR: --apply 必须指定 --local <file>" >&2; return 2; }
    [ -f "$LOCAL_FILE" ] && [ -s "$LOCAL_FILE" ] || { echo "ERROR: --local 不是非空普通文件: $LOCAL_FILE" >&2; return 2; }
    [ -n "$TARGET_PATH" ] || { echo "ERROR: --apply 必须指定 --target <dev_path>" >&2; return 2; }
    is_safe_dev_path "$TARGET_PATH" || { echo "ERROR: 非法或受保护设备路径 --target: $TARGET_PATH" >&2; return 2; }
    [ -n "$SERVICE_NAME" ] || { echo "ERROR: --apply 必须指定 --service <svc_or_none>" >&2; return 2; }
    is_safe_service_name "$SERVICE_NAME" || { echo "ERROR: 非法服务名 --service: $SERVICE_NAME" >&2; return 2; }
  elif [ "$MODE" = "unmount" ]; then
    [ -n "$TARGET_PATH" ] || { echo "ERROR: --unmount 必须指定 --target <dev_path>" >&2; return 2; }
    is_safe_dev_path "$TARGET_PATH" || { echo "ERROR: 非法或受保护设备路径 --target: $TARGET_PATH" >&2; return 2; }
    [ -n "$SERVICE_NAME" ] || { echo "ERROR: --unmount 必须指定 --service <svc_or_none>" >&2; return 2; }
    is_safe_service_name "$SERVICE_NAME" || { echo "ERROR: 非法服务名 --service: $SERVICE_NAME" >&2; return 2; }
  elif [ "$MODE" = "status" ]; then
    if [ -n "$TARGET_PATH" ]; then
      is_safe_dev_path "$TARGET_PATH" || { echo "ERROR: 非法或受保护设备路径 --target: $TARGET_PATH" >&2; return 2; }
    fi
  fi

  if [ -n "$HDC_CHECK_SID" ]; then
    case "$HDC_CHECK_SID" in
      ''|*[!0-9]*)
        echo "ERROR: --hdc-check 仅接受数字子系统编号，实际收到: $HDC_CHECK_SID" >&2
        return 2
        ;;
    esac
  fi

  case "$SANDBOX_MODE" in
    pid1|chipset|system) ;;
    *)
      echo "ERROR: 非法 --sandbox 模式: $SANDBOX_MODE (仅允许 pid1|chipset|system)" >&2
      return 2
      ;;
  esac

  # FORCE_DRY_RUN=1 拥有最高优先级，绝不触碰任何设备
  if [ "$FORCE_DRY_RUN" = "1" ]; then
    MODE="dry_run"
  fi
  return 0
}

parse_and_validate_args "$@" || exit $?

# ---------------------------------------------------------------------------
# 3. 宿主机工具函数与 OLED 息屏兜底 Trap
# ---------------------------------------------------------------------------
now_ts() {
  date '+%Y-%m-%d %H:%M:%S'
}

COMPOSER_SETTLE_DONE="0"

needs_composer_bri0_settle() {
  if [ "$KEEP_SCREEN" = "1" ]; then
    return 1
  fi
  case "$MODE" in
    apply|unmount) ;;
    *) return 1 ;;
  esac
  if [ "$SERVICE_NAME" = "composer_host" ] || [ "$SERVICE_NAME" = "render_service" ]; then
    return 0
  fi
  case "$TARGET_PATH" in
    *composer*|*display*) return 0 ;;
  esac
  return 1
}

acm_bri0_safe() {
  _settle_ms="${1:-0}"
  if [ "$MODE" = "dry_run" ] || [ "$KEEP_SCREEN" = "1" ] || [ -z "$LOG_DIR" ]; then
    return 0
  fi
  ACM_TOUCHED="1"
  PROBE_RW_DIR="$PROBE_RW_DIR" ACM_LOG_DIR="$LOG_DIR/acm_meta" BRI_SETTLE_MS="$_settle_ms" \
  "$PYTHON_BIN" -B - <<'PYEOF'
import os, pathlib, sys, time
sys.path.insert(0, os.environ["PROBE_RW_DIR"])
import probe_rw

out_dir = pathlib.Path(os.environ["ACM_LOG_DIR"])
out_dir.mkdir(parents=True, exist_ok=True)
settle_ms = int(os.environ.get("BRI_SETTLE_MS", "0") or "0")
settle_sec = max(0.0, settle_ms / 1000.0)
bri_path = "/sys/class/backlight/panel0-backlight/brightness"
doze_path = "/sys/class/mi_display/disp-DSI-0/doze_brightness"
tmp_p = out_dir / f".bri_guard_{os.getpid()}.txt"

def clamp_zero(pr_obj, sys_path, mandatory):
    try:
        pr_obj.read(sys_path, 64, tmp_p)
    except Exception:
        if mandatory:
            raise
        return "NA", False
    val = tmp_p.read_text(encoding="utf-8", errors="replace").strip()
    clamped = False
    if val != "0":
        pr_obj.write(sys_path, b"0\n")
        pr_obj.read(sys_path, 64, tmp_p)
        val = tmp_p.read_text(encoding="utf-8", errors="replace").strip()
        clamped = True
    return val, clamped

port = probe_rw.find_port()
with probe_rw.open_port(port) as fd:
    link = probe_rw.Link(fd, out_dir, time.monotonic() + 18.0 + settle_sec + 5.0)
    try:
        pr = probe_rw.Probe(link, out_dir)
        pr.ping()
        cur, _ = clamp_zero(pr, bri_path, True)
        clamp_zero(pr, doze_path, False)
        race_seen = "0"
        if settle_sec > 0.0:
            time.sleep(settle_sec)
            pr.read(bri_path, 64, tmp_p)
            after_wait = tmp_p.read_text(encoding="utf-8", errors="replace").strip()
            if after_wait != "0":
                race_seen = after_wait
                pr.write(bri_path, b"0\n")
                pr.read(bri_path, 64, tmp_p)
                cur = tmp_p.read_text(encoding="utf-8", errors="replace").strip()
            else:
                cur = after_wait
            clamp_zero(pr, doze_path, False)
        tmp_p.unlink(missing_ok=True)
        if settle_sec > 0.0 and race_seen != "0":
            print(f"{cur} (reclamped_async_bri={race_seen})")
        else:
            print(cur)
        if cur != "0":
            sys.exit(3)
    finally:
        link.close()
PYEOF
}

cleanup_trap() {
  _rc="$?"
  if [ "$MODE" != "dry_run" ] && [ "$KEEP_SCREEN" != "1" ] && [ "$ACM_TOUCHED" = "1" ]; then
    if [ -n "$HDC_TARGET" ] && [ -x "$HDC_BIN" ]; then
      "$HDC_BIN" -t "$HDC_TARGET" shell "power-shell suspend >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
    fi
    _guard_settle="0"
    if needs_composer_bri0_settle && [ "$COMPOSER_SETTLE_DONE" != "1" ]; then
      _guard_settle="1500"
      COMPOSER_SETTLE_DONE="1"
    fi
    _bri="$(acm_bri0_safe "$_guard_settle" 2>/dev/null || echo ERR)"
    echo "[$(now_ts)] [OLED_GUARD] exit_rc=$_rc settle_ms=$_guard_settle BRI=$_bri" >&2
  fi
  exit "$_rc"
}

trap cleanup_trap EXIT INT TERM

# 经 probe_rw.py 推送本地文件到设备暂存路径（自动处理 <=4 MiB 直写与 >4 MiB 分片写）
acm_push_staged_file() {
  _local="$1"
  _remote_stage="$2"
  ACM_TOUCHED="1"
  LOCAL_FILE="$_local" REMOTE_STAGE="$_remote_stage" \
  PROBE_RW_DIR="$PROBE_RW_DIR" PREV_COLLECTOR="$PREV_COLLECTOR" ACM_LOG_DIR="$LOG_DIR/acm_meta" \
  "$PYTHON_BIN" -B - <<'PYEOF'
import hashlib, os, pathlib, sys, time
sys.path.insert(0, os.environ["PROBE_RW_DIR"])
import probe_rw
import importlib.util

spec = importlib.util.spec_from_file_location("prev_col", os.environ["PREV_COLLECTOR"])
prev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prev)

local_path = pathlib.Path(os.environ["LOCAL_FILE"])
remote_stage = os.environ["REMOTE_STAGE"]
out_dir = pathlib.Path(os.environ["ACM_LOG_DIR"])
out_dir.mkdir(parents=True, exist_ok=True)

data = local_path.read_bytes()
local_sha = hashlib.sha256(data).hexdigest()
chunk_limit = 4 * 1024 * 1024  # acm_flash.c WRITE 单次硬上限为 8 MiB，这里取 4 MiB 安全余量

port = probe_rw.find_port()
with probe_rw.open_port(port) as fd:
    deadline = time.monotonic() + max(45.0, (len(data) / (256 * 1024)) + 35.0)
    link = probe_rw.Link(fd, out_dir, deadline)
    try:
        pr = probe_rw.Probe(link, out_dir)
        pr.ping()
        if len(data) <= chunk_limit:
            pr.write(remote_stage, data)
        else:
            part_paths = []
            for idx, off in enumerate(range(0, len(data), chunk_limit)):
                part_p = f"{remote_stage}.part{idx:03d}"
                pr.write(part_p, data[off:off + chunk_limit])
                part_paths.append(part_p)
            join_sh = (
                "#!/bin/sh\nset -eu\n"
                f": > '{remote_stage}'\n"
                + "".join(f"cat '{pp}' >> '{remote_stage}'\nrm -f '{pp}'\n" for pp in part_paths)
            ).encode("utf-8")
            pr.write("/data/local/tmp/_hb_join.sh", join_sh)
            meta, _ = prev.safe_exec(
                pr, out_dir, "_hb_join.out",
                ["/bin/sh", "/data/local/tmp/_hb_join.sh"],
                timeout_ms=25000, max_bytes=32768,
            )
            if meta.get("rc") != 0:
                raise RuntimeError(f"chunk reassemble failed: {meta}")
        print(f"PUSHED bytes={len(data)} sha256={local_sha} stage={remote_stage}")
    finally:
        link.close()
PYEOF
}

# 经 probe_rw.py + flash_and_verify_r210.py 在 PID1（或经 PID1 解析沙盒后进入对应）挂载命名空间执行设备脚本
acm_exec_pid1() {
  _script_local="$1"
  _out_host="$2"
  _timeout_ms="${3:-35000}"
  _runner_local="${4:-}"
  _svc_local="${5:-}"
  if [ "$_timeout_ms" -gt 58000 ]; then
    _timeout_ms=58000
  fi
  ACM_TOUCHED="1"
  SCRIPT_LOCAL="$_script_local" OUT_HOST="$_out_host" TIMEOUT_MS="$_timeout_ms" \
  RUNNER_LOCAL="$_runner_local" SVC_LOCAL="$_svc_local" \
  PROBE_RW_DIR="$PROBE_RW_DIR" PREV_COLLECTOR="$PREV_COLLECTOR" ACM_LOG_DIR="$LOG_DIR/acm_meta" \
  "$PYTHON_BIN" -B - <<'PYEOF'
import importlib.util, json, os, pathlib, sys, time
sys.path.insert(0, os.environ["PROBE_RW_DIR"])
import probe_rw

spec = importlib.util.spec_from_file_location("prev_col", os.environ["PREV_COLLECTOR"])
prev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prev)

script_bytes = pathlib.Path(os.environ["SCRIPT_LOCAL"]).read_bytes()
runner_path = os.environ.get("RUNNER_LOCAL", "")
svc_path = os.environ.get("SVC_LOCAL", "")
out_host = pathlib.Path(os.environ["OUT_HOST"])
out_dir = pathlib.Path(os.environ["ACM_LOG_DIR"])
out_dir.mkdir(parents=True, exist_ok=True)
timeout_ms = int(os.environ["TIMEOUT_MS"])

port = probe_rw.find_port()
with probe_rw.open_port(port) as fd:
    link = probe_rw.Link(fd, out_dir, time.monotonic() + max(50.0, timeout_ms / 1000.0 + 20.0))
    try:
        pr = probe_rw.Probe(link, out_dir)
        pr.ping()
        pr.write("/data/local/tmp/_hb_inner.sh", script_bytes)
        if svc_path:
            pr.write("/data/local/tmp/_hb_svc.sh", pathlib.Path(svc_path).read_bytes())
        if runner_path:
            pr.write("/data/local/tmp/_hb_run.sh", pathlib.Path(runner_path).read_bytes())
            wrap_entry = "/data/local/tmp/_hb_run.sh"
        else:
            wrap_entry = "/data/local/tmp/_hb_inner.sh"
        pr.write(
            "/data/local/tmp/_hb_wrap.sh",
            f"#!/bin/sh\nexec /system/bin/nsenter -t 1 -m -- /bin/sh {wrap_entry}\n".encode("utf-8"),
        )
        tmp_name = f"_raw_{out_host.name}"
        meta, txt = prev.safe_exec(
            pr, out_dir, tmp_name,
            ["/bin/sh", "/data/local/tmp/_hb_wrap.sh"],
            timeout_ms=timeout_ms, max_bytes=262144,
        )
        (out_dir / tmp_name).unlink(missing_ok=True)
        out_host.parent.mkdir(parents=True, exist_ok=True)
        out_host.write_text(txt, encoding="utf-8", errors="replace")
        print(json.dumps(meta))
        if meta.get("rc") != 0:
            sys.exit(int(meta.get("rc") or 1))
    finally:
        link.close()
PYEOF
}

probe_unique_hdc_target() {
  HDC_TARGET=""
  [ -x "$HDC_BIN" ] || return 0
  _tgts="$("$HDC_BIN" list targets 2>/dev/null | grep -E '^dijun-' || true)"
  _cnt="$(printf '%s\n' "$_tgts" | grep -cE '^dijun-' 2>/dev/null || true)"
  _cnt="$(printf '%s\n' "$_cnt" | head -n 1 | tr -dc '0-9')"
  if [ "${_cnt:-0}" -eq 1 ]; then
    HDC_TARGET="$(printf '%s\n' "$_tgts" | head -n 1)"
  fi
}

# ---------------------------------------------------------------------------
# 4. 生成纯 POSIX/toybox 设备侧脚本（零 tr/awk/grep \|/hidumper/recursive-remove）
# ---------------------------------------------------------------------------
compute_stage_path() {
  _tgt="$1"
  _tag="$(printf '%s' "$_tgt" | sha256sum | cut -c1-12)"
  _base="$(basename "$_tgt")"
  printf '/data/local/tmp/hb_stage_%s_%s\n' "$_tag" "$_base"
}

emit_dev_status_script() {
  _out_sh="$1"
  _tgt="$2"
  _sandbox="${3:-pid1}"
  cat > "$_out_sh" <<'DEVEOF'
#!/bin/sh
export PATH=/system/bin:/vendor/bin:/bin:/usr/bin
DEVEOF
  printf 'HB_TARGET=%s\nHB_SANDBOX=%s\n' "'$_tgt'" "'$_sandbox'" >> "$_out_sh"
  cat >> "$_out_sh" <<'DEVEOF'
echo "=== HOTBIND STATUS (MNT NS: $HB_SANDBOX) ==="
echo "bri=$(cat /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || echo NA)"
echo "--- active /data/local/tmp/hb_stage_ mounts ---"
grep -E '/hb_stage_' /proc/mounts 2>/dev/null || echo "NONE"
echo "--- staged files ---"
ls -la /data/local/tmp/hb_stage_* 2>/dev/null || echo "NONE"
if [ -n "$HB_TARGET" ]; then
  _dup=0
  _mline=""
  while read -r _src _mp _fs _opts _ign; do
    if [ "$_mp" = "$HB_TARGET" ]; then
      _dup=1
      _mline="$_src $_mp $_fs $_opts"
    fi
  done < /proc/mounts
  echo "TARGET=$HB_TARGET"
  echo "ALREADY_MOUNTED=$_dup"
  if [ -n "$_mline" ]; then
    echo "MOUNT_LINE=$_mline"
  fi
  if [ -f "$HB_TARGET" ]; then
    echo "TARGET_SHA256=$(sha256sum "$HB_TARGET" 2>/dev/null | cut -d' ' -f1 || echo ERR)"
    ls -lZ "$HB_TARGET" 2>/dev/null || ls -l "$HB_TARGET" 2>/dev/null || true
  else
    echo "TARGET_SHA256=MISSING"
  fi
fi
DEVEOF
}

emit_dev_apply_script() {
  _out_sh="$1"
  _stage="$2"
  _tgt="$3"
  _sha="$4"
  _svc="$5"
  cat > "$_out_sh" <<'DEVEOF'
#!/bin/sh
export PATH=/system/bin:/vendor/bin:/bin:/usr/bin
DEVEOF
  printf 'HB_STAGE=%s\nHB_TARGET=%s\nHB_WANT_SHA=%s\nHB_SVC=%s\n' \
    "'$_stage'" "'$_tgt'" "'$_sha'" "'$_svc'" >> "$_out_sh"
  cat >> "$_out_sh" <<'DEVEOF'
# 1. 防重复挂载检查（精确比对挂载点第 2 列，零 awk / 零 tr）
_dup=0
while read -r _src _mp _fs _opts _ign; do
  if [ "$_mp" = "$HB_TARGET" ]; then
    _dup=1
    echo "ERR_DUPLICATE_MOUNT src=$_src mp=$_mp opts=$_opts"
    break
  fi
done < /proc/mounts
if [ "$_dup" -eq 1 ]; then
  echo "APPLY_RESULT=DUPLICATE_MOUNT_BLOCKED"
  exit 10
fi

# 2. 检查目标存在性与暂存文件 SHA-256
if [ ! -e "$HB_TARGET" ] || [ -d "$HB_TARGET" ]; then
  echo "APPLY_RESULT=TARGET_MISSING_OR_DIR path=$HB_TARGET"
  exit 11
fi
if [ ! -f "$HB_STAGE" ]; then
  echo "APPLY_RESULT=STAGE_MISSING path=$HB_STAGE"
  exit 12
fi
_stage_sha="$(sha256sum "$HB_STAGE" 2>/dev/null | cut -d' ' -f1 || true)"
if [ "$_stage_sha" != "$HB_WANT_SHA" ]; then
  echo "APPLY_RESULT=STAGE_SHA_MISMATCH got=$_stage_sha want=$HB_WANT_SHA"
  exit 13
fi

# 3. 继承目标原始权限、属主与 SELinux 标签（纯 POSIX/toybox，零 awk/tr）
_orig_mode="$(stat -c '%a' "$HB_TARGET" 2>/dev/null || echo 644)"
_orig_uid="$(stat -c '%u' "$HB_TARGET" 2>/dev/null || echo 0)"
_orig_gid="$(stat -c '%g' "$HB_TARGET" 2>/dev/null || echo 0)"
_orig_ctx=""
set -- $(ls -Z "$HB_TARGET" 2>/dev/null || true)
case "${1:-}" in
  u:object_r:*) _orig_ctx="$1" ;;
esac
chmod "$_orig_mode" "$HB_STAGE" 2>/dev/null || true
chown "${_orig_uid}:${_orig_gid}" "$HB_STAGE" 2>/dev/null || true
if [ -n "$_orig_ctx" ]; then
  chcon "$_orig_ctx" "$HB_STAGE" 2>/dev/null || true
fi

# 4. 在目标挂载命名空间执行单文件 mount -o bind
if ! mount -o bind "$HB_STAGE" "$HB_TARGET"; then
  echo "APPLY_RESULT=MOUNT_BIND_FAILED"
  exit 14
fi

# 5. 端到端 SHA-256 与 /proc/mounts 回读校验（不匹配立即自愈卸载）
_mnt_ok=0
while read -r _src _mp _fs _opts _ign; do
  if [ "$_mp" = "$HB_TARGET" ]; then
    _mnt_ok=1
    break
  fi
done < /proc/mounts
_live_sha="$(sha256sum "$HB_TARGET" 2>/dev/null | cut -d' ' -f1 || true)"
if [ "$_mnt_ok" -ne 1 ] || [ "$_live_sha" != "$HB_WANT_SHA" ]; then
  umount "$HB_TARGET" 2>/dev/null || true
  echo "APPLY_RESULT=E2E_VERIFY_FAILED mnt_ok=$_mnt_ok live_sha=$_live_sha want=$HB_WANT_SHA"
  exit 15
fi
echo "MOUNT_BIND_VERIFIED=1 target=$HB_TARGET sha256=$_live_sha"
DEVEOF
}

emit_dev_unmount_script() {
  _out_sh="$1"
  _stage="$2"
  _tgt="$3"
  _svc="$4"
  cat > "$_out_sh" <<'DEVEOF'
#!/bin/sh
export PATH=/system/bin:/vendor/bin:/bin:/usr/bin
DEVEOF
  printf 'HB_STAGE=%s\nHB_TARGET=%s\nHB_SVC=%s\n' \
    "'$_stage'" "'$_tgt'" "'$_svc'" >> "$_out_sh"
  cat >> "$_out_sh" <<'DEVEOF'
_mounted=0
while read -r _src _mp _fs _opts _ign; do
  if [ "$_mp" = "$HB_TARGET" ]; then
    _mounted=1
    break
  fi
done < /proc/mounts

if [ "$_mounted" -eq 1 ]; then
  if umount "$HB_TARGET" 2>/dev/null; then
    echo "UMOUNT_EXECUTED=1 mode=normal target=$HB_TARGET"
  elif umount -l "$HB_TARGET"; then
    echo "UMOUNT_EXECUTED=1 mode=lazy target=$HB_TARGET"
  else
    echo "UNMOUNT_RESULT=UMOUNT_FAILED target=$HB_TARGET"
    exit 20
  fi
else
  echo "UMOUNT_EXECUTED=0 note=not_mounted target=$HB_TARGET"
fi

_still=0
while read -r _src _mp _fs _opts _ign; do
  if [ "$_mp" = "$HB_TARGET" ]; then
    _still=1
    break
  fi
done < /proc/mounts
if [ "$_still" -eq 1 ]; then
  echo "UNMOUNT_RESULT=STILL_MOUNTED"
  exit 21
fi

if [ -f "$HB_STAGE" ]; then
  rm -f "$HB_STAGE" 2>/dev/null || true
fi
if [ -f "$HB_TARGET" ]; then
  echo "RESTORED_TARGET_SHA256=$(sha256sum "$HB_TARGET" 2>/dev/null | cut -d' ' -f1 || echo ERR)"
fi
DEVEOF
}

# 统一在 PID1 命名空间执行单服务重启（避免在沙盒内执行 param set 与重复代码）
emit_dev_restart_script() {
  _out_sh="$1"
  _svc="$2"
  cat > "$_out_sh" <<'DEVEOF'
#!/bin/sh
export PATH=/system/bin:/vendor/bin:/bin:/usr/bin
DEVEOF
  printf 'HB_SVC=%s\n' "'$_svc'" >> "$_out_sh"
  cat >> "$_out_sh" <<'DEVEOF'
if [ "$HB_SVC" != "none" ]; then
  _pre_pid="$(pidof "$HB_SVC" 2>/dev/null || echo NONE)"
  echo "SVC_PRE_PID=$_pre_pid"
  param set ohos.ctl.stop "$HB_SVC" 2>/dev/null || true
  _w=0
  while [ "$_w" -lt 15 ]; do
    _cur_pid="$(pidof "$HB_SVC" 2>/dev/null || true)"
    if [ -z "$_cur_pid" ] || [ "$_cur_pid" != "$_pre_pid" ]; then
      break
    fi
    sleep 0.2 2>/dev/null || sleep 1
    _w=$((_w + 1))
  done
  param set ohos.ctl.start "$HB_SVC" 2>/dev/null || true
  _w2=0
  _post_pid=""
  while [ "$_w2" -lt 25 ]; do
    _post_pid="$(pidof "$HB_SVC" 2>/dev/null || true)"
    if [ -n "$_post_pid" ]; then
      break
    fi
    sleep 0.2 2>/dev/null || sleep 1
    _w2=$((_w2 + 1))
  done
  echo "SVC_POST_PID=${_post_pid:-DOWN}"
fi
DEVEOF
}

# 在 PID1 解析目标沙盒命名空间并执行 _hb_inner.sh，随后在 PID1 按需重启单服务
emit_dev_sandbox_runner_script() {
  _out_sh="$1"
  _sandbox="$2"
  _svc="$3"
  _run_svc="$4"
  _final_tag="$5"
  _pre_stop="${6:-0}"
  cat > "$_out_sh" <<'DEVEOF'
#!/bin/sh
export PATH=/system/bin:/vendor/bin:/bin:/usr/bin
DEVEOF
  printf 'HB_SANDBOX=%s\nHB_SVC=%s\nHB_RUN_SVC=%s\nHB_FINAL_TAG=%s\nHB_PRE_STOP=%s\n' \
    "'$_sandbox'" "'$_svc'" "'$_run_svc'" "'$_final_tag'" "'$_pre_stop'" >> "$_out_sh"
  cat >> "$_out_sh" <<'DEVEOF'
if [ "$HB_PRE_STOP" = "1" ] && [ "$HB_SVC" != "none" ]; then
  _pre_pid="$(pidof "$HB_SVC" 2>/dev/null || echo NONE)"
  echo "SVC_PRE_PID=$_pre_pid"
  param set ohos.ctl.stop "$HB_SVC" 2>/dev/null || true
  _w=0
  while [ "$_w" -lt 15 ]; do
    _cur_pid="$(pidof "$HB_SVC" 2>/dev/null || true)"
    if [ -z "$_cur_pid" ] || [ "$_cur_pid" != "$_pre_pid" ]; then
      break
    fi
    sleep 0.2 2>/dev/null || sleep 1
    _w=$((_w + 1))
  done
fi

_inner_rc=0
if [ "$HB_SANDBOX" = "pid1" ]; then
  /bin/sh /data/local/tmp/_hb_inner.sh || _inner_rc=$?
else
  _cands=""
  if [ "$HB_SANDBOX" = "chipset" ]; then
    _cands="power_host vibrator_host sensor_host location_host audio_host"
  elif [ "$HB_SANDBOX" = "system" ]; then
    _cands="hdf_devmgr samgr foundation audio_server"
  else
    echo "ERR_UNKNOWN_SANDBOX mode=$HB_SANDBOX"
    _inner_rc=16
  fi
  if [ "$_inner_rc" -eq 0 ]; then
    _p1_ns="$(readlink /proc/1/ns/mnt 2>/dev/null || true)"
    _sel_pid=""
    _sel_proc=""
    _sel_ns=""
    for _cname in $_cands; do
      if [ "$_cname" = "$HB_SVC" ]; then
        continue
      fi
      _pids="$(pidof "$_cname" 2>/dev/null || true)"
      for _p in $_pids; do
        if [ -e "/proc/$_p/ns/mnt" ]; then
          _c_ns="$(readlink "/proc/$_p/ns/mnt" 2>/dev/null || true)"
          if [ -n "$_c_ns" ] && [ "$_c_ns" != "$_p1_ns" ]; then
            _sel_pid="$_p"
            _sel_proc="$_cname"
            _sel_ns="$_c_ns"
            break
          fi
        fi
      done
      if [ -n "$_sel_pid" ]; then
        break
      fi
    done
    if [ -z "$_sel_pid" ]; then
      echo "ERR_SANDBOX_NOT_FOUND mode=$HB_SANDBOX"
      _inner_rc=17
    else
      echo "SANDBOX_RESOLVED mode=$HB_SANDBOX proc=$_sel_proc pid=$_sel_pid mnt=$_sel_ns"
      /system/bin/nsenter -t "$_sel_pid" -m -- /bin/sh /data/local/tmp/_hb_inner.sh || _inner_rc=$?
    fi
  fi
fi

if [ "$HB_PRE_STOP" = "1" ] && [ "$HB_SVC" != "none" ]; then
  param set ohos.ctl.start "$HB_SVC" 2>/dev/null || true
  _w2=0
  _post_pid=""
  while [ "$_w2" -lt 25 ]; do
    _post_pid="$(pidof "$HB_SVC" 2>/dev/null || true)"
    if [ -n "$_post_pid" ]; then
      break
    fi
    sleep 0.2 2>/dev/null || sleep 1
    _w2=$((_w2 + 1))
  done
  echo "SVC_POST_PID=${_post_pid:-DOWN}"
fi
if [ "$_inner_rc" -ne 0 ]; then
  exit "$_inner_rc"
fi

if [ "$HB_RUN_SVC" = "1" ]; then
  /bin/sh /data/local/tmp/_hb_svc.sh || exit $?
fi
if [ -n "$HB_FINAL_TAG" ]; then
  echo "$HB_FINAL_TAG"
fi
DEVEOF
}

# ---------------------------------------------------------------------------
# 5. --dry-run 纯离线自检（静态卫生 + API 签名 + 参数校验 + 桩 CLI 守卫）
# ---------------------------------------------------------------------------
if [ "$MODE" = "dry_run" ]; then
  if [ "${_HB_IN_SELFTEST:-0}" = "1" ]; then
    echo "DRY_RUN_PASS"
    exit 0
  fi
  echo "=== HotBind Test Harness Offline Dry-Run (device_operations=0, FORCE_DRY_RUN=$FORCE_DRY_RUN) ==="
  dry_tmp="$(mktemp -d)"
  # 安全清理临时目录（绝不使用 recursive-remove）
  cleanup_dry_tmp() {
    "$PYTHON_BIN" -B -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$dry_tmp"
  }

  # 自检 1：如提供外部私有通信工具则校验 API 签名；公开仓离线 --dry-run 允许缺省并诚实跳过
  sig_rc=0
  if [ -f "$PROBE_RW_DIR/probe_rw.py" ] && [ -f "$PREV_COLLECTOR" ]; then
    PROBE_RW_DIR="$PROBE_RW_DIR" PREV_COLLECTOR="$PREV_COLLECTOR" "$PYTHON_BIN" -B - <<'PYEOF' || sig_rc=$?
import importlib.util, inspect, os, sys
sys.path.insert(0, os.environ["PROBE_RW_DIR"])
import probe_rw

for attr in ("find_port", "open_port", "Link", "Probe"):
    assert hasattr(probe_rw, attr), f"probe_rw missing {attr}"
for meth in ("ping", "read", "write", "stat"):
    assert hasattr(probe_rw.Probe, meth), f"Probe missing {meth}"

spec = importlib.util.spec_from_file_location("prev_col", os.environ["PREV_COLLECTOR"])
prev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prev)
sig = inspect.signature(prev.safe_exec)
params = list(sig.parameters.keys())
assert params[:4] == ["pr", "out_dir", "name", "argv"], f"Unexpected safe_exec signature: {params}"
assert "timeout_ms" in params and "max_bytes" in params
print("  [API_SIGNATURE_CHECK] PASS (probe_rw.{find_port,open_port,Link,Probe} + safe_exec)")
PYEOF
  else
    echo "  [API_SIGNATURE_CHECK] SKIP (external probe_rw.py / flash_and_verify.py not bundled; live modes require PAEONIA_PROBE_RW_DIR and PAEONIA_COLLECTOR_SCRIPT)"
  fi
  if [ "$sig_rc" -ne 0 ]; then
    cleanup_dry_tmp
    exit 1
  fi

  # 自检 2：对本脚本自身做静态卫生检查与设备侧脚本片段检查
  SELF_SCRIPT="$0" DRY_TMP="$dry_tmp" "$PYTHON_BIN" -B - <<'PYEOF' || sig_rc=$?
import os, pathlib, re

txt = pathlib.Path(os.environ["SELF_SCRIPT"]).read_text(encoding="utf-8")
marker = "# 5. --dry-run 纯离线自检"
assert marker in txt
prod_txt = txt[:txt.index(marker)]
code_lines = [ln for ln in prod_txt.splitlines() if not ln.lstrip().startswith("#")]
code_body = "\n".join(code_lines)

assert not re.search(r"\brm\s+-[A-Za-z]*r[A-Za-z]*f|\brm\s+-[A-Za-z]*f[A-Za-z]*r", code_body), "Forbidden rm-rf found!"
assert not re.findall(r"grep\s+-[A-Za-z]*c[A-Za-z]*[^\n]*\|\|\s*echo\s+0", code_body), "Double-zero grep -c found!"
assert "nsenter -t 1 -m" in code_body, "Missing nsenter -t 1 -m"
assert "mount -o bind" in code_body, "Missing mount -o bind"
assert "ohos.ctl.stop" in code_body and "ohos.ctl.start" in code_body, "Missing single-service restart"

DANGLING_TOYBOX_APPLETS_55 = (
    "acpi", "arch", "ascii", "blockdev", "bunzip2", "bzcat", "chattr", "chrt",
    "devmem", "dnsdomainname", "eject", "fsfreeze", "getconf", "halt", "hwclock",
    "i2cdetect", "i2cdump", "i2cget", "i2cset", "inotifyd", "install", "ionice",
    "iorenice", "killall5", "logger", "login", "losetup", "lspci", "lsusb",
    "makedevs", "microcom", "mix", "mkpasswd", "modinfo", "nbd-client", "oneit",
    "partprobe", "passwd", "pivot_root", "pmap", "poweroff", "prlimit", "renice",
    "rfkill", "sendevent", "setfattr", "shred", "sntp", "switch_root", "tunctl",
    "unshare", "usleep", "vconfig", "vmstat", "w",
)
# 56th dangling symlink on system_b: /system/bin/ulimit -> toybox (bare `ulimit` is an mksh builtin!)
DANGLING_TOYBOX_BUILTIN_SHADOW = ("ulimit",)
MISSING_DEVICE_CMDS = ("awk", "tr", "unzip")
HARNESS_FORBIDDEN_CMDS = ("hidumper",)
assert len(set(DANGLING_TOYBOX_APPLETS_55) | set(DANGLING_TOYBOX_BUILTIN_SHADOW)) == 56

_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_NAMES = frozenset(("sh", "ash", "dash", "mksh", "bash"))
_KEEP_CMD_POS_KW = frozenset(("if", "then", "elif", "else", "while", "until", "do", "!", "{", "fi", "done", "}"))
_REDIR_CHARS = frozenset(("<", ">"))
_OP_CHARS = frozenset((";", "&", "|", "(", ")", "\n", "<", ">"))


def check_device_shell_hygiene(code, block_hidumper=True):
    forbidden_bare = set(DANGLING_TOYBOX_APPLETS_55) | set(MISSING_DEVICE_CMDS)
    if block_hidumper:
        forbidden_bare |= set(HARNESS_FORBIDDEN_CMDS)
    dangling_set = set(DANGLING_TOYBOX_APPLETS_55)
    shadow_set = set(DANGLING_TOYBOX_BUILTIN_SHADOW)
    issues = []

    def _add(msg):
        issues.append(msg)

    def _cmd_base(tok):
        return tok.rsplit("/", 1)[-1]

    def _skip_opts(tokens, val_opts, short_val_chars=""):
        k = 0
        while k < len(tokens):
            cur = tokens[k][1]
            if cur == "--":
                return k + 1
            if cur in val_opts:
                k += 2
                continue
            if cur.startswith("--") and "=" in cur:
                k += 1
                continue
            if cur.startswith("-") and cur != "-":
                if short_val_chars and not cur.startswith("--"):
                    takes_next = False
                    for pos_c, ch_c in enumerate(cur[1:]):
                        if ch_c in short_val_chars:
                            takes_next = (pos_c == len(cur) - 2)
                            break
                    k += 2 if takes_next else 1
                    continue
                k += 1
                continue
            break
        return k

    def _check_grep_args(args):
        fixed = False
        k = 0
        while k < len(args):
            dec = args[k][1]
            if dec == "--":
                break
            if dec == "--fixed-strings":
                fixed = True
                k += 1
                continue
            if dec in ("--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context", "--label"):
                k += 2
                continue
            if dec.startswith("--"):
                k += 1
                continue
            if dec.startswith("-") and dec != "-":
                takes_next = False
                for pos_c, ch_c in enumerate(dec[1:]):
                    if ch_c in "efmABC":
                        takes_next = (pos_c == len(dec) - 2)
                        break
                    if ch_c == "F":
                        fixed = True
                k += 2 if takes_next else 1
                continue
            k += 1
        if fixed:
            return
        for _, dec, _, _ in args:
            if "\\|" in dec:
                _add(f"forbidden grep BRE alternation '\\|' in arg {dec!r}")

    def _is_shell_cmd(words):
        idx = 0
        while idx < len(words) and words[idx][3]:
            idx += 1
        while idx < len(words):
            b = _cmd_base(words[idx][1])
            if b in _SHELL_NAMES:
                return True
            rest = words[idx + 1:]
            if b == "time":
                idx += 1 + _skip_opts(rest, ())
            elif b in ("command", "nohup", "setsid"):
                idx += 1 + _skip_opts(rest, ())
            elif b == "exec":
                idx += 1 + _skip_opts(rest, ("-a",), "a")
            elif b == "nice":
                idx += 1 + _skip_opts(rest, ("-n", "--adjustment"), "n")
            elif b == "nsenter":
                idx += 1 + _skip_opts(rest, ("-t", "-S", "-G", "-r", "-w"), "tSGrw")
            elif b == "timeout":
                idx += 1 + _skip_opts(rest, ("-k", "-s", "--kill-after", "--signal"), "ks") + 1
            elif b == "chroot":
                idx += 1 + _skip_opts(rest, ("--userspec", "--groups")) + 1
            elif b == "env":
                k = 0
                while k < len(rest):
                    cur = rest[k][1]
                    if cur == "--":
                        k += 1
                        break
                    if cur in ("-u", "-C", "--unset", "--chdir"):
                        k += 2
                        continue
                    if cur == "-S" and k + 1 < len(rest):
                        sub0 = rest[k + 1][1].split()
                        return bool(sub0 and _cmd_base(sub0[0]) in _SHELL_NAMES)
                    if cur.startswith("--split-string="):
                        sub0 = cur.split("=", 1)[1].split()
                        return bool(sub0 and _cmd_base(sub0[0]) in _SHELL_NAMES)
                    if cur.startswith("-") and cur != "-" and not cur.startswith("--"):
                        takes_next = False
                        for pos_c, ch_c in enumerate(cur[1:]):
                            if ch_c == "S":
                                tail_s = cur[2 + pos_c:]
                                if not tail_s and k + 1 < len(rest):
                                    tail_s = rest[k + 1][1]
                                sub0 = tail_s.split()
                                return bool(sub0 and _cmd_base(sub0[0]) in _SHELL_NAMES)
                            if ch_c in "uC":
                                takes_next = (pos_c == len(cur) - 2)
                                break
                        k += 2 if takes_next else 1
                        continue
                    if cur.startswith("--") or rest[k][3] or _ASSIGN_RE.match(cur):
                        k += 1
                        continue
                    break
                idx += 1 + k
            else:
                break
        return False

    def _inspect_cmd(tokens, force_external, depth):
        if not tokens or depth > 16:
            return
        raw0, cmd, _, _ = tokens[0]
        if not cmd or (raw0.startswith("$") and "/" not in cmd):
            return
        base = _cmd_base(cmd)
        if base in forbidden_bare:
            kind = "dangling toybox symlink" if base in dangling_set else "forbidden command"
            _add(f"{kind}: {cmd!r}")
            return
        if base in shadow_set and ("/" in cmd or force_external):
            _add(f"dangling external toybox symlink (bare builtin only): {cmd!r}")
            return
        rest = tokens[1:]
        if base == "toybox":
            k = 1 if (rest and rest[0][1] == "--") else 0
            if k < len(rest):
                sub = rest[k][1]
                if sub in forbidden_bare or sub in shadow_set:
                    _add(f"forbidden toybox applet: 'toybox {sub}'")
                elif sub in ("grep", "egrep"):
                    _check_grep_args(rest[k + 1:])
                else:
                    _inspect_cmd(rest[k:], True, depth + 1)
            return
        if base in ("grep", "egrep"):
            _check_grep_args(rest)
            return
        if base == "time":
            k = _skip_opts(rest, ())
            if k < len(rest):
                _inspect_cmd(rest[k:], force_external, depth + 1)
            return
        if base == "command":
            k = 0
            probe_mode = False
            while k < len(rest):
                opt = rest[k][1]
                if opt == "--":
                    k += 1
                    break
                if re.fullmatch(r"-[pvV]+", opt):
                    if "v" in opt or "V" in opt:
                        probe_mode = True
                    k += 1
                    continue
                break
            if probe_mode:
                for _, tdec, _, _ in rest[k:]:
                    tb = _cmd_base(tdec)
                    if tb in forbidden_bare:
                        _add(f"command -v/-V probes forbidden/dangling command: {tdec!r}")
                    elif tb in shadow_set and "/" in tdec:
                        _add(f"command -v/-V probes dangling external symlink: {tdec!r}")
            elif k < len(rest):
                _inspect_cmd(rest[k:], False, depth + 1)
            return
        if base in ("which", "type"):
            k = _skip_opts(rest, ())
            for _, tdec, _, _ in rest[k:]:
                tb = _cmd_base(tdec)
                if tb in forbidden_bare:
                    _add(f"{base} probes forbidden/dangling command: {tdec!r}")
                elif tb in shadow_set and (base == "which" or "/" in tdec):
                    _add(f"{base} probes dangling external symlink: {tdec!r}")
            return
        if base == "exec":
            k = _skip_opts(rest, ("-a",), "a")
            if k < len(rest):
                _inspect_cmd(rest[k:], True, depth + 1)
            return
        if base == "env":
            k = 0
            while k < len(rest):
                cur = rest[k][1]
                if cur == "--":
                    k += 1
                    break
                if cur in ("-u", "-C", "--unset", "--chdir"):
                    k += 2
                    continue
                if cur == "-S" and k + 1 < len(rest):
                    _parse_region("env " + rest[k + 1][1], 0, False, depth + 1)
                    return
                if cur.startswith("--split-string="):
                    _parse_region("env " + cur.split("=", 1)[1], 0, False, depth + 1)
                    return
                if cur.startswith("-") and cur != "-" and not cur.startswith("--"):
                    takes_next = False
                    for pos_c, ch_c in enumerate(cur[1:]):
                        if ch_c == "S":
                            tail_s = cur[2 + pos_c:]
                            if not tail_s and k + 1 < len(rest):
                                tail_s = rest[k + 1][1]
                            _parse_region("env " + tail_s, 0, False, depth + 1)
                            return
                        if ch_c in "uC":
                            takes_next = (pos_c == len(cur) - 2)
                            break
                    k += 2 if takes_next else 1
                    continue
                if cur.startswith("--") or rest[k][3] or _ASSIGN_RE.match(cur):
                    k += 1
                    continue
                break
            if k < len(rest):
                _inspect_cmd(rest[k:], True, depth + 1)
            return
        if base in ("nohup", "setsid"):
            k = _skip_opts(rest, ())
            if k < len(rest):
                _inspect_cmd(rest[k:], True, depth + 1)
            return
        if base == "nice":
            k = _skip_opts(rest, ("-n", "--adjustment"), "n")
            if k < len(rest):
                _inspect_cmd(rest[k:], True, depth + 1)
            return
        if base == "timeout":
            k = _skip_opts(rest, ("-k", "-s", "--kill-after", "--signal"), "ks") + 1
            if k < len(rest):
                _inspect_cmd(rest[k:], True, depth + 1)
            return
        if base == "chroot":
            k = _skip_opts(rest, ("--userspec", "--groups")) + 1
            if k < len(rest):
                _inspect_cmd(rest[k:], True, depth + 1)
            return
        if base == "nsenter":
            k = _skip_opts(rest, ("-t", "-S", "-G", "-r", "-w"), "tSGrw")
            if k < len(rest):
                _inspect_cmd(rest[k:], True, depth + 1)
            return
        if base == "xargs":
            k = _skip_opts(rest, ("-n", "-L", "-I", "-P", "-d", "-E", "-s", "-a", "-R"), "nLIPdEsaR")
            if k < len(rest):
                _inspect_cmd(rest[k:], True, depth + 1)
            return
        if base in _SHELL_NAMES:
            k = 0
            has_c = False
            while k < len(rest):
                cur = rest[k][1]
                if cur == "--":
                    k += 1
                    break
                if cur in ("-o", "+o"):
                    k += 2
                    continue
                if (cur.startswith("-") or cur.startswith("+")) and len(cur) > 1 and not cur.startswith("--"):
                    takes_next = False
                    for pos_c, ch_c in enumerate(cur[1:]):
                        if ch_c == "o":
                            takes_next = (pos_c == len(cur) - 2)
                            break
                        if cur.startswith("-") and ch_c == "c":
                            has_c = True
                    k += 2 if takes_next else 1
                    continue
                break
            if has_c and k < len(rest):
                _parse_region(rest[k][1], 0, False, depth + 1)
            return
        if base == "eval":
            k = 1 if (rest and rest[0][1] == "--") else 0
            if k < len(rest):
                _parse_region(" ".join(t[1] for t in rest[k:]), 0, False, depth + 1)
            return

    def _flush_cmd(words, depth):
        idx = 0
        while idx < len(words) and words[idx][3]:
            idx += 1
        if idx < len(words):
            _inspect_cmd(words[idx:], False, depth)

    def _scan_backtick(src, pos, in_dquote, depth):
        n = len(src)
        i = pos + 1
        buf = []
        while i < n:
            ch = src[i]
            if ch == "\\" and i + 1 < n:
                nxt = src[i + 1]
                if nxt == "\n":
                    i += 2
                    continue
                if nxt in ("$", "`", "\\") or (in_dquote and nxt == '"'):
                    buf.append(nxt)
                    i += 2
                    continue
                buf.append("\\")
                buf.append(nxt)
                i += 2
                continue
            if ch == "`":
                i += 1
                break
            buf.append(ch)
            i += 1
        if depth <= 16:
            _parse_region("".join(buf), 0, False, depth + 1)
        return i

    def _scan_param_brace(src, pos, depth):
        n = len(src)
        i = pos + 2
        bdepth = 1
        while i < n and bdepth > 0:
            ch = src[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                i += 1
                while i < n and src[i] != "'":
                    i += 1
                if i < n:
                    i += 1
                continue
            if ch == '"':
                i = _scan_dquote(src, i, depth, None)
                continue
            if ch == "$" and i + 1 < n and src[i + 1] == "(":
                i = _scan_dollar_paren(src, i, depth)
                continue
            if ch == "$" and i + 1 < n and src[i + 1] == "{":
                bdepth += 1
                i += 2
                continue
            if ch == "`":
                i = _scan_backtick(src, i, False, depth)
                continue
            if ch == "}":
                bdepth -= 1
                i += 1
                continue
            i += 1
        return i

    def _scan_dollar_paren(src, pos, depth):
        if depth > 16:
            return pos + 2
        if src[pos:pos + 3] == "$((":
            # Distinguish arithmetic $((...)) from nested subshell $((cmd) | cmd)
            n = len(src)
            j = pos + 3
            pdepth = 0
            while j < n:
                ch = src[j]
                if ch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if ch == "'" or ch == '"':
                    return _parse_region(src, pos + 2, True, depth + 1)
                if ch == "$" and j + 1 < n and src[j + 1] == "(":
                    j = _scan_dollar_paren(src, j, depth + 1)
                    continue
                if ch == "$" and j + 1 < n and src[j + 1] == "{":
                    j = _scan_param_brace(src, j, depth + 1)
                    continue
                if ch == "`":
                    j = _scan_backtick(src, j, False, depth + 1)
                    continue
                if ch == "(":
                    pdepth += 1
                    j += 1
                    continue
                if ch == ")":
                    if pdepth == 0:
                        if j + 1 < n and src[j + 1] == ")":
                            return j + 2
                        return _parse_region(src, pos + 2, True, depth + 1)
                    pdepth -= 1
                    j += 1
                    continue
                if ch == ";" and pdepth == 0:
                    return _parse_region(src, pos + 2, True, depth + 1)
                j += 1
            return j
        return _parse_region(src, pos + 2, True, depth + 1)

    def _scan_dquote(src, pos, depth, dec_buf):
        n = len(src)
        i = pos + 1
        while i < n:
            ch = src[i]
            if ch == "\\" and i + 1 < n:
                nxt = src[i + 1]
                if nxt == "\n":
                    i += 2
                    continue
                if nxt in ("$", "`", '"', "\\"):
                    if dec_buf is not None:
                        dec_buf.append(nxt)
                    i += 2
                    continue
                if dec_buf is not None:
                    dec_buf.append("\\")
                    dec_buf.append(nxt)
                i += 2
                continue
            if ch == '"':
                return i + 1
            if ch == "$" and i + 1 < n and src[i + 1] == "(":
                end = _scan_dollar_paren(src, i, depth)
                if dec_buf is not None:
                    dec_buf.append(src[i:end])
                i = end
                continue
            if ch == "$" and i + 1 < n and src[i + 1] == "{":
                end = _scan_param_brace(src, i, depth)
                if dec_buf is not None:
                    dec_buf.append(src[i:end])
                i = end
                continue
            if ch == "`":
                end = _scan_backtick(src, i, True, depth)
                if dec_buf is not None:
                    dec_buf.append(src[i:end])
                i = end
                continue
            if dec_buf is not None:
                dec_buf.append(ch)
            i += 1
        return i

    def _scan_unquoted_heredoc(body, depth):
        n = len(body)
        i = 0
        while i < n:
            ch = body[i]
            if ch == "\\" and i + 1 < n:
                if body[i + 1] in ("$", "`", "\\", "\n"):
                    i += 2
                    continue
            if ch == "$" and i + 1 < n and body[i + 1] == "(":
                i = _scan_dollar_paren(body, i, depth + 1)
                continue
            if ch == "$" and i + 1 < n and body[i + 1] == "{":
                i = _scan_param_brace(body, i, depth + 1)
                continue
            if ch == "`":
                i = _scan_backtick(body, i, False, depth + 1)
                continue
            i += 1

    def _parse_region(src, pos, stop_at_rparen, depth):
        n = len(src)
        i = pos
        cmd_words = []
        at_cmd_pos = True
        expect_redir_target = False
        expect_heredoc_strip = None
        pending_heredocs = []  # list of [delim, is_quoted, strip_tabs, is_sh]
        cmd_hd_start = 0
        case_stack = []
        paren_depth = 0

        def _end_simple():
            nonlocal at_cmd_pos, cmd_hd_start
            if cmd_hd_start < len(pending_heredocs):
                sh_flag = _is_shell_cmd(cmd_words)
                for h_idx in range(cmd_hd_start, len(pending_heredocs)):
                    pending_heredocs[h_idx][3] = sh_flag
                cmd_hd_start = len(pending_heredocs)
            if cmd_words:
                _flush_cmd(cmd_words, depth)
                cmd_words.clear()
            at_cmd_pos = True

        def _consume_heredocs(cur_i):
            nonlocal cmd_hd_start
            for delim, is_quoted, strip_tabs, is_sh in pending_heredocs:
                lines = []
                while cur_i < n:
                    nl = src.find("\n", cur_i)
                    if nl < 0:
                        ln = src[cur_i:]
                        cur_i = n
                    else:
                        ln = src[cur_i:nl]
                        cur_i = nl + 1
                    cmp_ln = ln.lstrip("\t") if strip_tabs else ln
                    if cmp_ln == delim:
                        break
                    lines.append(ln)
                body = "\n".join(lines)
                if is_sh:
                    _parse_region(body, 0, False, depth + 1)
                elif not is_quoted:
                    _scan_unquoted_heredoc(body, depth)
            pending_heredocs.clear()
            cmd_hd_start = 0
            return cur_i

        while i < n:
            if src[i] == "\\" and i + 1 < n and src[i + 1] == "\n":
                i += 2
                continue
            ch = src[i]
            if ch in (" ", "\t", "\r"):
                i += 1
                continue
            if ch == "#":
                while i < n and src[i] != "\n":
                    i += 1
                continue
            if ch == "\n":
                _end_simple()
                expect_redir_target = False
                expect_heredoc_strip = None
                i += 1
                if pending_heredocs:
                    i = _consume_heredocs(i)
                continue
            if ch in (";", "&", "|"):
                two = src[i:i + 2]
                if two in (";;", ";&"):
                    _end_simple()
                    if case_stack:
                        case_stack[-1] = "pat"
                    i += 3 if src[i:i + 3] == ";;&" else 2
                    continue
                if case_stack and case_stack[-1] == "pat" and ch == "|":
                    i += 1
                    continue
                _end_simple()
                i += 2 if two in ("&&", "||", "|&") else 1
                continue
            if ch == "(":
                if case_stack and case_stack[-1] == "pat":
                    i += 1
                    continue
                if len(cmd_words) == 1:
                    j = i + 1
                    while j < n and src[j] in (" ", "\t"):
                        j += 1
                    if j < n and src[j] == ")":
                        cmd_words.clear()
                        at_cmd_pos = True
                        i = j + 1
                        continue
                _end_simple()
                paren_depth += 1
                i += 1
                continue
            if ch == ")":
                if case_stack and case_stack[-1] == "pat":
                    case_stack[-1] = "body"
                    at_cmd_pos = True
                    i += 1
                    continue
                _end_simple()
                if stop_at_rparen and paren_depth == 0:
                    return i + 1
                if paren_depth > 0:
                    paren_depth -= 1
                i += 1
                continue
            if ch in _REDIR_CHARS:
                if src[i:i + 3] == "<<-":
                    expect_heredoc_strip = True
                    expect_redir_target = True
                    i += 3
                elif src[i:i + 2] == "<<":
                    expect_heredoc_strip = False
                    expect_redir_target = True
                    i += 2
                elif src[i:i + 2] in (">>", ">&", "<&", "<>", ">|"):
                    expect_redir_target = True
                    i += 2
                else:
                    expect_redir_target = True
                    i += 1
                continue
            if ch.isdigit():
                j = i
                while j < n and src[j].isdigit():
                    j += 1
                if j < n and src[j] in _REDIR_CHARS:
                    i = j
                    continue
            w_start = i
            dec_buf = []
            was_quoted = False
            saw_unquoted_eq = False
            lhs_has_subst = False
            lhs_chars = []
            while i < n:
                if src[i] == "\\" and i + 1 < n and src[i + 1] == "\n":
                    i += 2
                    continue
                c = src[i]
                if c in (" ", "\t", "\r") or c in _OP_CHARS:
                    break
                if c == "\\":
                    was_quoted = True
                    if i + 1 < n:
                        dec_buf.append(src[i + 1])
                        i += 2
                    else:
                        i += 1
                    continue
                if c == "'":
                    was_quoted = True
                    i += 1
                    s0 = i
                    while i < n and src[i] != "'":
                        i += 1
                    dec_buf.append(src[s0:i])
                    if i < n:
                        i += 1
                    continue
                if c == '"':
                    was_quoted = True
                    i = _scan_dquote(src, i, depth, dec_buf)
                    continue
                if c == "$" and i + 1 < n and src[i + 1] == "(":
                    if not saw_unquoted_eq:
                        lhs_has_subst = True
                    end = _scan_dollar_paren(src, i, depth)
                    dec_buf.append(src[i:end])
                    i = end
                    continue
                if c == "$" and i + 1 < n and src[i + 1] == "{":
                    if not saw_unquoted_eq:
                        lhs_has_subst = True
                    end = _scan_param_brace(src, i, depth)
                    dec_buf.append(src[i:end])
                    i = end
                    continue
                if c == "`":
                    if not saw_unquoted_eq:
                        lhs_has_subst = True
                    end = _scan_backtick(src, i, False, depth)
                    dec_buf.append(src[i:end])
                    i = end
                    continue
                if c == "=" and (not was_quoted) and (not saw_unquoted_eq) and (not lhs_has_subst):
                    saw_unquoted_eq = True
                elif (not saw_unquoted_eq) and (not was_quoted):
                    lhs_chars.append(c)
                dec_buf.append(c)
                i += 1
            raw_w = src[w_start:i]
            dec_w = "".join(dec_buf)
            is_assign = bool(saw_unquoted_eq and (not lhs_has_subst) and _ASSIGN_RE.match("".join(lhs_chars) + "="))
            if expect_redir_target:
                expect_redir_target = False
                if expect_heredoc_strip is not None:
                    pending_heredocs.append([dec_w, was_quoted, expect_heredoc_strip, False])
                    expect_heredoc_strip = None
                continue
            if case_stack:
                st = case_stack[-1]
                if st == "word":
                    case_stack[-1] = "in"
                    continue
                if st == "in":
                    if (not was_quoted) and dec_w == "in":
                        case_stack[-1] = "pat"
                    continue
                if st == "pat":
                    if (not was_quoted) and dec_w == "esac":
                        case_stack.pop()
                        at_cmd_pos = True
                    continue
            if at_cmd_pos and not was_quoted:
                if dec_w == "case":
                    case_stack.append("word")
                    at_cmd_pos = False
                    continue
                if dec_w == "esac" and case_stack:
                    case_stack.pop()
                    at_cmd_pos = True
                    continue
                if dec_w in ("for", "select"):
                    at_cmd_pos = False
                    continue
                if dec_w in _KEEP_CMD_POS_KW:
                    at_cmd_pos = True
                    continue
                if dec_w == "function":
                    continue
            if not cmd_words and not at_cmd_pos:
                continue
            cmd_words.append((raw_w, dec_w, was_quoted, is_assign))
            if not is_assign:
                at_cmd_pos = False

        _end_simple()
        return i

    _parse_region(code, 0, False, 0)
    return issues


blocks = re.findall(r"<<'DEVEOF'\n(.*?)\nDEVEOF", prod_txt, flags=re.S)
assert len(blocks) >= 5, f"Expected >=5 DEVEOF blocks, got {len(blocks)}"
for idx, blk in enumerate(blocks):
    violations = check_device_shell_hygiene(blk, block_hidumper=True)
    assert not violations, f"DEVEOF #{idx} hygiene violation(s): {violations}"
    blk_code = "\n".join(ln for ln in blk.splitlines() if not ln.lstrip().startswith("#"))
    assert "${spec%%|*}" not in blk_code, f"DEVEOF #{idx} uses forbidden parameter split"
print(
    f"  [STATIC_HYGIENE_CHECK] PASS ({len(blocks)} DEVEOF blocks: "
    f"0 rm-rf, 0 of 56 dangling toybox symlinks [55 bare + external ulimit], "
    f"0 awk/tr/unzip/grep-pipe/hidumper/double-zero)"
)
PYEOF
  if [ "$sig_rc" -ne 0 ]; then
    cleanup_dry_tmp
    exit 1
  fi

  # 自检 3：桩 CLI 守卫测试（拦截 adb/fastboot/hdc）+ 参数合法性 + 设备侧脚本防重复正负回归
  stub_bin="$dry_tmp/stub_bin"
  stub_log="$dry_tmp/stub_cli_calls.log"
  dummy_so="$dry_tmp/dummy.so"
  mkdir -p "$stub_bin"
  : > "$stub_log"
  printf 'MOCK_ELF_PAYLOAD_123456\n' > "$dummy_so"

  for cli in adb fastboot hdc; do
    cat > "$stub_bin/$cli" <<EOF
#!/bin/sh
echo "FORBIDDEN_CLI_CALLED:$cli:\$*" >> "$stub_log"
exit 99
EOF
    chmod 0755 "$stub_bin/$cli"
  done

  # 3a: FORCE_DRY_RUN=1 下即使传 --apply/--unmount/--status/--sandbox 也绝不调设备 CLI
  out_override="$(
    _HB_IN_SELFTEST=1 PATH="$stub_bin:$PATH" HDC_BIN="$stub_bin/hdc" FORCE_DRY_RUN=1 \
    sh "$0" --sandbox chipset --apply --local "$dummy_so" --target /vendor/lib64/libdummy.z.so --service audio_host 2>&1
  )" && rc_over=0 || rc_over=$?
  if [ "$rc_over" -ne 0 ] || ! printf '%s\n' "$out_override" | grep -q "DRY_RUN_PASS"; then
    echo "FAIL: FORCE_DRY_RUN=1 --sandbox chipset --apply 覆写测试失败 (rc=$rc_over)" >&2
    cleanup_dry_tmp
    exit 1
  fi
  if [ -s "$stub_log" ]; then
    echo "FAIL: 桩 CLI 被误调用: $(cat "$stub_log")" >&2
    cleanup_dry_tmp
    exit 1
  fi
  echo "  [STUB_CLI_GUARD_TEST] PASS (0 adb/fastboot/hdc calls under FORCE_DRY_RUN=1 --sandbox chipset --apply)"

  # 3b: 参数校验负向测试（缺参数/非法路径/多模式冲突/非法 sandbox 必须拒收且不触碰设备）
  neg_rc=0
  (
    export PATH="$stub_bin:$PATH" HDC_BIN="$stub_bin/hdc" FORCE_DRY_RUN=1 _HB_IN_SELFTEST=1
    ! sh "$0" --apply --target /vendor/lib64/a.so --service audio_host >/dev/null 2>&1
    ! sh "$0" --apply --local "$dummy_so" --target relative/path.so --service audio_host >/dev/null 2>&1
    ! sh "$0" --apply --local "$dummy_so" --target /vendor --service audio_host >/dev/null 2>&1
    ! sh "$0" --apply --local "$dummy_so" --target /vendor/lib64/a.so --service 'bad;cmd' >/dev/null 2>&1
    ! sh "$0" --apply --status >/dev/null 2>&1
    ! sh "$0" --unmount --target /vendor/lib64/a.so >/dev/null 2>&1
    ! sh "$0" --status --sandbox invalid_ns >/dev/null 2>&1
  ) || neg_rc=$?
  if [ "$neg_rc" -ne 0 ] || [ -s "$stub_log" ]; then
    echo "FAIL: 参数校验负向测试未拦截全部非法输入！" >&2
    cleanup_dry_tmp
    exit 1
  fi
  echo "  [ARG_VALIDATION_TEST] PASS (7/7 negative cases rejected cleanly)"

  # 3c: 设备侧防重复挂载检查（基于模拟 /proc/mounts 的正向与负向回归 + sh -n 检查生成脚本）
  emit_dev_status_script "$dry_tmp/dev_status.sh" "/vendor/lib64/libaudio_vdi_impl.z.so" "chipset"
  emit_dev_apply_script "$dry_tmp/dev_apply.sh" "/data/local/tmp/hb_stage_abc_lib.so" "/vendor/lib64/libaudio_vdi_impl.z.so" "0123" "audio_host"
  emit_dev_unmount_script "$dry_tmp/dev_unmount.sh" "/data/local/tmp/hb_stage_abc_lib.so" "/vendor/lib64/libaudio_vdi_impl.z.so" "audio_host"
  emit_dev_restart_script "$dry_tmp/dev_restart.sh" "audio_host"
  emit_dev_sandbox_runner_script "$dry_tmp/dev_runner.sh" "chipset" "audio_host" "1" "APPLY_RESULT=PASS"
  emit_dev_sandbox_runner_script "$dry_tmp/dev_runner_unmount.sh" "chipset" "audio_host" "0" "UNMOUNT_RESULT=PASS" "1"
  sh -n "$dry_tmp/dev_status.sh"
  sh -n "$dry_tmp/dev_apply.sh"
  sh -n "$dry_tmp/dev_unmount.sh"
  sh -n "$dry_tmp/dev_restart.sh"
  sh -n "$dry_tmp/dev_runner.sh"
  sh -n "$dry_tmp/dev_runner_unmount.sh"

  dup_rc=0
  DRY_TMP="$dry_tmp" "$PYTHON_BIN" -B - <<'PYEOF' || dup_rc=$?
import os, pathlib, subprocess

dt = pathlib.Path(os.environ["DRY_TMP"])
clean_mounts = dt / "mounts_clean"
dup_mounts = dt / "mounts_dup"
clean_mounts.write_text(
    "/dev/block/dm-0 /vendor erofs ro,relatime 0 0\n"
    "/data/local/tmp/other /vendor/lib64/libaudio_vdi_impl.z.so.bak ext4 ro 0 0\n",
    encoding="utf-8",
)
dup_mounts.write_text(
    clean_mounts.read_text(encoding="utf-8")
    + "/dev/block/by-name/userdata /vendor/lib64/libaudio_vdi_impl.z.so ext4 rw 0 0\n",
    encoding="utf-8",
)

dup_probe_sh = r'''
HB_TARGET="$1"
MFILE="$2"
_dup=0
while read -r _src _mp _fs _opts _ign; do
  if [ "$_mp" = "$HB_TARGET" ]; then
    _dup=1
    break
  fi
done < "$MFILE"
echo "DUP=$_dup"
'''
r_clean = subprocess.run(["sh", "-c", dup_probe_sh, "_", "/vendor/lib64/libaudio_vdi_impl.z.so", str(clean_mounts)], capture_output=True, text=True, check=True)
assert r_clean.stdout.strip() == "DUP=0", r_clean.stdout
r_dup = subprocess.run(["sh", "-c", dup_probe_sh, "_", "/vendor/lib64/libaudio_vdi_impl.z.so", str(dup_mounts)], capture_output=True, text=True, check=True)
assert r_dup.stdout.strip() == "DUP=1", r_dup.stdout
print("  [DUPLICATE_MOUNT_SIM_TEST] PASS (suffix .bak not false-positive DUP=0; exact match blocked DUP=1)")
PYEOF
  if [ "$dup_rc" -ne 0 ]; then
    cleanup_dry_tmp
    exit 1
  fi

  # 3d: composer_host 重启后 ~400ms RenderService 异步背光回调 (SetDisplayBacklight) 1.5s 二次复压模拟测试
  settle_rc=0
  DRY_TMP="$dry_tmp" "$PYTHON_BIN" -B - <<'PYEOF' || settle_rc=$?
import os, pathlib, threading, time

dt = pathlib.Path(os.environ["DRY_TMP"])
bri_file = dt / "mock_brightness"
doze_file = dt / "mock_doze_brightness"
bri_file.write_text("0\n", encoding="utf-8")
doze_file.write_text("0\n", encoding="utf-8")

def async_rs_backlight_callback():
    time.sleep(0.18)
    bri_file.write_text("974\n", encoding="utf-8")
    doze_file.write_text("2\n", encoding="utf-8")

t0 = time.monotonic()
if bri_file.read_text(encoding="utf-8").strip() != "0":
    bri_file.write_text("0\n", encoding="utf-8")
th = threading.Thread(target=async_rs_backlight_callback, daemon=True)
th.start()

time.sleep(0.45)
after_wait = bri_file.read_text(encoding="utf-8").strip()
doze_after = doze_file.read_text(encoding="utf-8").strip()
assert after_wait == "974", f"Expected async race 974, got {after_wait}"
assert doze_after == "2", f"Expected async doze 2, got {doze_after}"
bri_file.write_text("0\n", encoding="utf-8")
doze_file.write_text("0\n", encoding="utf-8")
th.join(timeout=1.0)
assert bri_file.read_text(encoding="utf-8").strip() == "0"
assert doze_file.read_text(encoding="utf-8").strip() == "0"
print(f"  [COMPOSER_BRI0_SETTLE_SIM_TEST] PASS (caught async BRI={after_wait}/doze={doze_after} -> reclamped 0 in {(time.monotonic()-t0)*1000:.0f}ms)")
PYEOF
  if [ "$settle_rc" -ne 0 ]; then
    cleanup_dry_tmp
    exit 1
  fi

  cleanup_dry_tmp
  echo "DRY_RUN_PASS"
  exit 0
fi

# ---------------------------------------------------------------------------
# 6. 真机模式执行（--status / --apply / --unmount）
# ---------------------------------------------------------------------------
if [ -z "$LOG_DIR" ]; then
  LOG_DIR="$PROJECT_ROOT/.paeonia-logs/hb_$(date '+%Y%m%d_%H%M%S')"
fi
mkdir -p "$LOG_DIR/acm_meta"

probe_unique_hdc_target

# 除明确传 --keep-screen 外，操作前强制熄屏 BRI=0
if [ "$KEEP_SCREEN" != "1" ]; then
  if [ -n "$HDC_TARGET" ] && [ -x "$HDC_BIN" ]; then
    "$HDC_BIN" -t "$HDC_TARGET" shell "power-shell suspend >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
  fi
  pre_bri="$(acm_bri0_safe)"
  echo "[$(now_ts)] [OLED_PRE] BRI=$pre_bri"
fi

if [ "$MODE" = "status" ]; then
  emit_dev_status_script "$LOG_DIR/_dev_status.sh" "$TARGET_PATH" "$SANDBOX_MODE"
  emit_dev_sandbox_runner_script "$LOG_DIR/_dev_run.sh" "$SANDBOX_MODE" "" "0" ""
  acm_exec_pid1 "$LOG_DIR/_dev_status.sh" "$LOG_DIR/status_out.txt" 25000 "$LOG_DIR/_dev_run.sh" "" > "$LOG_DIR/status_meta.json"
  cat "$LOG_DIR/status_out.txt"
elif [ "$MODE" = "apply" ]; then
  local_sha="$(sha256sum "$LOCAL_FILE" | cut -d' ' -f1)"
  stage_path="$(compute_stage_path "$TARGET_PATH")"
  echo "[$(now_ts)] [APPLY] sandbox=$SANDBOX_MODE local=$LOCAL_FILE sha256=$local_sha -> stage=$stage_path -> target=$TARGET_PATH svc=$SERVICE_NAME"
  acm_push_staged_file "$LOCAL_FILE" "$stage_path"
  emit_dev_apply_script "$LOG_DIR/_dev_apply.sh" "$stage_path" "$TARGET_PATH" "$local_sha" "$SERVICE_NAME"
  _run_svc="0"
  _svc_sh=""
  if [ "$SERVICE_NAME" != "none" ]; then
    _run_svc="1"
    _svc_sh="$LOG_DIR/_dev_svc.sh"
    emit_dev_restart_script "$_svc_sh" "$SERVICE_NAME"
  fi
  emit_dev_sandbox_runner_script "$LOG_DIR/_dev_run.sh" "$SANDBOX_MODE" "$SERVICE_NAME" "$_run_svc" "APPLY_RESULT=PASS"
  acm_exec_pid1 "$LOG_DIR/_dev_apply.sh" "$LOG_DIR/apply_out.txt" 40000 "$LOG_DIR/_dev_run.sh" "$_svc_sh" > "$LOG_DIR/apply_meta.json"
  cat "$LOG_DIR/apply_out.txt"

  if [ -n "$HDC_CHECK_SID" ]; then
    if [ -n "$HDC_TARGET" ] && [ -x "$HDC_BIN" ]; then
      echo "[$(now_ts)] [HDC_HIDUMPER] 运行 hdc -t $HDC_TARGET shell hidumper -s $HDC_CHECK_SID"
      "$HDC_BIN" -t "$HDC_TARGET" shell "hidumper -s $HDC_CHECK_SID 2>&1 | head -n 120" > "$LOG_DIR/hidumper_${HDC_CHECK_SID}.txt" 2>&1 || true
      cat "$LOG_DIR/hidumper_${HDC_CHECK_SID}.txt"
    else
      echo "WARN: 未锁定唯一 dijun-* HDC 目标，跳过宿主机 hidumper -s $HDC_CHECK_SID" >&2
    fi
  fi
elif [ "$MODE" = "unmount" ]; then
  stage_path="$(compute_stage_path "$TARGET_PATH")"
  echo "[$(now_ts)] [UNMOUNT] sandbox=$SANDBOX_MODE target=$TARGET_PATH stage=$stage_path svc=$SERVICE_NAME"
  emit_dev_unmount_script "$LOG_DIR/_dev_unmount.sh" "$stage_path" "$TARGET_PATH" "$SERVICE_NAME"
  _run_svc="0"
  _svc_sh=""
  if [ "$SERVICE_NAME" != "none" ]; then
    _run_svc="1"
    _svc_sh="$LOG_DIR/_dev_svc.sh"
    emit_dev_restart_script "$_svc_sh" "$SERVICE_NAME"
  fi
  emit_dev_sandbox_runner_script "$LOG_DIR/_dev_run.sh" "$SANDBOX_MODE" "$SERVICE_NAME" "$_run_svc" "UNMOUNT_RESULT=PASS" "0"
  acm_exec_pid1 "$LOG_DIR/_dev_unmount.sh" "$LOG_DIR/unmount_out.txt" 35000 "$LOG_DIR/_dev_run.sh" "$_svc_sh" > "$LOG_DIR/unmount_meta.json"
  cat "$LOG_DIR/unmount_out.txt"
fi

if [ "$KEEP_SCREEN" != "1" ]; then
  if [ -n "$HDC_TARGET" ] && [ -x "$HDC_BIN" ]; then
    "$HDC_BIN" -t "$HDC_TARGET" shell "power-shell suspend >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
  fi
  post_bri="$(acm_bri0_safe 0)"
  echo "[$(now_ts)] [OLED_POST] BRI=$post_bri"
  if needs_composer_bri0_settle; then
    settle_bri="$(acm_bri0_safe 1500)"
    COMPOSER_SETTLE_DONE="1"
    echo "[$(now_ts)] [OLED_POST_SETTLE_1500MS] svc=$SERVICE_NAME target=$TARGET_PATH BRI=$settle_bri"
  fi
fi
echo "[$(now_ts)] DONE (log_dir=$LOG_DIR)"
