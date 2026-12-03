#!/usr/bin/env bash
# AICodeaudit 扫描引擎安装引导脚本（由 Server 渲染下发；一次性 token 鉴权）。
# 用法：curl -fsSL {{BASE_URL}}/internal/engine-install/{{TOKEN}}/bootstrap.sh | bash
set -euo pipefail

BASE_URL='{{BASE_URL}}'
TOKEN='{{TOKEN}}'
INSTALL_ROOT="${AIC_ENGINE_INSTALL_ROOT:-$HOME/aic-engine}"
HEALTHZ_TIMEOUT_SECONDS="${AIC_HEALTHZ_TIMEOUT_SECONDS:-120}"

log() { echo "[aic-install] $(date '+%H:%M:%S') $*"; }

# 回传安装结果（best-effort；phase=started|success|failed）
report() {
  local phase="$1" message="$2"
  local extra="${3:-}"
  local payload
  payload=$(printf '{"phase":"%s","hostname":"%s","ip":"%s","port":%s,"artifactAccessible":%s,"message":"%s","logTail":"%s"}' \
    "$phase" "$(hostname 2>/dev/null | sed "s/\"/'/g")" "$(detect_ip)" \
    "${PORT:-0}" "${ARTIFACT_ACCESSIBLE:-false}" \
    "$(echo "$message" | tail -c 400 | sed "s/\"/'/g" | tr -d '\n\r' | head -c 400)" \
    "$(echo "$extra" | tail -c 600 | sed "s/\"/'/g" | tr -d '\n\r' | head -c 600)")
  curl -fsS -m 10 -X POST -H 'Content-Type: application/json' \
    -d "$payload" "$BASE_URL/internal/engine-install/$TOKEN/report" >/dev/null 2>&1 || true
}

detect_ip() {
  (hostname -I 2>/dev/null || hostname -i 2>/dev/null || true) | awk '{print $1}' | head -1
}

fail() {
  log "失败：$1"
  if [ -f "$LOG_FILE" ]; then
    report failed "$1" "$(tail -n 30 "$LOG_FILE" 2>/dev/null || true)"
  else
    report failed "$1"
  fi
  exit 1
}

trap 'fail "脚本异常退出（见上方日志）"' ERR

log "AICodeaudit 引擎安装开始：base=$BASE_URL"

# ── 1. 基础依赖检查 ────────────────────────────────────────────────
command -v curl >/dev/null 2>&1 || { echo '[aic-install] 缺少 curl，无法继续' >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo '[aic-install] 缺少 tar，无法继续' >&2; exit 1; }

# ── 2. 拉取安装配置（KEY='value'，eval 注入）───────────────────────
CONFIG_TEXT=$(curl -fsS -m 15 "$BASE_URL/internal/engine-install/$TOKEN/config?format=env") \
  || { echo '[aic-install] 安装命令无效或已过期（config 拉取失败）' >&2; exit 1; }
eval "$CONFIG_TEXT"
: "${engineCode:?config missing engineCode}"
: "${packageUrl:?config missing packageUrl}"
: "${port:?config missing port}"
PORT="$port"
WORKER_TOKEN="${workerToken:-}"
RUNTIME_CHECK="${runtimeCheck:-true}"
ARTIFACT_DIR="${artifactDir:-/app/uploads}"
INSTALL_DIR="$INSTALL_ROOT/$engineCode"
LOG_DIR="$INSTALL_DIR/logs"
LOG_FILE="$LOG_DIR/engine.log"
log "引擎=$engineCode($engineName) 端口=$PORT 安装目录=$INSTALL_DIR"

# ── 3. 运行时预检 ─────────────────────────────────────────────────
if ! bash -c "$RUNTIME_CHECK" >/dev/null 2>&1; then
  fail "运行时预检未通过（$runtimeLabel，检查命令：$RUNTIME_CHECK）"
fi
log "运行时预检通过（$runtimeLabel）"

# ── 4. 共享制品目录可达性（不可达仅告警：仅纳管监控，不承接扫描任务）──
if [ -d "$ARTIFACT_DIR" ]; then
  ARTIFACT_ACCESSIBLE=true
  log "共享制品目录可达：$ARTIFACT_DIR（可承接扫描任务）"
else
  ARTIFACT_ACCESSIBLE=false
  log "警告：共享制品目录不可达：$ARTIFACT_DIR —— 该实例仅纳管监控，不参与任务路由（需挂载 uploads 共享卷）"
fi

# ── 5. 下载安装包并校验 sha256 ────────────────────────────────────
PKG_FILE="/tmp/aic-engine-$engineCode-$$.tar.gz"
log "下载安装包：$packageUrl"
curl -fSL -m 600 -o "$PKG_FILE" "$packageUrl" || fail "安装包下载失败"
if [ -n "${packageSha256:-}" ]; then
  ACTUAL_SHA=""
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA=$(sha256sum "$PKG_FILE" | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA=$(shasum -a 256 "$PKG_FILE" | awk '{print $1}')
  fi
  if [ -n "$ACTUAL_SHA" ]; then
    [ "$ACTUAL_SHA" = "$packageSha256" ] || fail "安装包 sha256 校验失败：expected=$packageSha256 actual=$ACTUAL_SHA"
    log "sha256 校验通过"
  else
    log "警告：容器内无 sha256 工具，跳过校验"
  fi
fi

# ── 6. 上报 started ───────────────────────────────────────────────
report started "bootstrap downloaded package"

# ── 7. 解压安装（先停旧进程）──────────────────────────────────────
mkdir -p "$INSTALL_DIR" "$LOG_DIR"
if [ -f "$INSTALL_DIR/engine.pid" ]; then
  OLD_PID=$(cat "$INSTALL_DIR/engine.pid" 2>/dev/null || true)
  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
    log "停止旧引擎进程 pid=$OLD_PID"
    kill "$OLD_PID" 2>/dev/null || true
    sleep 2
    kill -9 "$OLD_PID" 2>/dev/null || true
  fi
fi
tar -xzf "$PKG_FILE" -C "$INSTALL_DIR" || fail "安装包解压失败"
rm -f "$PKG_FILE"

# ── 8. 写入 env.sh（心跳 + worker 鉴权 + 端口，引擎特定变量映射）────
ENV_FILE="$INSTALL_DIR/env.sh"
{
  echo "# 由 AICodeaudit 安装命令生成 $(date '+%F %T')"
  echo "export ENGINE_HEARTBEAT_SERVER_URL='${heartbeatServerUrl:-}'"
  echo "export ENGINE_HEARTBEAT_TOKEN='${heartbeatToken:-}'"
  echo "export ENGINE_HEARTBEAT_INTERVAL_SECONDS='${heartbeatIntervalSeconds:-15}'"
  echo "export ENGINE_HEARTBEAT_INSTANCE_SECRET='${instanceSecret:-}'"
  echo "export AIC_ENGINE_PORT='$PORT'"
  case "$engineCode" in
    JAVA_DEEP)
      echo "export SERVER_PORT='$PORT'"
      echo "export JAVA_ANALYSIS_WORKER_ADMIN_TOKEN='$WORKER_TOKEN'" ;;
    AI_MEM)
      echo "export SERVER_PORT='$PORT'"
      echo "export AI_AUDIT_WORKER_ADMIN_TOKEN='$WORKER_TOKEN'" ;;
    GO_DEEP)
      echo "export GO_ANALYSIS_WORKER_ADDR=':$PORT'"
      echo "export GO_ANALYSIS_WORKER_ADMIN_TOKEN='$WORKER_TOKEN'" ;;
    PHP_SAST)
      echo "export PHP_WORKER_PORT='$PORT'"
      echo "export PHP_WORKER_TOKEN='$WORKER_TOKEN'" ;;
    NODE_SAST)
      echo "export NODE_WORKER_TOKEN='$WORKER_TOKEN'" ;;
    CSHARP_SAST)
      echo "export ASPNETCORE_URLS='http://0.0.0.0:$PORT'"
      echo "export CSHARP_WORKER_URL='http://0.0.0.0:$PORT'"
      echo "export CSHARP_WORKER_TOKEN='$WORKER_TOKEN'" ;;
    PYTHON_SAST)
      echo "export PYTHON_WORKER_TOKEN='$WORKER_TOKEN'" ;;
    CPP_SAST)
      echo "export CPP_WORKER_TOKEN='$WORKER_TOKEN'" ;;
  esac
} > "$ENV_FILE"
chmod 600 "$ENV_FILE"
log "配置已写入 $ENV_FILE"

[ -f "$INSTALL_DIR/run.sh" ] || fail "安装包缺少 run.sh（打包脚本版本不匹配）"

# ── 9. 启动引擎并等待 healthz ─────────────────────────────────────
cd "$INSTALL_DIR"
nohup bash run.sh >> "$LOG_FILE" 2>&1 &
ENGINE_PID=$!
echo "$ENGINE_PID" > "$INSTALL_DIR/engine.pid"
log "引擎已启动 pid=$ENGINE_PID，等待 healthz（最长 ${HEALTHZ_TIMEOUT_SECONDS}s）"

WAITED=0
until curl -fsS -m 3 -H "X-Worker-Token: $WORKER_TOKEN" "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; do
  if ! kill -0 "$ENGINE_PID" 2>/dev/null; then
    fail "引擎进程提前退出（pid=$ENGINE_PID）"
  fi
  WAITED=$((WAITED + 2))
  [ "$WAITED" -ge "$HEALTHZ_TIMEOUT_SECONDS" ] && fail "healthz 等待超时（${HEALTHZ_TIMEOUT_SECONDS}s）"
  sleep 2
done
log "healthz 就绪：http://127.0.0.1:$PORT/healthz"

# ── 10. 上报成功 ──────────────────────────────────────────────────
report success "installed $engineCode v${packageVersion:-unknown} at $INSTALL_DIR (pid=$ENGINE_PID)" \
  "$(tail -n 20 "$LOG_FILE" 2>/dev/null || true)"
log "安装完成。日志：$LOG_FILE（心跳注册后将在 Server「扫描引擎」页上线）"
