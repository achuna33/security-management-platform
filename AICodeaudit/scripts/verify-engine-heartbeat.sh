#!/usr/bin/env bash
# 扫描引擎存活监控发布门禁（心跳方案 T13）。
#
# 全流程断言（对齐《扫描引擎存活监控落地方案.md》§2.3 验收清单）：
#   1. 无 token / 错 token 心跳 → 401
#   2. 非法 body（正确 token）→ 400
#   3. 6 类引擎全部出现在注册表且 ONLINE（60s 内注册，心跳年龄 < 60s）
#   4. SIGKILL php-analysis-worker（无末次心跳）→ ≤ 预算时间内 OFFLINE / HEARTBEAT_TIMEOUT
#   5. 重启 php → ≤ 45s 回到 ONLINE
#   6. SIGTERM java-analysis-worker（@PreDestroy 末次心跳）→ 立即 OFFLINE / GRACEFUL_SHUTDOWN
#   7. 重启 java → ≤ 45s 回到 ONLINE
#
# 前置条件：
#   - docker + docker compose 可用；镜像已构建/安装（脚本默认只 up -d 不 build）
#   - python3 可用（JSON 断言）
#   - ENGINE_HEARTBEAT_TOKEN 已在环境或 .env 中配置（安装脚本会生成）
#   - JWT_TOKEN 或 ADMIN_USERNAME/ADMIN_PASSWORD（默认 admin + ADMIN_PASSWORD）
#
# 用法：
#   ./scripts/verify-engine-heartbeat.sh                     # 自动拉起栈（若未运行）并全量验收
#   SKIP_UP=1 ./scripts/verify-engine-heartbeat.sh           # 假设栈已运行，只做验收
#   OFFLINE_BUDGET_SECONDS=120 ./scripts/verify-engine-heartbeat.sh   # 放宽离线判定预算（慢机）
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

info()  { printf '[verify-engine-heartbeat] %s\n' "$*"; }
fail()  { printf '[verify-engine-heartbeat] FAIL: %s\n' "$*" >&2; exit 1; }

# ── 配置 ──────────────────────────────────────────────────────────────
BACKEND_URL="${BACKEND_URL:-http://127.0.0.1:8082}"
OFFLINE_BUDGET_SECONDS="${OFFLINE_BUDGET_SECONDS:-90}"   # 阈值45s + sweep30s + 余量
ONLINE_BUDGET_SECONDS="${ONLINE_BUDGET_SECONDS:-45}"
GRACEFUL_BUDGET_SECONDS="${GRACEFUL_BUDGET_SECONDS:-30}"
STACK_BOOT_BUDGET_SECONDS="${STACK_BOOT_BUDGET_SECONDS:-180}"
ENGINE_CODES="JAVA_DEEP AI_MEM GO_DEEP PHP_SAST NODE_SAST CSHARP_SAST"
COMPOSE_FILES="${COMPOSE_FILES:-docker-compose.yml docker-compose.php-deep.yml docker-compose.node-deep.yml docker-compose.csharp-deep.yml}"

command -v docker  >/dev/null 2>&1 || fail "docker 不可用"
command -v python3 >/dev/null 2>&1 || fail "python3 不可用（JSON 断言需要）"

if docker compose version >/dev/null 2>&1; then
  DC="docker compose"
else
  command -v docker-compose >/dev/null 2>&1 || fail "docker compose 不可用"
  DC="docker-compose"
fi

# ── token：环境变量优先，其次 .env ───────────────────────────────────
HEARTBEAT_TOKEN="${ENGINE_HEARTBEAT_TOKEN:-}"
if [ -z "$HEARTBEAT_TOKEN" ] && [ -f .env ]; then
  HEARTBEAT_TOKEN="$(grep -E '^ENGINE_HEARTBEAT_TOKEN=' .env | tail -1 | cut -d= -f2- | tr -d '"' | tr -d "'")"
fi
[ -n "$HEARTBEAT_TOKEN" ] || fail "ENGINE_HEARTBEAT_TOKEN 未配置（环境变量或 .env）"

compose_cmd() { $DC $(for f in $COMPOSE_FILES; do printf -- "-f %s " "$f"; done) "$@"; }
for f in $COMPOSE_FILES; do [ -f "$f" ] || fail "compose 文件不存在: $f"; done

# ── 后端可达性 / 栈拉起 ──────────────────────────────────────────────
backend_responding() {
  code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 \
    "$BACKEND_URL/api/system-monitor/engines" 2>/dev/null || true)"
  [ "$code" != "000" ] && [ -n "$code" ]
}

if [ "${SKIP_UP:-0}" != "1" ]; then
  if backend_responding; then
    info "backend 已在运行，跳过栈拉起"
  else
    info "拉起 compose 栈（不 build）：$COMPOSE_FILES"
    compose_cmd up -d
    waited=0
    until backend_responding; do
      [ "$waited" -ge "$STACK_BOOT_BUDGET_SECONDS" ] && fail "backend 在 ${STACK_BOOT_BUDGET_SECONDS}s 内未就绪"
      sleep 5; waited=$((waited + 5))
      info "等待 backend 就绪 … ${waited}s"
    done
  fi
else
  backend_responding || fail "SKIP_UP=1 但 backend 不可达（$BACKEND_URL）"
fi

# ── JWT ──────────────────────────────────────────────────────────────
JWT="${JWT_TOKEN:-}"
if [ -z "$JWT" ]; then
  ADMIN_USERNAME="${ADMIN_USERNAME:-admin}"
  ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"
  [ -n "$ADMIN_PASSWORD" ] || fail "需要 JWT_TOKEN 或 ADMIN_PASSWORD（配合 ADMIN_USERNAME，默认 admin）"
  login_code="$(curl -sS -o /tmp/hb-login.json -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"$ADMIN_USERNAME\",\"password\":\"$ADMIN_PASSWORD\"}" \
    "$BACKEND_URL/api/auth/login")"
  [ "$login_code" = "200" ] || fail "登录失败（$login_code）：$(cat /tmp/hb-login.json)"
  JWT="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["token"])' /tmp/hb-login.json)"
fi

engines_json() {
  curl -sS --max-time 10 -H "Authorization: Bearer $JWT" "$BACKEND_URL/api/system-monitor/engines"
}

# instance_state <engineCode> → 打印 "ONLINE:" / "OFFLINE:<reason>" / "MISSING" / "PARSE_ERROR"
instance_state() {
  engines_json | python3 -c '
import json, sys
code = sys.argv[1]
try:
    d = json.load(sys.stdin)
except Exception:
    print("PARSE_ERROR"); return
for g in d.get("groups", []):
    if g.get("engineCode") == code:
        insts = g.get("instances", [])
        if insts:
            i = insts[0]
            print("%s:%s" % (i.get("status", "?"), i.get("offlineReason") or ""))
            return
print("MISSING")
' "$1"
}

wait_state() { # <engineCode> <期望status[:期望reason]> <预算秒> <描述>
  code="$1"; want="$2"; budget="$3"; desc="$4"
  waited=0
  while :; do
    state="$(instance_state "$code")"
    want_status="${want%%:*}"; want_reason="${want#*:}"
    got_status="${state%%:*}"; got_reason="${state#*:}"
    if [ "$got_status" = "$want_status" ]; then
      if [ "$want_reason" = "$want_status" ] || [ "$want_reason" = "$got_reason" ]; then
        info "PASS [$desc] $code → $state（等待 ${waited}s）"
        return 0
      fi
    fi
    if [ "$waited" -ge "$budget" ]; then
      fail "[$desc] $code 期望 $want，${budget}s 后仍为 $state"
    fi
    sleep 5; waited=$((waited + 5))
  done
}

# ── Test A：心跳端点鉴权（401 / 400） ────────────────────────────────
hb_post() { # <token-or-empty> <body> → http_code
  tok="$1"; body="$2"
  if [ -n "$tok" ]; then
    curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
      -H 'Content-Type: application/json' -H "X-Heartbeat-Token: $tok" \
      -d "$body" "$BACKEND_URL/internal/engine-heartbeat"
  else
    curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
      -H 'Content-Type: application/json' \
      -d "$body" "$BACKEND_URL/internal/engine-heartbeat"
  fi
}
HB_BODY='{"engineCode":"JAVA_DEEP","instanceKey":"verify-script:1","bootId":"b","hostname":"verify","port":1}'

code="$(hb_post '' "$HB_BODY")"
[ "$code" = "401" ] || fail "无 token 期望 401，得到 $code"
code="$(hb_post 'wrong-token' "$HB_BODY")"
[ "$code" = "401" ] || fail "错 token 期望 401，得到 $code"
code="$(hb_post "$HEARTBEAT_TOKEN" 'not-json')"
[ "$code" = "400" ] || fail "非法 body 期望 400，得到 $code"
info "PASS [鉴权] 无token=401 错token=401 非法body=400"

# ── Test B：6 引擎全部在线 ───────────────────────────────────────────
info "等待 6 类引擎注册并在线（预算 ${ONLINE_BUDGET_SECONDS}s）…"
for c in $ENGINE_CODES; do
  wait_state "$c" "ONLINE" "$ONLINE_BUDGET_SECONDS" "初始在线"
done
summary="$(engines_json | python3 -c 'import json,sys;d=json.load(sys.stdin);s=d["summary"];print("total=%s online=%s offline=%s"%(s["total"],s["online"],s["offline"]))')"
info "注册表汇总：$summary"

# ── Test C：SIGKILL php → HEARTBEAT_TIMEOUT 离线 ─────────────────────
info "Test C：docker kill php-analysis-worker（模拟失联，无末次心跳）"
compose_cmd kill -s KILL php-analysis-worker
wait_state "PHP_SAST" "OFFLINE:HEARTBEAT_TIMEOUT" "$OFFLINE_BUDGET_SECONDS" "失联判定"

# ── Test D：重启 php → 恢复在线 ──────────────────────────────────────
info "Test D：重启 php-analysis-worker"
compose_cmd start php-analysis-worker
wait_state "PHP_SAST" "ONLINE" "$ONLINE_BUDGET_SECONDS" "恢复在线"

# ── Test E：SIGTERM java → GRACEFUL_SHUTDOWN 立即离线 ─────────────────
info "Test E：docker stop java-analysis-worker（SIGTERM → @PreDestroy 末次心跳 shuttingDown=true）"
compose_cmd stop java-analysis-worker
wait_state "JAVA_DEEP" "OFFLINE:GRACEFUL_SHUTDOWN" "$GRACEFUL_BUDGET_SECONDS" "优雅停机"

# ── Test F：重启 java → 恢复在线 ─────────────────────────────────────
info "Test F：重启 java-analysis-worker"
compose_cmd start java-analysis-worker
wait_state "JAVA_DEEP" "ONLINE" "$ONLINE_BUDGET_SECONDS" "恢复在线"

info "ALL PASS：心跳注册 / 鉴权 / 失联判定 / 恢复 / 优雅停机 全流程验收通过"
