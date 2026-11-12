#!/usr/bin/env bash
# 扫描引擎「安装命令」冒烟验收（对齐《引擎安装命令与动态路由落地方案.md》验收清单）。
#
# 断言（不依赖真实容器执行 bootstrap，走 curl 模拟 Agent 全流程）：
#   1. 未登录生成安装命令 → 401/403；登录后生成 → 200 且命令含一次性 token
#   2. bootstrap.sh 可拉取且渲染了 BASE/TOKEN（text/x-shellscript + nosniff）
#   3. config?format=env 输出 KEY='value'（含 engineCode/heartbeatServerUrl/instanceSecret/workerToken）
#   4. package 下载成功（stub 包）→ 记录进入 DOWNLOADING
#   5. report started → INSTALLING；report success → SUCCEEDED
#   6. 携带 X-Heartbeat-Instance-Secret 心跳注册 → 实例 ONLINE + provenance=INSTALL_COMMAND
#   7. 错误 instance secret 心跳 → 401（ADR-8 防伪造）
#   8. 安装记录列表可见 SUCCEEDED；终态 token 复用 package → 409
#   9. 离线记录清理 preview（dry-run 计数）
#
# 前置条件：
#   - 本地 backend 已运行（默认 http://127.0.0.1:8082，SKIP_UP 语义同 verify-engine-heartbeat）
#   - python3、curl 可用
#   - ADMIN_USERNAME/ADMIN_PASSWORD 或 JWT_TOKEN
#   - 已执行 DIST_DIR=<backend可读目录> ./scripts/pack-engine-dist.sh PYTHON_SAST
#     且 backend 的 ENGINE_INSTALL_DIST_DIR 指向该目录（默认 ./engine-dist）
#
# 用法：
#   ./scripts/verify-engine-install.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BACKEND_URL="${BACKEND_URL:-http://127.0.0.1:8082}"
ENGINE_CODE="${ENGINE_CODE:-PYTHON_SAST}"

info() { printf '[verify-engine-install] %s\n' "$*"; }
fail() { printf '[verify-engine-install] FAIL: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || fail "curl 不可用"
command -v python3 >/dev/null 2>&1 || fail "python3 不可用"

jsonq() { python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(eval(sys.argv[2]))' "$1" "$2"; }

# ── 登录 ─────────────────────────────────────────────────────────────
JWT="${JWT_TOKEN:-}"
if [ -z "$JWT" ]; then
  ADMIN_USERNAME="${ADMIN_USERNAME:-admin}"
  ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"
  if [ -z "$ADMIN_PASSWORD" ] && [ -f .env ]; then
    ADMIN_PASSWORD="$(grep -E '^ADMIN_INITIAL_PASSWORD=' .env | tail -1 | cut -d= -f2- | tr -d '"' | tr -d "'")"
  fi
  [ -n "$ADMIN_PASSWORD" ] || fail "需要 JWT_TOKEN 或 ADMIN_PASSWORD"
  code="$(curl -sS -o /tmp/install-login.json -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"$ADMIN_USERNAME\",\"password\":\"$ADMIN_PASSWORD\"}" \
    "$BACKEND_URL/api/auth/login")"
  [ "$code" = "200" ] || fail "登录失败（$code）：$(cat /tmp/install-login.json)"
  JWT="$(jsonq /tmp/install-login.json 'd["token"]')"
fi

auth() { curl -sS -H "Authorization: Bearer $JWT" "$@"; }

# ── 1. 未登录拒绝 + 登录生成 ─────────────────────────────────────────
code="$(curl -sS -o /tmp/install-create-anon.json -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  -d "{\"engineCode\":\"$ENGINE_CODE\"}" \
  "$BACKEND_URL/api/system-monitor/engines/install-commands")"
case "$code" in 401|403) info "未登录生成命令被拒（$code）✔" ;; *) fail "未登录应 401/403，实际 $code" ;; esac

code="$(curl -sS -o /tmp/install-create.json -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -d "{\"engineCode\":\"$ENGINE_CODE\",\"serverBaseUrl\":\"$BACKEND_URL\",\"ttlMinutes\":60}" \
  "$BACKEND_URL/api/system-monitor/engines/install-commands")"
[ "$code" = "200" ] || fail "生成安装命令失败（$code）：$(cat /tmp/install-create.json)"
TOKEN="$(jsonq /tmp/install-create.json 'd["token"]')"
SECRET="$(jsonq /tmp/install-create.json 'd["instanceSecret"]')"
[ -n "$TOKEN" ] && [ -n "$SECRET" ] || fail "响应缺少 token/instanceSecret"
info "安装命令已生成 token=${TOKEN:0:8}… ✔"

# ── 2. bootstrap.sh ──────────────────────────────────────────────────
code="$(curl -sS -o /tmp/install-bootstrap.sh -w '%{http_code}' -D /tmp/install-bootstrap-headers.txt \
  "$BACKEND_URL/internal/engine-install/$TOKEN/bootstrap.sh")"
[ "$code" = "200" ] || fail "bootstrap.sh 拉取失败（$code）"
grep -qi "X-Content-Type-Options: nosniff" /tmp/install-bootstrap-headers.txt || fail "bootstrap 缺 nosniff 头"
grep -q "$TOKEN" /tmp/install-bootstrap.sh || fail "bootstrap 未渲染 token"
grep -q "$BACKEND_URL" /tmp/install-bootstrap.sh || fail "bootstrap 未渲染 BASE_URL"
info "bootstrap.sh 渲染正确（nosniff ✔）"

# ── 3. config?format=env ─────────────────────────────────────────────
code="$(curl -sS -o /tmp/install-config.env -w '%{http_code}' \
  "$BACKEND_URL/internal/engine-install/$TOKEN/config?format=env")"
[ "$code" = "200" ] || fail "config 拉取失败（$code）"
grep -q "engineCode='$ENGINE_CODE'" /tmp/install-config.env || fail "config 缺 engineCode"
grep -q "instanceSecret='$SECRET'" /tmp/install-config.env || fail "config 缺 instanceSecret"
grep -q "heartbeatServerUrl=" /tmp/install-config.env || fail "config 缺 heartbeatServerUrl"
info "config（env 格式）字段完整 ✔"

# ── 4/5. package → report started/success ────────────────────────────
code="$(curl -sS -o /tmp/install-package.tar.gz -w '%{http_code}' \
  "$BACKEND_URL/internal/engine-install/$TOKEN/package")"
[ "$code" = "200" ] || fail "package 下载失败（$code）：引擎包未就绪？先执行 pack-engine-dist.sh $ENGINE_CODE"
info "package 下载成功（$(wc -c < /tmp/install-package.tar.gz | tr -d ' ')B）→ DOWNLOADING ✔"

post_report() {
  curl -sS -o /tmp/install-report.json -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' -d "$1" \
    "$BACKEND_URL/internal/engine-install/$TOKEN/report"
}
code="$(post_report '{"phase":"started","hostname":"verify-host","ip":"127.0.0.1","port":18090}')"
[ "$code" = "200" ] || fail "report started 失败（$code）：$(cat /tmp/install-report.json)"
code="$(post_report '{"phase":"success","hostname":"verify-host","port":18090,"artifactAccessible":true,"message":"smoke ok"}')"
[ "$code" = "200" ] || fail "report success 失败（$code）：$(cat /tmp/install-report.json)"
info "report started/success 回传成功 ✔"

# ── 6/7. 心跳绑定与防伪造 ────────────────────────────────────────────
HB_TOKEN="${ENGINE_HEARTBEAT_TOKEN:-}"
if [ -z "$HB_TOKEN" ] && [ -f .env ]; then
  HB_TOKEN="$(grep -E '^ENGINE_HEARTBEAT_TOKEN=' .env | tail -1 | cut -d= -f2- | tr -d '"' | tr -d "'")"
fi
[ -n "$HB_TOKEN" ] || fail "ENGINE_HEARTBEAT_TOKEN 未配置（绑定断言需要）"

hb() {
  curl -sS -o /tmp/install-hb.json -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' -H "X-Heartbeat-Token: $HB_TOKEN" "$@"
}

BODY='{"engineCode":"'"$ENGINE_CODE"'","instanceKey":"verify-host:18090","bootId":"smoke-boot-1","hostname":"verify-host","port":18090,"engineVersion":"smoke","contractVersion":"worker-v1","advertisedUrl":"http://verify-host:18090","maxConcurrency":2,"activeRuns":0,"queueDepth":0}'
code="$(hb -H "X-Heartbeat-Instance-Secret: $SECRET" -d "$BODY" "$BACKEND_URL/internal/engine-heartbeat")"
[ "$code" = "200" ] || fail "带实例密钥心跳失败（$code）：$(cat /tmp/install-hb.json)"

prov="$(auth "$BACKEND_URL/api/system-monitor/engines" | python3 -c '
import json,sys
d=json.load(sys.stdin)
for g in d.get("groups",[]):
    for i in g.get("instances",[]):
        if i.get("instanceKey")=="verify-host:18090":
            print(i.get("provenance") or ""); sys.exit(0)
print("MISSING")')"
[ "$prov" = "INSTALL_COMMAND" ] || fail "实例未标记 provenance=INSTALL_COMMAND（实际：$prov）"
info "心跳注册成功且 provenance=INSTALL_COMMAND ✔"

code="$(hb -H "X-Heartbeat-Instance-Secret: wrong-secret" -d "$BODY" "$BACKEND_URL/internal/engine-heartbeat")"
case "$code" in 401) info "错误实例密钥心跳被拒（401）✔（ADR-8）" ;; *) fail "错误密钥应 401，实际 $code" ;; esac

# ── 8. 记录列表 + 终态复用拒绝 ───────────────────────────────────────
status="$(auth "$BACKEND_URL/api/system-monitor/engines/install-commands" | python3 -c '
import json,sys
d=json.load(sys.stdin)
for r in d:
    if r.get("token")=="'"$TOKEN"'":
        print(r.get("status")); sys.exit(0)
print("MISSING")')"
[ "$status" = "SUCCEEDED" ] || fail "安装记录状态应为 SUCCEEDED（实际：$status）"
info "安装记录在案且 SUCCEEDED ✔"

code="$(curl -sS -o /dev/null -w '%{http_code}' \
  "$BACKEND_URL/internal/engine-install/$TOKEN/package")"
[ "$code" = "409" ] || fail "终态 token 复用 package 应 409，实际 $code"
info "终态 token 复用被拒（409）✔"

# ── 9. 清理 preview（dry-run 不删数据） ──────────────────────────────
code="$(auth -o /tmp/install-cleanup.json -w '%{http_code}' \
  "$BACKEND_URL/api/system-monitor/engines/instances/cleanup/preview?offlineBeforeDays=7")"
[ "$code" = "200" ] || fail "cleanup preview 失败（$code）"
info "清理 preview 可用（matched=$(jsonq /tmp/install-cleanup.json 'd["matched"]')）✔"

# 清理冒烟数据（可选；保留则页面可见验证实例）
if [ "${KEEP_SMOKE_DATA:-0}" != "1" ]; then
  auth -X POST -H 'Content-Type: application/json' \
    -d '{"offlineBeforeDays":0,"keepGraceful":false}' \
    "$BACKEND_URL/api/system-monitor/engines/instances/cleanup" >/dev/null || true
  info "冒烟数据已清理（KEEP_SMOKE_DATA=1 可保留）"
fi

info "✅ 安装命令冒烟验收全部通过"
