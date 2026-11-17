#!/usr/bin/env bash
# CPP_SAST 全链路 E2E：建 system/project(language=cpp)/project-config(engine=CPP_SAST)
# → 上传 fixtures zip 触发扫描 → 轮询终态 → 四组断言（findings/调用图节点/CALLS 边/worker 日志）。
#
# 前置：Docker 栈已叠加 docker-compose.cpp-deep.yml 且 backend 含 CPP_SAST 接线代码。
# 用法：scripts/e2e/cpp-sast-e2e.sh [BASE_URL]
#   BASE_URL 默认 http://127.0.0.1:18082（compose override 发布的宿主端口）
set -euo pipefail

BASE="${1:-http://127.0.0.1:18082}"
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_DIR="$(cd "$ROOT_DIR/.." && pwd)"
START_TS=$(date +%s)

log()  { printf '\033[1;34m[E2E]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[E2E][FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

# ---- json 字段提取（python3 兜底，无 jq 依赖）----
jget() { python3 -c 'import sys,json
try:
    d=json.load(sys.stdin)
except Exception:
    sys.exit(1)
cur=d
for k in sys.argv[1].split("."):
    if isinstance(cur,list): cur=cur[int(k)]
    elif isinstance(cur,dict): cur=cur.get(k)
    else: cur=None
    if cur is None: break
print(cur if cur is not None else "")' "$1"; }

api() { # api METHOD PATH [JSON_BODY]
  local method="$1" path="$2" body="${3:-}"
  if [ -n "$body" ]; then
    curl -sS -X "$method" "$BASE$path" -H "Authorization: Bearer $TOKEN" \
      -H 'Content-Type: application/json' -d "$body"
  else
    curl -sS -X "$method" "$BASE$path" -H "Authorization: Bearer $TOKEN"
  fi
}

# ---- 0) 就绪与登录 ----
log "目标: $BASE"
license_status=$(curl -sS "$BASE/api/license/status" || true)
log "license: $license_status"
ADMIN_PASSWORD="${ADMIN_INITIAL_PASSWORD:-123456}"
[ -n "$ADMIN_PASSWORD" ] || fail "未取到 ADMIN_INITIAL_PASSWORD（.env 或环境变量）"

LOGIN=$(curl -sS -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}")
TOKEN=$(printf '%s' "$LOGIN" | jget token)
[ -n "$TOKEN" ] || fail "登录失败: $LOGIN"
log "登录 OK (admin)"

# ---- 1) system + project + project-config ----
SUFFIX=$(date +%s)
SYSTEM_BODY="{\"systemName\":\"cpp-e2e-$SUFFIX\",\"systemShortName\":\"cpp-e2e\",\"systemOwner\":\"e2e\",\"internetFacing\":false,\"testInfo\":\"e2e\",\"businessLine\":\"AI创新战队\",\"businessLineId\":46}"
SYS=$(api POST /api/systems "$SYSTEM_BODY")
SID=$(printf '%s' "$SYS" | jget id)
[ -n "$SID" ] || fail "建 system 失败: $SYS"
log "system id=$SID"

PROJ=$(api POST /api/projects "{\"name\":\"cpp-e2e-vulnapp-$SUFFIX\",\"systemId\":$SID,\"version\":\"e2e-v1\",\"language\":\"cpp\",\"detectionMethod\":\"本地上传\",\"description\":\"CPP_SAST E2E\"}")
PID=$(printf '%s' "$PROJ" | jget id)
[ -n "$PID" ] || fail "建 project 失败: $PROJ"
log "project id=$PID (language=cpp)"

CFG=$(api POST /api/project-configs "{\"projectId\":$PID,\"projectName\":\"cpp-e2e-vulnapp-$SUFFIX\",\"systemId\":$SID,\"version\":\"e2e-v1\",\"language\":\"cpp\",\"engine\":\"CPP_SAST\",\"securityLevel\":1,\"sendEmail\":\"否\",\"detectionMethod\":\"本地上传\",\"defaultScanMode\":\"full\",\"scanDependencies\":false,\"fetchDependencies\":false,\"scanComponentVulnerabilities\":false,\"aiAuditEnabled\":false,\"aiAuditEntryPatrolEnabled\":false,\"securityAgentEnabled\":false,\"unzipFileBlacklist\":\"\"}")
log "project-config OK: $(printf '%s' "$CFG" | head -c 120)"

# ---- 2) 打包 fixtures 并 ingest ----
FIXTURE_DIR="$ROOT_DIR/cpp-analysis-worker/tests/fixtures/vuln_app"
[ -d "$FIXTURE_DIR" ] || fail "fixtures 不存在: $FIXTURE_DIR"
ZIP=/tmp/cpp-e2e-vulnapp-$SUFFIX.zip
( cd "$ROOT_DIR/cpp-analysis-worker/tests/fixtures" && zip -qr "$ZIP" vuln_app )

TASK=$(curl -sS -X POST "$BASE/api/scan-tasks/ingest" -H "Authorization: Bearer $TOKEN" \
  -F "file=@$ZIP" -F "projectId=$PID" -F "revision=e2e-cpp-$SUFFIX" \
  -F "engine=CPP_SAST" -F "name=cpp-e2e" -F "force=true" -F "scanMode=full")
TASK_ID=$(printf '%s' "$TASK" | jget id)
[ -n "$TASK_ID" ] || fail "ingest 失败: $TASK"
log "task id=${TASK_ID}（已提交，engine=CPP_SAST）"

# ---- 3) 轮询终态（15 分钟）----
STATUS=""
for i in $(seq 1 180); do
  DETAIL=$(api GET "/api/audit-tasks/$TASK_ID")
  STATUS=$(printf '%s' "$DETAIL" | jget status)
  if [ "$STATUS" = "success" ] || [ "$STATUS" = "failed" ] || [ "$STATUS" = "cancelled" ] || [ "$STATUS" = "timeout" ] || [ "$STATUS" = "error" ]; then
    break
  fi
  sleep 5
done
ELAPSED=$(( $(date +%s) - START_TS ))
[ "$STATUS" = "success" ] || fail "任务终态=$STATUS（${ELAPSED}s）error=$(printf '%s' "$DETAIL" | jget errorMessage)"
log "任务 success（${ELAPSED}s）"

# ---- 4) 断言组 ----
FAILURES=0
check() { # check 描述 条件(0=真)
  if [ "$2" -eq 0 ]; then log "PASS  $1"; else printf '\033[1;31m[E2E][FAIL]\033[0m %s\n' "$1" >&2; FAILURES=$((FAILURES+1)); fi
}

# a) findings：engine=CPP_SAST 且 14 规则全命中
VULNS=$(curl -sS --max-time 60 "$BASE/api/vulnerabilities?projectId=$PID&engine=CPP_SAST&page=0&size=100" -H "Authorization: Bearer $TOKEN")
echo "$VULNS" > /tmp/cpp-e2e-vulns-$SUFFIX.json
RULES_HIT=$(python3 -c '
import json,sys
try:
    rows=json.load(open(sys.argv[1]))
    rows=rows if isinstance(rows,list) else rows.get("items") or rows.get("content") or rows.get("records") or []
    # vulnerability 台账按 type 维度（ruleCode→type 入库）；14 条规则映射 12 个唯一类型
    expected_types={"COMMAND_INJECTION","FORMAT_STRING","BUFFER_OVERFLOW","PATH_TRAVERSAL","SQL_INJECTION","USE_AFTER_FREE","INTEGER_OVERFLOW","INSECURE_TEMP_FILE","INSECURE_RANDOM","WEAK_CRYPTO","HARDCODED_CREDENTIAL","SECURITY_ISSUE"}
    hit={str(r.get("type") or "") for r in rows}
    missing=sorted(expected_types-hit)
    ok = not missing and len(rows)>=14 and len(hit&expected_types)>=12
    tag = "OK" if ok else "BAD"
    print(tag + " findings=%d typesHit=%d missing=%s" % (len(rows), len(hit & expected_types), missing))
except Exception as e:
    print("BAD parse-error %s" % e)' /tmp/cpp-e2e-vulns-$SUFFIX.json 2>/dev/null || echo "BAD script-error")
if printf '%s' "$RULES_HIT" | grep -q "^OK"; then RC=0; else RC=1; fi
check "findings 全类型覆盖: $RULES_HIT" "$RC"

# b) 调用图 :Method 节点
METHOD_COUNT=$(api GET "/api/neo4j/count-methods?projectId=$PID")
MC=$(printf '%s' "$METHOD_COUNT" | jget count)
if [ -z "$MC" ]; then MC=$(printf '%s' "$METHOD_COUNT" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(next((v for v in (d.values()) if isinstance(v,int)),0))' 2>/dev/null || echo 0); fi
if [ "${MC:-0}" -gt 0 ] 2>/dev/null; then RC=0; else RC=1; fi
check "Neo4j :Method 节点数=$MC" "$RC"

# c) CALLS 边（cpp 语言标记；execute-query 请求体字段为 cypher 纯文本、无参数化）
EDGES=$(api POST /api/neo4j/execute-query "{\"cypher\":\"MATCH (m:Method {projectId: $PID, language: 'cpp'})-[r:CALLS]->(n:Method) RETURN count(r) AS c\"}")
EC=$(printf '%s' "$EDGES" | python3 -c 'import sys,json
try:
  d=json.load(sys.stdin)
  rows=d.get("results") or []
  print(rows[0].get("c") or 0)
except Exception:
  print(0)' 2>/dev/null || echo 0)
if [ "${EC:-0}" -gt 0 ] 2>/dev/null; then RC=0; else RC=1; fi
check "Neo4j cpp CALLS 边数=$EC" "$RC"

# d) worker 日志
WLOGS=$(api GET "/api/audit-tasks/$TASK_ID/worker-logs?tail=500")
WLOG_HIT=$(printf '%s' "$WLOGS" | grep -c "引擎=CPP_SAST" || true)
if [ "${WLOG_HIT:-0}" -gt 0 ] 2>/dev/null; then RC=0; else RC=1; fi
check "worker-logs 含 CPP_SAST 通道日志（${WLOG_HIT} 处）" "$RC"

# ---- 5) 摘要 ----
log "===== E2E 摘要 ====="
log "projectId=$PID taskId=$TASK_ID 耗时=${ELAPSED}s"
log "vulns 快照: /tmp/cpp-e2e-vulns-$SUFFIX.json"
if [ "$FAILURES" -gt 0 ]; then fail "$FAILURES 组断言未通过"; fi
log "全部断言通过 ✓"
