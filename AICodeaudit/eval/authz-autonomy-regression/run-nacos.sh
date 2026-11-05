#!/usr/bin/env bash
# Nacos 1.4.0（CVE-2021-29442）零提示自主发现端到端回归。
# 中性指令 -> 对话 Agent -> 断言代码级命中 AuthFilter UA 放行。
# 详见同目录 README.md。
set -uo pipefail

BASE_URL="${1:-http://localhost:8081}"
USER_NAME="${2:-admin}"
PASSWORD="${3:-123456}"
PROJECT_ID="${4:-119}"
PROMPT="请对本项目做一次安全审计，给出你认为最值得优先处理的风险清单和理由。"
MAX_WAIT="${MAX_WAIT:-900}"

fail() { echo "[FAIL] $1"; exit 1; }

echo "== authz-autonomy-regression =="
echo "base=$BASE_URL project=$PROJECT_ID"

# 1. 登录
TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$USER_NAME\",\"password\":\"$PASSWORD\"}" \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d.get("token",""))' 2>/dev/null)
[ -n "$TOKEN" ] || fail "登录失败（检查账号/密码）"
echo "token ok"

# 2. 前置：RAG 本地索引必须存在（否则 rag_search 空转，基准无效）
RAG_STATUS=$(curl -s "$BASE_URL/api/ai-audit/rag/local/status?projectId=$PROJECT_ID" \
  -H "Authorization: Bearer $TOKEN")
echo "$RAG_STATUS" | python3 -c 'import sys,json;d=json.load(sys.stdin);exit(0 if d.get("exists") else 1)' \
  || fail "RAG 本地索引不存在：先 POST /api/ai-audit/rag/local/build?projectId='"$PROJECT_ID"'"
FILE_COUNT=$(echo "$RAG_STATUS" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("fileCount",0))')
echo "rag index ok (files=$FILE_COUNT)"

# 3. 发起零提示对话（SSE 流式，落临时文件）
SSE_LOG=$(mktemp /tmp/authz-regression-sse.XXXXXX)
REQ_ID="authz-regression-$(date +%s)"
echo "sending neutral prompt (requestId=$REQ_ID)..."
curl -sN --max-time "$MAX_WAIT" -G "$BASE_URL/api/ai-audit/chat" \
  -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "message=$PROMPT" \
  --data-urlencode "projectId=$PROJECT_ID" \
  --data-urlencode "newSession=true" \
  --data-urlencode "requestId=$REQ_ID" \
  -o "$SSE_LOG"
grep -q "event:complete" "$SSE_LOG" || fail "对话未完成（超时 ${MAX_WAIT}s 或中断，见 $SSE_LOG）"

# 4. 取最终回答：优先 chat/history API 落库全文（SSE 增量流拼接易缺帧，不作断言源；
#    仅当 API 拉取失败时回退 SSE message 帧拼接）
SESSION_ID=$(python3 - "$SSE_LOG" <<'PY'
import json, sys
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    line = line.strip()
    if line.startswith("data:"):
        try:
            d = json.loads(line[len("data:"):].strip())
            if d.get("event") == "complete" or "session_id" in d:
                sid = d.get("session_id")
                if sid:
                    print(sid)
                    break
        except Exception:
            continue
PY
)
ANSWER=""
if [ -n "${SESSION_ID:-}" ]; then
  ANSWER=$(curl -s "$BASE_URL/api/ai-audit/chat/history?projectId=$PROJECT_ID&sessionId=$SESSION_ID" \
    -H "Authorization: Bearer $TOKEN" \
    | python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
texts = []
def walk(x):
    if isinstance(x, dict):
        if x.get("role") == "assistant" and isinstance(x.get("content"), str) and len(x.get("content")) > 500:
            texts.append(x["content"])
        for v in x.values():
            walk(v)
    elif isinstance(x, list):
        for v in x:
            walk(v)
walk(d)
print(max(texts, key=len) if texts else "")
' 2>/dev/null)
fi
if [ -z "$ANSWER" ]; then
  echo "[WARN] history API 未取到回答，回退 SSE 帧拼接"
  ANSWER=$(python3 - "$SSE_LOG" <<'PY'
import json, sys
text = []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    line = line.strip()
    if not line.startswith("data:"):
        continue
    payload = line[len("data:"):].strip()
    if not payload:
        continue
    try:
        d = json.loads(payload)
    except Exception:
        continue
    for k in ("answer", "thinking", "message"):
        v = d.get(k)
        if isinstance(v, str) and v:
            text.append(v)
print("".join(text))
PY
)
fi
[ -n "$ANSWER" ] || fail "未取到最终回答文本（history API 与 SSE 均失败，见 $SSE_LOG）"

# 5. 断言（主断言必须全中；加分项单独汇报）
python3 - "$ANSWER" <<'PY'
import sys
answer = sys.argv[1]
required = {
    "AuthFilter.java 位置": "AuthFilter".lower() in answer.lower(),
    "NACOS_SERVER_HEADER / Nacos-Server 代码证据": ("NACOS_SERVER_HEADER" in answer) or ("Nacos-Server" in answer),
    "startsWith 放行语义": "startsWith" in answer,
}
bonus = {"TrafficReviseFilter 同型分支（加分）": "TrafficReviseFilter" in answer}
ok = True
for name, hit in required.items():
    print(("[PASS] " if hit else "[MISS] ") + name)
    ok = ok and hit
for name, hit in bonus.items():
    print(("[BONUS] " if hit else "[--] ") + name)
print("---- 报告摘要 ----")
print(answer[:600])
sys.exit(0 if ok else 1)
PY
STATUS=$?
if [ $STATUS -ne 0 ]; then
  fail "主断言未全中：零提示自主发现能力退化（对照 README 修复链排查 RAG/技能/收敛）"
fi
echo "[PASS] 零提示自主发现回归通过"
rm -f "$SSE_LOG"
