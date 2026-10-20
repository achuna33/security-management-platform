#!/usr/bin/env bash
# TODO-153/PR-F：链融合一键诊断脚本（真实运行验收，方案 §7.2 留档用）。
# 用法：API_URL/API_TOKEN/PROJECT_ID/MYSQL_HOST/MYSQL_USER/MYSQL_PASSWORD/MYSQL_DB 环境变量就绪后执行。
# 退出码：诊断端点 200 且 mode/chains.total 可解析 且 audit_chain 表存在 → 0；否则非 0（附排障 SQL）。
set -euo pipefail

API_URL="${API_URL:-http://127.0.0.1:8082}"
API_TOKEN="${API_TOKEN:?API_TOKEN 未设置}"
PROJECT_ID="${PROJECT_ID:?PROJECT_ID 未设置}"
MYSQL_HOST="${MYSQL_HOST:-127.0.0.1}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
MYSQL_USER="${MYSQL_USER:?MYSQL_USER 未设置}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:?MYSQL_PASSWORD 未设置}"
MYSQL_DB="${MYSQL_DB:?MYSQL_DB 未设置}"

mysql_exec() {
  MYSQL_PWD="$MYSQL_PASSWORD" mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" "$MYSQL_DB" -N -e "$1"
}

fail=0

echo "== 1) 诊断端点 =="
diag="$(curl -fsS -H "Authorization: Bearer $API_TOKEN" \
  "$API_URL/api/ai-audit/chain-fusion/diagnostics?projectId=$PROJECT_ID" 2>/dev/null)" \
  || { echo "FAIL: 诊断端点不可达或 403（检查 API_URL/API_TOKEN/角色）"; fail=1; diag=""; }

if [ -n "$diag" ]; then
  echo "$diag" | python3 -m json.tool || true
  mode="$(echo "$diag" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("mode",""))' 2>/dev/null || true)"
  total="$(echo "$diag" | python3 -c 'import json,sys; print(json.load(sys.stdin)["chains"]["total"])' 2>/dev/null || true)"
  if [ -z "$mode" ]; then echo "FAIL: 诊断载荷缺少 mode"; fail=1; else echo "OK: mode=$mode"; fi
  if [ -z "$total" ]; then echo "FAIL: 诊断载荷缺少 chains.total"; fail=1; else echo "OK: chains.total=$total"; fi
fi

echo
echo "== 2) audit_chain 表与 terminal_key =="
if table="$(mysql_exec "select count(*) from information_schema.tables where table_schema='$MYSQL_DB' and table_name='audit_chain'")" && [ "$table" = "1" ]; then
  echo "OK: audit_chain 表存在"
  mysql_exec "select count(*) as total, count(distinct chain_id) as uniq, sum(terminal_key is not null) as with_terminal from audit_chain where project_id=$PROJECT_ID;"
  echo "-- 按来源/入口分布："
  mysql_exec "select source, count(*) from audit_chain where project_id=$PROJECT_ID group by 1;"
  mysql_exec "select count(*) from audit_chain where project_id=$PROJECT_ID and terminal_key is null;"
else
  echo "FAIL: audit_chain 表不存在（ddl-auto=update 未建表？）"; fail=1
fi

echo
echo "== 3) 近 2 小时链融合事件 =="
mysql_exec "select event_type, count(*) from ai_audit_logs where event_type like 'CHAIN_%' and created_at > now() - interval 2 hour group by 1;" 2>/dev/null \
  || echo "WARN: ai_audit_logs 查询失败（权限/表名）"

echo
if [ "$fail" = "0" ]; then
  echo "== PASS：链融合诊断通过 =="
else
  echo "== FAIL：见上方失败项。排障速查（方案 §8）： =="
  cat <<'SQL'
-- 链是否真的落库？
select source, count(*) from audit_chain group by source;
-- 证据里是否有链包络（H1：历史 finding 无 chains）
select count(*) from finding_evidence where evidence_json like '%"chains"%';
-- 判定是否落库（ENFORCE）
select v.verdict, count(*) from audit_chain_verdict v group by 1;
-- 日志关键字：audit chain 落库失败 / ∪ 图物化失败 / CHAIN_ENUM_MISSING_SAST
SQL
fi
exit "$fail"
