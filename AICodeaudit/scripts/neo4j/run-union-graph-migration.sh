#!/usr/bin/env bash
# ∪ 图 v1 存量迁移执行器（S3/TODO-071）。只加不删、幂等，可重复执行。
# 用法：./run-union-graph-migration.sh [neo4j_uri] [neo4j_user] [neo4j_password]
#       缺省读取环境变量 NEO4J_URI / NEO4J_USERNAME / NEO4J_PASSWORD
#       （与 docker-compose.*.yml 中 scan-orch 的 Neo4j 连接变量同名）。
set -euo pipefail

URI="${1:-${NEO4J_URI:-bolt://localhost:7687}}"
USER="${2:-${NEO4J_USERNAME:-neo4j}}"
PASSWORD="${3:-${NEO4J_PASSWORD:?请通过参数或 NEO4J_PASSWORD 提供 Neo4j 密码}}"

DIR="$(cd "$(dirname "$0")" && pwd)"

echo "[union-graph-migration] target=${URI} user=${USER}"
cypher-shell -a "${URI}" -u "${USER}" -p "${PASSWORD}" \
  --param '{}' -f "${DIR}/migrate-union-graph-v1.cypher"

echo "[union-graph-migration] 完成。请执行脚本尾部的校验查询并留档（key 覆盖率/边溯源率/零重复）。"
