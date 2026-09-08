#!/usr/bin/env bash
# =====================================================================
# scan schema 搬移前置标准动作（微服务改造 M1，方案 §5.2-3 末条）：
#   每次搬移前必须完成 全量备份 + 行数/checksum 校验记录，
#   未完成的备份视为迁移未开始。
#
# 用法：
#   ./backup-scan-tables.sh <mysql_host> <mysql_user> <mysql_db> [out_dir] [port]
# 环境变量：
#   MYSQL_PWD   MySQL 密码（凭据治理：不入库、不入命令行参数）
# 产物（out_dir，默认 ./backup-YYYYMMDD-HHMMSS/）：
#   scan-tables.dump.sql     三张表的结构+数据备份（mysqldump）
#   checksum-report.txt      行数 + CHECKSUM TABLE 记录（回滚演练归档）
# 备注：port 默认 3306；2026-09-09 容器化演练发现非标端口实例
#       会因缺省连到本机 3306 而误报 1045，故补端口参数。
# =====================================================================
set -euo pipefail

HOST="${1:?usage: backup-scan-tables.sh <host> <user> <db> [out_dir] [port]}"
USER_NAME="${2:?missing mysql user}"
DB="${3:?missing mysql database}"
OUT_DIR="${4:-./backup-$(date +%Y%m%d-%H%M%S)}"
PORT="${5:-3306}"

TABLES="audit_tasks analysis_runs artifact_manifest_cache"

mkdir -p "${OUT_DIR}"

echo "[1/2] mysqldump -> ${OUT_DIR}/scan-tables.dump.sql"
# shellcheck disable=SC2086
mysqldump -h "${HOST}" -P "${PORT}" -u "${USER_NAME}" --single-transaction \
  "${DB}" ${TABLES} > "${OUT_DIR}/scan-tables.dump.sql"

echo "[2/2] rowcount + checksum -> ${OUT_DIR}/checksum-report.txt"
{
  echo "# $(date -Iseconds) host=${HOST} port=${PORT} db=${DB}"
  for t in ${TABLES}; do
    echo "## ${t}"
    mysql -h "${HOST}" -P "${PORT}" -u "${USER_NAME}" "${DB}" -N -e \
      "SELECT CONCAT('rows=', COUNT(*), ' max_id=', COALESCE(MAX(id),0)) FROM \`${t}\`;"
    mysql -h "${HOST}" -P "${PORT}" -u "${USER_NAME}" "${DB}" -N -e \
      "CHECKSUM TABLE \`${t}\`;"
  done
} | tee "${OUT_DIR}/checksum-report.txt"

echo "OK: 备份与校验记录已就绪，可执行 migrate-scan-schema.sql"
echo "    回滚配套：replicate-scan-back.sql（灰度数据回灌）"
