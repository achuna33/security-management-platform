#!/usr/bin/env bash
# 从 config/application-offline.properties 读取配置（供启停脚本使用，不依赖 .env）
# shellcheck shell=bash

prop_get() {
  # usage: prop_get <file> <key>
  local file="$1" key="$2" line
  [ -f "$file" ] || return 1
  line="$(grep -E "^${key}=" "$file" 2>/dev/null | tail -n1 || true)"
  [ -n "$line" ] || return 1
  printf '%s' "${line#*=}"
}

load_offline_app_config() {
  local root="${1:-}"
  local conf="${root}/config/application-offline.properties"
  if [ ! -f "$conf" ]; then
    return 1
  fi
  SERVER_PORT="$(prop_get "$conf" "server.port" || echo "${SERVER_PORT:-8881}")"
  MYSQL_PORT="$(prop_get "$conf" "app.mysql.port" || echo "${MYSQL_PORT:-13306}")"
  NGINX_PORT="$(prop_get "$conf" "app.nginx.port" || echo "${NGINX_PORT:-8080}")"
  DB_URL="$(prop_get "$conf" "spring.datasource.url" || true)"
  DB_USERNAME="$(prop_get "$conf" "spring.datasource.username" || echo root)"
  DB_PASSWORD="$(prop_get "$conf" "spring.datasource.password" || true)"
  MYSQL_ROOT_PASSWORD="${DB_PASSWORD}"
  WEB_ROOT="$(prop_get "$conf" "app.frontend.dir" || echo "${root}/web")"
  BACKEND_HOST="127.0.0.1"
  BACKEND_PORT="${SERVER_PORT}"
  export SERVER_PORT MYSQL_PORT NGINX_PORT DB_URL DB_USERNAME DB_PASSWORD \
    MYSQL_ROOT_PASSWORD WEB_ROOT BACKEND_HOST BACKEND_PORT
  return 0
}
