#!/bin/sh
# Dify 裸机全栈安装（PostgreSQL + Redis + Weaviate + 源码）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/prompt-common.sh"
. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"
. "$INSTALL_DIR/lib/install-secrets.sh"

detect_install_layout
. "$INSTALL_DIR/lib/offline-packages.sh"
. "$INSTALL_DIR/lib/postgresql-rootfs.sh"
. "$INSTALL_DIR/lib/dify-public-host.sh"
. "$INSTALL_DIR/lib/offline-network-guard.sh"
enable_offline_network_guard

DIFY_REPO="${DIFY_REPO:-https://github.com/langgenius/dify.git}"
DEFAULT_DIFY_VERSION="${DEFAULT_DIFY_VERSION:-1.11.4}"
MARKER_FILE="$INSTALL_DIR/.install-ai-enabled"
WEAVIATE_VERSION="${WEAVIATE_VERSION:-1.27.0}"
DIFY_DB_PASS="${DIFY_DB_PASS:-}"
DIFY_SECRET="${DIFY_SECRET:-}"
DIFY_PLUGIN_DAEMON_KEY="${DIFY_PLUGIN_DAEMON_KEY:-}"
DIFY_INNER_API_KEY="${DIFY_INNER_API_KEY:-}"
DIFY_SANDBOX_KEY="${DIFY_SANDBOX_KEY:-}"
DIFY_WEAVIATE_KEY="${DIFY_WEAVIATE_KEY:-}"
DIFY_CONSOLE_EMAIL="${DIFY_CONSOLE_EMAIL:-${DIFY_EMAIL:-}}"
DIFY_CONSOLE_PASSWORD="${DIFY_CONSOLE_PASSWORD:-${DIFY_PASSWORD:-}}"
DIFY_CONSOLE_NAME="${DIFY_CONSOLE_NAME:-AICodeauditAdmin}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

read_saved_install_credential() {
  _key="$1"
  [ -f "$INSTALL_CREDENTIALS_FILE" ] || return 1
  grep "^${_key}=" "$INSTALL_CREDENTIALS_FILE" 2>/dev/null \
    | tail -n1 | cut -d= -f2- | tr -d '\r'
}

shell_quote_value() {
  printf "'"
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
  printf "'"
}

if [ $# -gt 0 ] && [ "${AICODEAUDIT_WIZARD:-}" != "1" ]; then
  warn "请通过 install/native/install.sh 运行"
  exit 1
fi

read_dify_version() {
  env_file="$(active_env_file 2>/dev/null || true)"
  if [ -n "$env_file" ] && [ -f "$env_file" ]; then
    grep -E '^[[:space:]]*DIFY_VERSION=' "$env_file" 2>/dev/null | tail -n1 \
      | sed 's/^[[:space:]]*DIFY_VERSION=//' | tr -d '\r' \
      | sed 's/[[:space:]]+#.*$//' | sed "s/^['\"]//;s/['\"]$//"
  fi
}

read_dify_install_dir() {
  env_file="$(active_env_file 2>/dev/null || true)"
  rel="dify"
  if [ -n "$env_file" ] && [ -f "$env_file" ]; then
    v="$(grep -E '^[[:space:]]*DIFY_INSTALL_DIR=' "$env_file" 2>/dev/null | tail -n1 \
      | sed 's/^[[:space:]]*DIFY_INSTALL_DIR=//' | tr -d '\r' \
      | sed 's/[[:space:]]+#.*$//' | sed "s/^['\"]//;s/['\"]$//")"
    [ -n "$v" ] && rel="$v"
  fi
  case "$rel" in
    /*) echo "$rel" ;;
    *) echo "$ROOT_DIR/$rel" ;;
  esac
}

install_postgresql_rhel() {
  pm="$1"
  run_privileged "$pm" install -y postgresql-server postgresql-contrib || return 1
  if [ -x /usr/bin/postgresql-setup ]; then
    run_privileged /usr/bin/postgresql-setup --initdb 2>/dev/null || true
  elif [ -x /usr/pgsql-*/bin/postgresql-*-setup ]; then
    run_privileged sh -c 'for s in /usr/pgsql-*/bin/postgresql-*-setup; do [ -x "$s" ] && "$s" initdb && break; done'
  fi
  run_privileged systemctl enable --now postgresql 2>/dev/null || true
  run_privileged su - postgres -c "psql -tc \"SELECT 1 FROM pg_roles WHERE rolname='dify'\" | grep -q 1 || createuser dify" 2>/dev/null || true
  run_privileged su - postgres -c "psql -c \"ALTER USER dify WITH PASSWORD '${DIFY_DB_PASS}';\"" 2>/dev/null || true
  run_privileged su - postgres -c "psql -tc \"SELECT 1 FROM pg_database WHERE datname='dify'\" | grep -q 1 || createdb -O dify dify" 2>/dev/null || true
  configure_postgresql_dify_auth
}

configure_postgresql_dify_auth() {
  _hba=""
  for _hba in /var/lib/pgsql/data/pg_hba.conf /var/lib/pgsql/*/data/pg_hba.conf; do
    [ -f "$_hba" ] && break
  done
  [ -f "$_hba" ] || return 0
  if grep -q 'aicodeaudit-dify' "$_hba" 2>/dev/null; then
    return 0
  fi
  run_privileged sed -i \
    's/127\.0\.0\.1\/32[[:space:]]*ident/127.0.0.1\/32            md5/' \
    "$_hba" 2>/dev/null || true
  run_privileged sed -i \
    's/::1\/128[[:space:]]*ident/::1\/128         md5/' \
    "$_hba" 2>/dev/null || true
  run_privileged sh -c "printf '\n# aicodeaudit-dify\n' >> '$_hba'"
  run_privileged systemctl reload postgresql 2>/dev/null \
    || run_privileged systemctl restart postgresql 2>/dev/null \
    || true
}

sync_dify_db_password() {
  _env="$1/api/.env"
  [ -f "$_env" ] || return 0
  _pass="$(grep -E '^[[:space:]]*DB_PASSWORD=' "$_env" 2>/dev/null | tail -n1 \
    | sed 's/^[[:space:]]*DB_PASSWORD=//' | tr -d '\r' \
    | sed 's/[[:space:]]+#.*$//' | sed "s/^['\"]//;s/['\"]$//")"
  [ -n "$_pass" ] || return 0
  if postgresql_rootfs_running 2>/dev/null; then
    postgresql_rootfs_psql -c "ALTER USER dify WITH PASSWORD '${_pass}';" >/dev/null 2>&1 || true
  else
    run_privileged su - postgres -c "psql -c \"ALTER USER dify WITH PASSWORD '${_pass}';\"" 2>/dev/null || true
  fi
}

initialize_dify_plugin_database() {
  if postgresql_rootfs_running 2>/dev/null; then
    if ! postgresql_rootfs_psql -tc "SELECT 1 FROM pg_database WHERE datname='dify_plugin'" 2>/dev/null | grep -q 1; then
      postgresql_rootfs_createdb -O dify dify_plugin || {
        err "创建 Dify 插件数据库 dify_plugin 失败"
        return 1
      }
    fi
  else
    run_privileged su - postgres -c \
      "psql -tc \"SELECT 1 FROM pg_database WHERE datname='dify_plugin'\" | grep -q 1 || createdb -O dify dify_plugin" \
      2>/dev/null || {
        err "创建 Dify 插件数据库 dify_plugin 失败"
        return 1
      }
  fi
  info "Dify 插件数据库 dify_plugin 已就绪"
}

install_redis_rhel() {
  pm="$1"
  run_privileged "$pm" install -y redis || return 1
  run_privileged systemctl enable --now redis 2>/dev/null || true
}

install_dify_squid_online() {
  _pm="$1"
  run_privileged "$_pm" install -y squid || return 1
  configure_dify_squid
}

dify_middleware_packages_ready() {
  _postgres_ready=0
  if command -v postgres >/dev/null 2>&1 \
    || [ -x /usr/bin/postgresql-setup ] \
    || find /usr/pgsql-* -maxdepth 2 -type f -name postgres -perm -111 -print -quit 2>/dev/null | grep -q . \
    || { command -v rpm >/dev/null 2>&1 && rpm -q postgresql-server >/dev/null 2>&1; }; then
    _postgres_ready=1
  fi
  [ "$_postgres_ready" -eq 1 ] && command -v psql >/dev/null 2>&1 \
    && command -v redis-server >/dev/null 2>&1
}

install_dify_middleware_from_offline_bundle() {
  if dify_middleware_packages_ready; then
    info "检测到 PostgreSQL / Redis 已安装，跳过重复安装离线 RPM"
  elif ! install_runtime_from_offline; then
    err "离线 RPM 安装失败（不是离线目录缺失），请检查上方 dnf/rpm 冲突信息"
    return 1
  fi
  info "PostgreSQL / Redis 中间件依赖已就绪"
  # CentOS7 等自带 PG<10：改用离线 PostgreSQL 15 rootfs（plugin-daemon 需要 IF NOT EXISTS）
  if postgresql_needs_rootfs_upgrade 2>/dev/null; then
    if ! install_postgresql_rootfs_from_offline; then
      err "系统 PostgreSQL 过旧且缺少 third-party/postgresql-rootfs/<arch>/postgres15.tar.gz"
      return 1
    fi
  else
    ensure_postgresql_initialized || {
      err "PostgreSQL 数据目录初始化失败"
      return 1
    }
    run_privileged systemctl enable --now postgresql 2>/dev/null || true
    if ! wait_port 5432 "PostgreSQL" 5; then
      start_postgresql_direct || true
    fi
    if ! wait_port 5432 "PostgreSQL" 15; then
      # 兜底：尝试 rootfs PG15
      if install_postgresql_rootfs_from_offline; then
        :
      else
        err "PostgreSQL 启动失败或未监听 5432"
        return 1
      fi
    fi
  fi
  run_privileged systemctl enable --now redis 2>/dev/null || true
  if ! wait_port 6379 "Redis" 5; then
    start_redis_direct || true
  fi
  if ! wait_port 6379 "Redis" 15; then
    err "Redis 启动失败或未监听 6379"
    return 1
  fi
  # 创建角色/库：优先 rootfs psql，其次宿主 psql
  if postgresql_rootfs_running 2>/dev/null; then
    postgresql_rootfs_psql -v ON_ERROR_STOP=1 -c \
      "DO \$\$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='dify') THEN CREATE ROLE dify LOGIN PASSWORD '${DIFY_DB_PASS}'; ELSE ALTER ROLE dify WITH LOGIN PASSWORD '${DIFY_DB_PASS}'; END IF; END \$\$;" \
      || {
        err "创建/更新 Dify PostgreSQL 角色失败"
        return 1
      }
    if ! postgresql_rootfs_psql -tc "SELECT 1 FROM pg_database WHERE datname='dify'" 2>/dev/null | grep -q 1; then
      postgresql_rootfs_createdb -O dify dify || {
        err "创建 Dify 数据库失败"
        return 1
      }
    fi
  else
    run_privileged su - postgres -c "psql -tc \"SELECT 1 FROM pg_roles WHERE rolname='dify'\" | grep -q 1 || createuser dify" 2>/dev/null || true
    run_privileged su - postgres -c "psql -c \"ALTER USER dify WITH PASSWORD '${DIFY_DB_PASS}';\"" 2>/dev/null || true
    run_privileged su - postgres -c "psql -tc \"SELECT 1 FROM pg_database WHERE datname='dify'\" | grep -q 1 || createdb -O dify dify" 2>/dev/null || true
    configure_postgresql_dify_auth
  fi
  if command -v squid >/dev/null 2>&1; then
    configure_dify_squid || {
      err "Squid 已安装但启动失败（3128）"
      return 1
    }
  else
    install_squid_from_offline || {
      err "缺少 Squid SSRF Proxy 离线 RPM"
      return 1
    }
  fi
  install_weaviate_from_offline || return 1
  return 0
}

# CentOS 7 / 容器环境：postgresql-setup 依赖 systemctl show，失败时用 initdb 直装
ensure_postgresql_initialized() {
  _pgdata="${PGDATA:-/var/lib/pgsql/data}"
  if [ -f "$_pgdata/PG_VERSION" ] || [ -f "$_pgdata/postgresql.conf" ]; then
    return 0
  fi
  if [ -x /usr/bin/postgresql-setup ]; then
    run_privileged /usr/bin/postgresql-setup --initdb 2>/dev/null || true
  fi
  if [ -f "$_pgdata/PG_VERSION" ] || [ -f "$_pgdata/postgresql.conf" ]; then
    return 0
  fi
  info "postgresql-setup 未初始化数据目录，改用 initdb 直装: $_pgdata"
  # initdb 要求目标目录不存在或为空；不可预先创建 pg_log 等子目录
  run_privileged mkdir -p "$(dirname "$_pgdata")"
  if [ -d "$_pgdata" ]; then
    # 仅清理我们预创建的空壳，避免误删真实库
    if [ ! -f "$_pgdata/PG_VERSION" ] && [ ! -f "$_pgdata/postgresql.conf" ]; then
      run_privileged rm -rf "$_pgdata"
    fi
  fi
  run_privileged mkdir -p "$_pgdata"
  run_privileged chown postgres:postgres "$_pgdata" 2>/dev/null || true
  run_privileged chmod 700 "$_pgdata" 2>/dev/null || true
  if run_privileged su - postgres -c "initdb -D '$_pgdata'" 2>/dev/null \
    || run_privileged su - postgres -c "/usr/bin/initdb -D '$_pgdata'" 2>/dev/null; then
    run_privileged mkdir -p "$_pgdata/pg_log"
    run_privileged chown -R postgres:postgres "$_pgdata" 2>/dev/null || true
    return 0
  fi
  return 1
}

start_postgresql_direct() {
  _pgdata="${PGDATA:-/var/lib/pgsql/data}"
  [ -f "$_pgdata/PG_VERSION" ] || [ -f "$_pgdata/postgresql.conf" ] || return 1
  run_privileged su - postgres -c "pg_ctl -D '$_pgdata' -l '$_pgdata/pg_log/startup.log' start" 2>/dev/null \
    || run_privileged su - postgres -c "pg_ctl -D '$_pgdata' -l /var/lib/pgsql/pgstartup.log start" 2>/dev/null \
    || true
}

start_redis_direct() {
  if command -v redis-server >/dev/null 2>&1; then
    if [ -f /etc/redis.conf ]; then
      run_privileged redis-server /etc/redis.conf 2>/dev/null &
    else
      run_privileged redis-server --daemonize yes 2>/dev/null || true
    fi
  fi
}

install_weaviate_binary() {
  if install_weaviate_from_offline 2>/dev/null; then
    return 0
  fi
  if port_open 8080; then
    info "Weaviate 8080 已监听"
    return 0
  fi
  if aicodeaudit_offline_install; then
    warn "离线模式：未找到当前架构 Weaviate（third-party/weaviate/<arch>/weaviate）"
    return 1
  fi
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) wa_arch=amd64 ;;
    aarch64|arm64) wa_arch=arm64 ;;
    *) warn "不支持的架构: $arch"; return 1 ;;
  esac
  run_privileged mkdir -p /opt/weaviate
  wa_tag="v${WEAVIATE_VERSION}"
  for suffix in "linux-${wa_arch}" "${wa_arch}" "linux-${wa_arch/v_/}"; do
    url="https://github.com/weaviate/weaviate/releases/download/${wa_tag}/weaviate-${wa_tag}-${suffix}"
    if command -v curl >/dev/null 2>&1 && curl -fsSL "$url" -o /tmp/weaviate 2>/dev/null; then
      run_privileged mv /tmp/weaviate /opt/weaviate/weaviate
      run_privileged chmod +x /opt/weaviate/weaviate
      break
    fi
    url=""
  done
  if [ ! -x /opt/weaviate/weaviate ] 2>/dev/null; then
    warn "Weaviate 二进制下载失败（${wa_tag} / ${wa_arch}），知识库向量检索可能不可用"
    return 1
  fi
  if systemctl_available; then
    run_privileged mkdir -p /etc/weaviate /var/lib/weaviate
    {
      printf 'PERSISTENCE_DATA_PATH=/var/lib/weaviate\n'
      printf 'QUERY_DEFAULTS_LIMIT=25\nAUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true\n'
      printf 'DEFAULT_VECTORIZER_MODULE=none\nCLUSTER_HOSTNAME=node1\n'
      printf 'AUTHENTICATION_APIKEY_ENABLED=true\nAUTHENTICATION_APIKEY_ALLOWED_KEYS=%s\n' "${DIFY_WEAVIATE_KEY:-WVF5YThaHlkYwhGUSmCRgsX3tD5ngdN8pkih}"
      printf 'AUTHENTICATION_APIKEY_USERS=hello@dify.ai\nAUTHORIZATION_ADMINLIST_ENABLED=true\n'
      printf 'AUTHORIZATION_ADMINLIST_USERS=hello@dify.ai\nDISABLE_TELEMETRY=false\n'
    } | run_privileged tee /etc/weaviate/aicodeaudit.env >/dev/null
    sed "s|ROOT_DIR_PLACEHOLDER|$ROOT_DIR|g" "$INSTALL_DIR/templates/weaviate.service" \
      | run_privileged tee /etc/systemd/system/weaviate.service >/dev/null
    run_privileged systemctl daemon-reload
    enable_start_systemd weaviate.service
  else
    run_privileged /opt/weaviate/weaviate --host 0.0.0.0 --port 8080 --scheme http >/var/log/weaviate.log 2>&1 &
  fi
  wait_http "http://127.0.0.1:8080/v1/.well-known/ready" 45 || return 1
}

install_dify_middleware() {
  pkg="$(detect_pkg)"
  info "── 安装 Dify 中间件 ──"
  if aicodeaudit_offline_install && install_dify_middleware_from_offline_bundle; then
    return 0
  fi
  if aicodeaudit_offline_install; then
    err "离线模式：Dify 中间件安装失败；请检查 PostgreSQL/Redis 服务及离线 RPM 日志"
    return 1
  fi
  prepare_container_network
  case "$pkg" in
    dnf|yum)
      if ! install_postgresql_rhel "$pkg"; then
        warn "$pkg 安装 PostgreSQL 失败，尝试回退离线 RPM"
        install_dify_middleware_from_offline_bundle || return 1
        return 0
      fi
      if ! install_redis_rhel "$pkg"; then
        warn "$pkg 安装 Redis 失败，尝试回退离线 RPM"
        install_dify_middleware_from_offline_bundle || return 1
        return 0
      fi
      install_dify_squid_online "$pkg" || {
        warn "$pkg 安装 Squid 失败，尝试回退离线 RPM"
        if command -v squid >/dev/null 2>&1; then
          configure_dify_squid || return 1
        else
          install_squid_from_offline || return 1
        fi
      }
      install_weaviate_binary || return 1
      ;;
    apt)
      run_privileged apt-get update
      run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql redis-server
      run_privileged systemctl enable --now postgresql redis-server 2>/dev/null || true
      run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y squid
      configure_dify_squid
      install_weaviate_binary || return 1
      ;;
    brew)
      run_brew install postgresql@15 redis
      run_brew services start postgresql@15 redis
      warn "Homebrew 平台不提供与官方 Compose 等价的 Squid 裸机集成"
      install_weaviate_binary || return 1
      ;;
    *)
      warn "请手动安装 PostgreSQL / Redis / Weaviate"
      return 1
      ;;
  esac
  return 0
}

# 优先使用离线包，避免生产机访问 GitHub
# 查找顺序见 lib/offline-packages.sh（install.sh 同级 → install/native → third-party）
remove_macos_metadata_files() {
  _dir="$1"
  [ -d "$_dir" ] || return 0
  _count="$(find "$_dir" \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -print 2>/dev/null | wc -l | tr -d '[:space:]')"
  if [ "${_count:-0}" -gt 0 ]; then
    warn "清理 Dify 中的 macOS 元数据文件: ${_count} 个"
    find "$_dir" -depth \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -exec rm -rf {} + 2>/dev/null || true
  fi
  if find "$_dir" \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -print -quit 2>/dev/null | grep -q .; then
    err "Dify 中仍存在 macOS 元数据文件，无法继续安装"
    return 1
  fi
  return 0
}

run_dify_migration() {
  _dest="$1"
  shift
  _log="$INSTALL_DIR/.logs/dify-migrate.log"
  mkdir -p "$INSTALL_DIR/.logs"
  : >"$_log"
  info "初始化/升级 Dify 数据库..."
  if (cd "$_dest/api" && "$@") >>"$_log" 2>&1; then
    info "Dify 数据库迁移完成"
    return 0
  fi
  err "Dify 数据库迁移失败，日志: $_log"
  tail -n 30 "$_log" >&2 2>/dev/null || true
  return 1
}

extract_dify_offline_tarball() {
  tarball="$1"
  dest="$2"
  tmp="$(offline_mktemp_dir dify-offline)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT
  info "解压 Dify 离线包: $tarball"
  tar -xzf "$tarball" -C "$tmp"
  src="$(find "$tmp" -maxdepth 2 -type d -name api 2>/dev/null | head -n1 | sed 's|/api$||')"
  if [ -z "$src" ] || [ ! -d "$src/api" ]; then
    err "离线包内未找到 Dify api 目录"
    rm -rf "$tmp"
    trap - EXIT
    return 1
  fi
  mkdir -p "$(dirname "$dest")"
  if [ -e "$dest" ]; then
    rm -rf "$dest"
  fi
  mv "$src" "$dest"
  remove_macos_metadata_files "$dest"
  rm -rf "$tmp"
  trap - EXIT
  info "已从离线包安装 Dify -> $dest"
  return 0
}

clone_dify() {
  ver="$1"
  dest="$2"

  # 已安装
  if [ -d "$dest/api" ]; then
    info "Dify 目录已存在: $dest"
    remove_macos_metadata_files "$dest"
    return 0
  fi
  if [ -d "$dest/.git" ]; then
    info "Dify 目录已存在: $dest"
    remove_macos_metadata_files "$dest"
    return 0
  fi

  # 旁路已有解压目录：复制/移动到目标
  offline_dir="$(find_dify_offline_dir "$ver" || true)"
  if [ -n "${offline_dir:-}" ] && [ -d "${offline_dir}/api" ]; then
    if [ "$offline_dir" = "$dest" ]; then
      info "使用已有 Dify 目录: $dest"
      return 0
    fi
    info "使用离线 Dify 目录: $offline_dir -> $dest"
    mkdir -p "$(dirname "$dest")"
    # 优先硬链接树不可靠；直接 cp -R
    cp -R "$offline_dir" "$dest"
    remove_macos_metadata_files "$dest"
    return 0
  fi

  # 旁路 tar.gz
  offline_tar="$(find_dify_offline_tarball "$ver" || true)"
  if [ -n "${offline_tar:-}" ] && [ -f "$offline_tar" ]; then
    extract_dify_offline_tarball "$offline_tar" "$dest" || return 1
    return 0
  fi

  # 最后才走 GitHub
  if aicodeaudit_offline_install; then
    err "离线模式：未找到 dify-offline-${ver}.tar.gz"
    return 1
  fi
  command -v git >/dev/null 2>&1 || { err "需要 git，或提供离线包 dify-offline-${ver}.tar.gz"; return 1; }
  info "未找到离线包，从 GitHub 克隆 Dify ${ver} -> ${dest}"
  if ! git clone --depth 1 --branch "refs/tags/${ver}" "$DIFY_REPO" "$dest" 2>/dev/null; then
    git clone --depth 1 "$DIFY_REPO" "$dest" || return 1
    (cd "$dest" && git fetch --depth 1 origin "refs/tags/${ver}:refs/tags/${ver}" \
      && git checkout "$ver") || return 1
  fi
  remove_macos_metadata_files "$dest"
}

write_dify_env() {
  dest="$1"
  api_env="$dest/api/.env"
  tpl="$INSTALL_DIR/templates/dify-api.env.template"
  if [ ! -f "$tpl" ]; then
    err "缺少模板 $tpl"
    return 1
  fi
  if [ -f "$api_env" ]; then
    info "保留已有 $api_env，并补齐 Dify 公网访问/CORS 配置"
    apply_dify_public_env "$api_env"
    apply_dify_plugin_env "$api_env"
    apply_dify_runtime_env "$api_env"
    return 0
  fi
  sed \
    -e "s|CHANGE_ME_SECRET|${DIFY_SECRET}|g" \
    -e "s|CHANGE_ME_DB|${DIFY_DB_PASS}|g" \
    -e "s|CHANGE_ME_PLUGIN_DAEMON_KEY|${DIFY_PLUGIN_DAEMON_KEY}|g" \
    -e "s|CHANGE_ME_INNER_API_KEY|${DIFY_INNER_API_KEY}|g" \
    -e "s|CHANGE_ME_SANDBOX_KEY|${DIFY_SANDBOX_KEY}|g" \
    -e "s|CHANGE_ME_WEAVIATE_KEY|${DIFY_WEAVIATE_KEY}|g" \
    "$tpl" >"$api_env"
  apply_dify_public_env "$api_env"
  apply_dify_plugin_env "$api_env"
  apply_dify_runtime_env "$api_env"
  info "已生成 $api_env"
}

resolve_dify_public_host() {
  dify_resolve_public_host
}

set_dify_env_var() {
  _file="$1"
  _key="$2"
  _value="$3"
  _force="${4:-0}"
  _tmp="${_file}.tmp.$$"
  if [ "$_force" != "1" ] && grep -q "^${_key}=" "$_file" 2>/dev/null; then
    _current="$(grep "^${_key}=" "$_file" 2>/dev/null | tail -n1 | sed "s|^${_key}=||")"
    case "$_current" in
      *127.0.0.1*|*localhost*) ;;
      *) return 0 ;;
    esac
  fi
  if grep -q "^${_key}=" "$_file" 2>/dev/null; then
    sed "s|^${_key}=.*|${_key}=${_value}|" "$_file" >"$_tmp"
  else
    cp "$_file" "$_tmp"
    printf '%s=%s\n' "$_key" "$_value" >>"$_tmp"
  fi
  mv "$_tmp" "$_file"
}

apply_dify_public_env() {
  _env="$1"
  _host="$(resolve_dify_public_host)"
  # Browser-facing ports (override when Docker maps 25001->5001 / 23000->3000, etc.)
  _api_port="${DIFY_PUBLIC_API_PORT:-5001}"
  _web_port="${DIFY_PUBLIC_WEB_PORT:-3000}"
  _console_api="${DIFY_CONSOLE_API_URL:-http://${_host}:${_api_port}}"
  _app_api="${DIFY_APP_API_URL:-http://${_host}:${_api_port}}"
  _console_web="${DIFY_CONSOLE_WEB_URL:-http://${_host}:${_web_port}}"
  _app_web="${DIFY_APP_WEB_URL:-http://${_host}:${_web_port}}"
  # Service-to-service stays on the in-container/listen port.
  _service_api="${DIFY_SERVICE_API_URL:-http://127.0.0.1:5001}"
  _files_url="${DIFY_FILES_URL:-http://${_host}:${_api_port}}"
  # CORS：默认放行所有来源（*）。若需收紧，设置 DIFY_CORS_ALLOW_ORIGINS=https://a.com,https://b.com
  _cors="${DIFY_CORS_ALLOW_ORIGINS:-*}"
  _force=0
  _force_cors=1
  if [ -n "${DIFY_PUBLIC_HOST:-}" ] || [ -n "${DIFY_PUBLIC_API_PORT:-}" ] || [ -n "${DIFY_PUBLIC_WEB_PORT:-}" ] \
    || [ -n "${DIFY_CONSOLE_API_URL:-}" ] || [ -n "${DIFY_CONSOLE_WEB_URL:-}" ]; then
    _force=1
  fi
  # 显式指定 CORS 时强制覆盖；默认 * 也强制覆盖，避免旧安装残留 localhost 白名单
  if [ -n "${DIFY_CORS_ALLOW_ORIGINS:-}" ] || [ "$_cors" = "*" ]; then
    _force_cors=1
  fi

  set_dify_env_var "$_env" CONSOLE_API_URL "$_console_api" "$_force"
  set_dify_env_var "$_env" SERVICE_API_URL "$_service_api" "$_force"
  set_dify_env_var "$_env" APP_API_URL "$_app_api" "$_force"
  set_dify_env_var "$_env" CONSOLE_WEB_URL "$_console_web" "$_force"
  set_dify_env_var "$_env" APP_WEB_URL "$_app_web" "$_force"
  set_dify_env_var "$_env" FILES_URL "$_files_url" "$_force"
  set_dify_env_var "$_env" WEB_API_CORS_ALLOW_ORIGINS "$_cors" "$_force_cors"
  set_dify_env_var "$_env" CONSOLE_CORS_ALLOW_ORIGINS "$_cors" "$_force_cors"
  if [ "$_host" = "127.0.0.1" ] && [ -z "${DIFY_PUBLIC_HOST:-}" ] && [ -z "${DIFY_PUBLIC_API_PORT:-}" ]; then
    warn "未检测到公网访问地址；如需外部浏览器访问 Dify，请设置 DIFY_PUBLIC_HOST=<公网IP或域名> 后重新安装/重试 Dify"
  fi
  info "Dify 访问地址: Web=${_console_web} API=${_console_api}"
  info "Dify CORS: WEB_API/CONSOLE_CORS_ALLOW_ORIGINS=${_cors}"
}

apply_dify_plugin_env() {
  _env="$1"
  set_dify_env_var "$_env" PLUGIN_DAEMON_URL "http://127.0.0.1:5002" 1
  set_dify_env_var "$_env" PLUGIN_DAEMON_KEY "$DIFY_PLUGIN_DAEMON_KEY" 1
  set_dify_env_var "$_env" PLUGIN_REMOTE_INSTALL_HOST "127.0.0.1" 1
  set_dify_env_var "$_env" PLUGIN_REMOTE_INSTALL_PORT "5003" 1
  set_dify_env_var "$_env" PLUGIN_MAX_PACKAGE_SIZE "52428800" 1
  set_dify_env_var "$_env" PLUGIN_DAEMON_TIMEOUT "600.0" 1
  set_dify_env_var "$_env" INNER_API_KEY_FOR_PLUGIN "$DIFY_INNER_API_KEY" 1
  set_dify_env_var "$_env" ENDPOINT_URL_TEMPLATE "http://127.0.0.1:5002/e/{hook_id}" 1
}

apply_dify_runtime_env() {
  _env="$1"
  set_dify_env_var "$_env" MARKETPLACE_ENABLED "true" 1
  set_dify_env_var "$_env" MARKETPLACE_API_URL "http://127.0.0.1:5001" 1
  set_dify_env_var "$_env" CODE_EXECUTION_ENDPOINT "http://127.0.0.1:8194" 1
  set_dify_env_var "$_env" CODE_EXECUTION_API_KEY "$DIFY_SANDBOX_KEY" 1
  set_dify_env_var "$_env" CODE_EXECUTION_SSL_VERIFY "True" 1
  set_dify_env_var "$_env" CODE_EXECUTION_POOL_MAX_CONNECTIONS "100" 1
  set_dify_env_var "$_env" CODE_EXECUTION_POOL_MAX_KEEPALIVE_CONNECTIONS "20" 1
  set_dify_env_var "$_env" CODE_EXECUTION_POOL_KEEPALIVE_EXPIRY "5.0" 1
  set_dify_env_var "$_env" CODE_EXECUTION_CONNECT_TIMEOUT "10" 1
  set_dify_env_var "$_env" CODE_EXECUTION_READ_TIMEOUT "60" 1
  set_dify_env_var "$_env" CODE_EXECUTION_WRITE_TIMEOUT "10" 1
  set_dify_env_var "$_env" SSRF_PROXY_HTTP_URL "http://127.0.0.1:3128" 1
  set_dify_env_var "$_env" SSRF_PROXY_HTTPS_URL "http://127.0.0.1:3128" 1
  set_dify_env_var "$_env" SANDBOX_API_KEY "$DIFY_SANDBOX_KEY" 1
  set_dify_env_var "$_env" WEAVIATE_ENDPOINT "http://127.0.0.1:8080" 1
  set_dify_env_var "$_env" WEAVIATE_GRPC_ENDPOINT "grpc://127.0.0.1:50051" 1
  set_dify_env_var "$_env" WEAVIATE_API_KEY "$DIFY_WEAVIATE_KEY" 1
  set_dify_env_var "$_env" VECTOR_STORE "weaviate" 1
  # EL7 redis-3.2 无 HELLO；RESP2 与 Redis 6+ 也兼容
  set_dify_env_var "$_env" REDIS_SERIALIZATION_PROTOCOL "2" 1
}

install_dify_plugin_daemon() {
  _dest="$1"
  # 解析可用的 uv：禁止使用离线护栏 .offline-bin 桩（chroot 内不可执行）
  resolve_dify_uv_path() {
    _candidate=""
    if [ "${1:-}" = "rootfs" ]; then
      # plugin-daemon 官方 rootfs 自带 uv
      if [ -x "$_dest/rootfs/plugin-daemon/usr/local/bin/uv" ]; then
        printf '%s\n' "/usr/local/bin/uv"
        return 0
      fi
    fi
    _candidate="$(find_uv_offline_binary 2>/dev/null || true)"
    if [ -n "$_candidate" ] && [ -x "$_candidate" ]; then
      case "$_candidate" in
        */.offline-bin/*) ;;
        *) printf '%s\n' "$_candidate"; return 0 ;;
      esac
    fi
    _candidate="$(command -v uv 2>/dev/null || true)"
    case "$_candidate" in
      ''|*/.offline-bin/*) return 1 ;;
      *) printf '%s\n' "$_candidate"; return 0 ;;
    esac
  }

  if dify_rootfs_bundle_complete >/dev/null 2>&1; then
    _env_target="$INSTALL_DIR/.dify-plugin-daemon.env"
    _py=""
    # rootfs 内 python；不要写宿主路径（优先具体版本，避免 alternatives 断链）
    if [ -x "$_dest/rootfs/plugin-daemon/usr/bin/python3.12" ]; then
      _py="/usr/bin/python3.12"
    elif [ -x "$_dest/rootfs/plugin-daemon/usr/local/bin/python3" ]; then
      _py="/usr/local/bin/python3"
    elif [ -x "$_dest/rootfs/plugin-daemon/usr/bin/python3" ]; then
      _py="/usr/bin/python3"
    fi
    _uv="$(resolve_dify_uv_path rootfs || true)"
    mkdir -p "$_dest/plugin-daemon/storage"
    _pip_extra=""
    _wheels_dst="$(install_plugin_python_wheels_offline "$_dest/plugin-daemon/storage" || true)"
    if [ -n "${_wheels_dst:-}" ]; then
      # plugin-daemon 0.5.x：通过 PIP_EXTRA_ARGS 强制离线（uv 子进程不继承 UV_OFFLINE）
      _pip_extra="--no-index --find-links=${_wheels_dst}"
      info "已部署插件离线 wheels: $_wheels_dst"
    else
      warn "未找到插件依赖 wheels（third-party/python-wheels-plugins-*），断网安装插件将失败"
    fi
    {
      printf 'SERVER_PORT=5002\n'
      printf 'SERVER_KEY=%s\n' "$DIFY_PLUGIN_DAEMON_KEY"
      printf 'GIN_MODE=release\nPLATFORM=local\n'
      printf 'DIFY_INNER_API_URL=http://127.0.0.1:5001\n'
      printf 'DIFY_INNER_API_KEY=%s\n' "$DIFY_INNER_API_KEY"
      printf 'DB_TYPE=postgresql\nDB_USERNAME=dify\nDB_PASSWORD=%s\n' "$DIFY_DB_PASS"
      printf 'DB_HOST=127.0.0.1\nDB_PORT=5432\nDB_DATABASE=dify_plugin\nDB_SSL_MODE=disable\n'
      printf 'REDIS_HOST=127.0.0.1\nREDIS_PORT=6379\nREDIS_PASSWORD=\nREDIS_DB=0\n'
      printf 'PLUGIN_STORAGE_TYPE=local\nPLUGIN_STORAGE_LOCAL_ROOT=%s\n' "$_dest/plugin-daemon/storage"
      printf 'PLUGIN_INSTALLED_PATH=plugin\nPLUGIN_WORKING_PATH=%s\n' "$_dest/plugin-daemon/storage/cwd"
      printf 'PLUGIN_PACKAGE_CACHE_PATH=plugin_packages\nPLUGIN_MEDIA_CACHE_PATH=assets\n'
      printf 'PLUGIN_REMOTE_INSTALLING_ENABLED=true\nPLUGIN_REMOTE_INSTALLING_HOST=127.0.0.1\nPLUGIN_REMOTE_INSTALLING_PORT=5003\n'
      printf 'MAX_PLUGIN_PACKAGE_SIZE=52428800\nPYTHON_ENV_INIT_TIMEOUT=120\nPLUGIN_MAX_EXECUTION_TIMEOUT=600\n'
      printf 'FORCE_VERIFYING_SIGNATURE=true\nENFORCE_LANGGENIUS_PLUGIN_SIGNATURES=true\n'
      [ -n "$_py" ] && printf 'PYTHON_INTERPRETER_PATH=%s\n' "$_py"
      if [ -n "$_uv" ]; then
        printf 'UV_PATH=%s\n' "$_uv"
      else
        err "缺少可用 uv（plugin-daemon rootfs /usr/local/bin/uv 或 third-party/tools/uv-*）"
        return 1
      fi
      [ -n "$_pip_extra" ] && printf "PIP_EXTRA_ARGS='%s'\n" "$_pip_extra"
    } >"$_env_target"
    chmod 600 "$_env_target"
    info "Dify plugin-daemon rootfs 环境已准备 (UV_PATH=$_uv${_pip_extra:+, offline wheels})"
    return 0
  fi
  _src="$(find_dify_plugin_daemon_binary 2>/dev/null || true)"
  if [ -z "${_src:-}" ]; then
    err "缺少当前架构的 Dify plugin-daemon 离线二进制"
    return 1
  fi
  mkdir -p "$_dest/plugin-daemon/bin" "$_dest/plugin-daemon/storage"
  _plugin_tmp="$_dest/plugin-daemon/bin/dify-plugin-daemon.new.$$"
  cp "$_src" "$_plugin_tmp"
  chmod +x "$_plugin_tmp"
  mv -f "$_plugin_tmp" "$_dest/plugin-daemon/bin/dify-plugin-daemon"
  _py="$(resolve_python311_bin 2>/dev/null || command -v python3 2>/dev/null || true)"
  case "$_py" in */.offline-bin/*) _py="" ;; esac
  _uv="$(resolve_dify_uv_path || true)"
  if [ -z "$_uv" ]; then
    install_uv_from_offline 2>/dev/null || true
    _uv="$(resolve_dify_uv_path || true)"
  fi
  _pip_extra=""
  _wheels_dst="$(install_plugin_python_wheels_offline "$_dest/plugin-daemon/storage" || true)"
  if [ -n "${_wheels_dst:-}" ]; then
    _pip_extra="--no-index --find-links=${_wheels_dst}"
    info "已部署插件离线 wheels: $_wheels_dst"
  fi
  {
    printf 'SERVER_PORT=5002\n'
    printf 'SERVER_KEY=%s\n' "$DIFY_PLUGIN_DAEMON_KEY"
    printf 'GIN_MODE=release\nPLATFORM=local\n'
    printf 'DIFY_INNER_API_URL=http://127.0.0.1:5001\n'
    printf 'DIFY_INNER_API_KEY=%s\n' "$DIFY_INNER_API_KEY"
    printf 'DB_TYPE=postgresql\nDB_USERNAME=dify\nDB_PASSWORD=%s\n' "$DIFY_DB_PASS"
    printf 'DB_HOST=127.0.0.1\nDB_PORT=5432\nDB_DATABASE=dify_plugin\nDB_SSL_MODE=disable\n'
    printf 'REDIS_HOST=127.0.0.1\nREDIS_PORT=6379\nREDIS_PASSWORD=\nREDIS_DB=0\n'
    printf 'PLUGIN_STORAGE_TYPE=local\nPLUGIN_STORAGE_LOCAL_ROOT=%s\n' "$_dest/plugin-daemon/storage"
    printf 'PLUGIN_INSTALLED_PATH=plugin\nPLUGIN_WORKING_PATH=%s\n' "$_dest/plugin-daemon/storage/cwd"
    printf 'PLUGIN_PACKAGE_CACHE_PATH=plugin_packages\nPLUGIN_MEDIA_CACHE_PATH=assets\n'
    printf 'PLUGIN_REMOTE_INSTALLING_ENABLED=true\nPLUGIN_REMOTE_INSTALLING_HOST=127.0.0.1\nPLUGIN_REMOTE_INSTALLING_PORT=5003\n'
    printf 'MAX_PLUGIN_PACKAGE_SIZE=52428800\nPYTHON_ENV_INIT_TIMEOUT=120\nPLUGIN_MAX_EXECUTION_TIMEOUT=600\n'
    printf 'FORCE_VERIFYING_SIGNATURE=true\nENFORCE_LANGGENIUS_PLUGIN_SIGNATURES=true\n'
    [ -n "$_py" ] && printf 'PYTHON_INTERPRETER_PATH=%s\n' "$_py"
    if [ -n "$_uv" ]; then
      printf 'UV_PATH=%s\n' "$_uv"
    else
      err "缺少可用 uv，无法安装插件运行时"
      return 1
    fi
    [ -n "$_pip_extra" ] && printf "PIP_EXTRA_ARGS='%s'\n" "$_pip_extra"
  } >"$INSTALL_DIR/.dify-plugin-daemon.env"
  chmod 600 "$INSTALL_DIR/.dify-plugin-daemon.env"
  info "Dify plugin-daemon 裸机组件已安装 (UV_PATH=$_uv${_pip_extra:+, offline wheels})"
}

install_dify_rootfs_bundle() {
  _dest="$1"
  _rootfs_base="$_dest/rootfs"
  mkdir -p "$_rootfs_base"
  for _component in api web plugin-daemon; do
    _tar="$(dify_rootfs_bundle_tarball "$_component" 2>/dev/null || true)"
    [ -n "${_tar:-}" ] || {
      err "缺少 Dify ${_component} rootfs 离线包"
      return 1
    }
    _target="$_rootfs_base/$_component"
    # 上次 chroot 可能留下 /proc /dev bind mount，必须先卸载再清理
    if [ -d "$_target" ]; then
      for _m in "$_target/proc" "$_target/dev/pts" "$_target/dev" "$_target/sys"; do
        if command -v mountpoint >/dev/null 2>&1 && mountpoint -q "$_m" 2>/dev/null; then
          umount -l "$_m" 2>/dev/null || true
        fi
      done
      rm -rf "$_target" 2>/dev/null || {
        # 残留不可删节点时改名避开
        mv "$_target" "${_target}.stale.$$" 2>/dev/null || true
      }
    fi
    mkdir -p "$_target"
    info "解压 Dify rootfs: ${_component} <- $(basename "$_tar")"
    # 过滤 macOS AppleDouble，避免污染 chroot 与海量 tar 警告
    if tar -xzf "$_tar" -C "$_target" --exclude='._*' --exclude='.DS_Store' --exclude='__MACOSX' 2>/dev/null; then
      :
    else
      tar -xzf "$_tar" -C "$_target" || {
        err "解压 Dify ${_component} rootfs 失败"
        return 1
      }
      find "$_target" \( -name '._*' -o -name '.DS_Store' -o -name '__MACOSX' \) -exec rm -rf {} + 2>/dev/null || true
    fi
  done
  rm -f "$_dest/api" "$_dest/web" "$_dest/plugin-daemon"
  ln -sfn "rootfs/api/app/api" "$_dest/api"
  ln -sfn "rootfs/web/app/web" "$_dest/web"
  ln -sfn "rootfs/plugin-daemon/app" "$_dest/plugin-daemon"
  write_dify_env "$_dest"
  # 确保迁移前 Postgres 可达（优先直连，避免 nc 在部分环境误判）
  if ! port_open 5432 && ! bash -c 'echo >/dev/tcp/127.0.0.1/5432' 2>/dev/null; then
    start_postgresql_direct 2>/dev/null || true
  fi
  if ! wait_port 5432 "PostgreSQL" 30; then
    err "Dify 迁移前 PostgreSQL 未监听 5432"
    return 1
  fi
  if ! sh "$INSTALL_DIR/lib/dify-rootfs-runner.sh" \
      "$_rootfs_base/api" "$_dest/api/.env" "/app/api" \
      /usr/bin/env MIGRATION_ENABLED=true MODE=migration /bin/bash /entrypoint.sh; then
    err "Dify rootfs API 数据库迁移失败"
    return 1
  fi
  install_dify_plugin_daemon "$_dest" || return 1
  install_dify_sandbox "$_dest" || return 1
  _tmp="${INSTALL_DIR}/.dify-rootfs-mode.$$"
  {
    printf 'DIFY_ROOTFS_MODE=1\n'
    printf 'DIFY_INSTALL_DIR=%s\n' "$_dest"
    printf 'DIFY_PUBLIC_HOST=%s\n' "$(resolve_dify_public_host)"
  } >"$_tmp"
  mv "$_tmp" "$INSTALL_DIR/.dify-install.env"
  chmod 600 "$INSTALL_DIR/.dify-install.env"
  info "Dify 官方镜像 rootfs 已安装"
}

install_dify_sandbox() {
  _dest="$1"
  _src="$(find_dify_sandbox_dir 2>/dev/null || true)"
  [ -n "${_src:-}" ] || {
    err "缺少当前架构的 Dify Sandbox 0.2.12 离线资源"
    return 1
  }
  rm -rf "$_dest/sandbox"
  mkdir -p "$_dest/sandbox/rootfs"
  tar -xzf "$_src/rootfs.tar.gz" -C "$_dest/sandbox/rootfs"
  [ -x "$_dest/sandbox/rootfs/main" ] || {
    err "Dify Sandbox rootfs 缺少 /main"
    return 1
  }
  sed "s|SANDBOX_ROOTFS_PLACEHOLDER|$_dest/sandbox/rootfs|g" \
    "$INSTALL_DIR/templates/dify-sandbox-wrapper.sh" >"$_dest/sandbox/dify-sandbox"
  chmod +x "$_dest/sandbox/dify-sandbox"
  _tmp="${INSTALL_DIR}/.dify-sandbox.env.tmp.$$"
  sed \
    -e "s|CHANGE_ME_SANDBOX_KEY|${DIFY_SANDBOX_KEY}|g" \
    "$INSTALL_DIR/templates/dify-sandbox.env.template" >"$_tmp"
  mv "$_tmp" "$INSTALL_DIR/.dify-sandbox.env"
  chmod 600 "$INSTALL_DIR/.dify-sandbox.env"
  save_install_credential DIFY_SANDBOX_KEY "$DIFY_SANDBOX_KEY"
  info "Dify Sandbox 0.2.12 裸机组件已安装"
}

install_dify_python_deps() {
  dest="$1"
  if [ ! -d "$dest/api" ]; then
    return 1
  fi
  if [ -f "$INSTALL_DIR/.dify-install.env" ] \
    && grep -q '^DIFY_ROOTFS_MODE=1$' "$INSTALL_DIR/.dify-install.env" 2>/dev/null; then
    info "Dify API 使用官方镜像 rootfs，跳过宿主 uv/poetry install"
    return 0
  fi
  if dify_offline_deps_prebuilt "$dest"; then
    info "Dify API 依赖已预装（离线包），跳过 uv/poetry install"
    remove_macos_metadata_files "$dest" || return 1
    if ! env PATH="$dest/api/.venv/bin:$PATH" VIRTUAL_ENV="$dest/api/.venv" \
      "$dest/api/.venv/bin/python" -c \
      'import celery, cryptography, flask, numpy, psycopg2, pyarrow, redis; print("Dify native dependencies OK")'; then
      err "Dify 预构建 Python 依赖与当前系统 ABI 不兼容"
      return 1
    fi
    "$dest/api/.venv/bin/flask" --version >/dev/null 2>&1 || {
      err "Dify Flask 命令不可执行"
      return 1
    }
    "$dest/api/.venv/bin/celery" --version >/dev/null 2>&1 || {
      err "Dify Celery 命令不可执行"
      return 1
    }
    configure_postgresql_dify_auth
    sync_dify_db_password "$dest"
    if [ -x "$dest/api/.venv/bin/python" ]; then
      run_dify_migration "$dest" env PATH="$dest/api/.venv/bin:$PATH" VIRTUAL_ENV="$dest/api/.venv" \
        "$dest/api/.venv/bin/python" -m flask db upgrade || return 1
    elif dify_api_has_uv_lock "$dest"; then
      run_dify_migration "$dest" uv run flask db upgrade || return 1
    elif command -v poetry >/dev/null 2>&1; then
      run_dify_migration "$dest" poetry run flask db upgrade || return 1
    else
      err "Dify 离线包缺少可用的 Python 运行环境"
      return 1
    fi
    return 0
  fi
  if aicodeaudit_offline_install; then
    err "离线模式：Dify 包未预构建依赖。请用 BUILD_OFFLINE_DEPS=1 重新打包 dify-offline"
    return 1
  fi
  if ! ensure_python311_installed; then
    err "Dify API 需要 Python 3.11–3.12"
    return 1
  fi
  _py="$(resolve_python311_bin)" || {
    err "未找到 python3.11"
    return 1
  }
  if dify_api_has_uv_lock "$dest"; then
    if ! ensure_uv_installed; then
      err "未找到 uv，请先运行 install-runtime.sh"
      return 1
    fi
    ensure_dify_python_build_deps || warn "Dify Python 构建依赖未完全安装，uv sync 可能失败"
    info "Dify API 使用 Python: $_py (uv sync)"
    prepare_container_network
    if ! (cd "$dest/api" && env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
      -u ALL_PROXY -u all_proxy \
      uv sync --no-dev --python "$_py"); then
      err "uv sync 失败，见上方日志"
      return 1
    fi
  elif [ -f "$dest/api/poetry.lock" ]; then
    if ! command -v poetry >/dev/null 2>&1; then
      err "未找到 poetry，请先运行 install-runtime.sh"
      return 1
    fi
    info "Dify API 使用 Python: $_py (poetry)"
    if ! (cd "$dest/api" && poetry env use "$_py" && poetry install --no-root --no-interaction); then
      err "poetry install 失败，见上方日志"
      return 1
    fi
  else
    err "未找到 $dest/api/uv.lock 或 poetry.lock"
    return 1
  fi
  configure_postgresql_dify_auth
  sync_dify_db_password "$dest"
  if dify_api_has_uv_lock "$dest"; then
    run_dify_migration "$dest" uv run flask db upgrade || return 1
  else
    run_dify_migration "$dest" poetry run flask db upgrade || return 1
  fi
  return 0
}

install_dify_web_deps() {
  dest="$1"
  if [ ! -d "$dest/web" ]; then
    return 0
  fi
  if [ -f "$INSTALL_DIR/.dify-install.env" ] \
    && grep -q '^DIFY_ROOTFS_MODE=1$' "$INSTALL_DIR/.dify-install.env" 2>/dev/null; then
    info "Dify Web 使用官方镜像 rootfs，跳过宿主 pnpm build"
    return 0
  fi
  if dify_web_build_ready "$dest"; then
    info "Dify Web 构建产物已就绪，跳过 pnpm install/build"
    return 0
  fi
  if aicodeaudit_offline_install; then
    err "离线模式：Dify Web 未预构建。请用 BUILD_OFFLINE_DEPS=1 重新打包"
    return 1
  fi
  if dify_web_node_modules_ready "$dest"; then
    if ! ensure_node_dify; then
      err "Dify Web 需要 Node.js 22+ 与 pnpm"
      return 1
    fi
    info "检测到 Dify Web 依赖已存在，但缺少 .next/static，尝试本地补构建"
    info "Dify Web 使用 Node $(node -v) / pnpm $(pnpm -v 2>/dev/null | head -n1)"
    if ! (cd "$dest/web" && pnpm build); then
      err "pnpm build 失败"
      return 1
    fi
    if dify_web_build_ready "$dest"; then
      return 0
    fi
    err "pnpm build 完成后仍缺少 web/.next/static"
    return 1
  fi
  if ! ensure_node_dify; then
    err "Dify Web 需要 Node.js 22+ 与 pnpm"
    return 1
  fi
  info "Dify Web 使用 Node $(node -v) / pnpm $(pnpm -v 2>/dev/null | head -n1)"
  if ! (cd "$dest/web" && pnpm install --frozen-lockfile 2>/dev/null || pnpm install); then
    err "pnpm install 失败"
    return 1
  fi
  info "构建 Dify Web（pnpm build，首次较慢）..."
  if ! (cd "$dest/web" && pnpm build); then
    err "pnpm build 失败"
    return 1
  fi
  return 0
}

install_dify_full() {
  install_log_init
  if [ -z "${DIFY_DB_PASS:-}" ]; then
    DIFY_DB_PASS="$(random_install_password)"
  fi
  if [ -z "${DIFY_SECRET:-}" ]; then
    DIFY_SECRET="$(random_install_password)"
  fi
  [ -n "${DIFY_PLUGIN_DAEMON_KEY:-}" ] || DIFY_PLUGIN_DAEMON_KEY="$(random_install_password)"
  [ -n "${DIFY_INNER_API_KEY:-}" ] || DIFY_INNER_API_KEY="$(random_install_password)"
  [ -n "${DIFY_SANDBOX_KEY:-}" ] \
    || DIFY_SANDBOX_KEY="$(read_saved_install_credential DIFY_SANDBOX_KEY || true)"
  [ -n "${DIFY_SANDBOX_KEY:-}" ] || DIFY_SANDBOX_KEY="$(random_install_password)"
  [ -n "${DIFY_WEAVIATE_KEY:-}" ] \
    || DIFY_WEAVIATE_KEY="$(read_saved_install_credential DIFY_WEAVIATE_KEY || true)"
  [ -n "${DIFY_WEAVIATE_KEY:-}" ] || DIFY_WEAVIATE_KEY="$(random_install_password)"
  [ -n "${DIFY_CONSOLE_EMAIL:-}" ] \
    || DIFY_CONSOLE_EMAIL="$(read_saved_install_credential DIFY_EMAIL || true)"
  [ -n "${DIFY_CONSOLE_EMAIL:-}" ] || DIFY_CONSOLE_EMAIL="admin@aicodeaudit.local"
  [ -n "${DIFY_CONSOLE_PASSWORD:-}" ] \
    || DIFY_CONSOLE_PASSWORD="$(read_saved_install_credential DIFY_PASSWORD || true)"
  [ -n "${DIFY_CONSOLE_PASSWORD:-}" ] || DIFY_CONSOLE_PASSWORD="$(random_install_password)"
  ROOTFS_MODE_ACTIVE=0
  log_install_secret "Dify PostgreSQL" \
    "DB_USERNAME=dify" \
    "DB_PASSWORD=${DIFY_DB_PASS}"
  log_install_secret "Dify API" \
    "SECRET_KEY=${DIFY_SECRET}"
  log_install_secret "Dify plugin-daemon" \
    "PLUGIN_DAEMON_KEY=${DIFY_PLUGIN_DAEMON_KEY}" \
    "INNER_API_KEY_FOR_PLUGIN=${DIFY_INNER_API_KEY}"
  log_install_secret "Dify Sandbox" "SANDBOX_API_KEY=${DIFY_SANDBOX_KEY}"
  log_install_secret "Dify Weaviate" "WEAVIATE_API_KEY=${DIFY_WEAVIATE_KEY}"
  log_install_secret "Dify Console" \
    "DIFY_EMAIL=${DIFY_CONSOLE_EMAIL}" \
    "DIFY_PASSWORD=${DIFY_CONSOLE_PASSWORD}"
  save_install_credential DIFY_DB_HOST "127.0.0.1"
  save_install_credential DIFY_DB_PORT "5432"
  save_install_credential DIFY_DB_DATABASE "dify"
  save_install_credential DIFY_DB_USERNAME "dify"
  save_install_credential DIFY_DB_PASSWORD "$DIFY_DB_PASS"
  save_install_credential DIFY_SECRET_KEY "$DIFY_SECRET"
  save_install_credential DIFY_PLUGIN_DAEMON_KEY "$DIFY_PLUGIN_DAEMON_KEY"
  save_install_credential DIFY_INNER_API_KEY_FOR_PLUGIN "$DIFY_INNER_API_KEY"
  save_install_credential DIFY_SANDBOX_KEY "$DIFY_SANDBOX_KEY"
  save_install_credential DIFY_WEAVIATE_KEY "$DIFY_WEAVIATE_KEY"
  save_install_credential DIFY_EMAIL "$DIFY_CONSOLE_EMAIL"
  save_install_credential DIFY_PASSWORD "$DIFY_CONSOLE_PASSWORD"
  save_install_credential DIFY_CONSOLE_NAME "$DIFY_CONSOLE_NAME"
  save_install_credential DB_PASSWORD "$DIFY_DB_PASS"
  save_install_credential SECRET_KEY "$DIFY_SECRET"
  save_install_credential PLUGIN_DAEMON_KEY "$DIFY_PLUGIN_DAEMON_KEY"
  save_install_credential INNER_API_KEY_FOR_PLUGIN "$DIFY_INNER_API_KEY"
  save_install_credential SANDBOX_API_KEY "$DIFY_SANDBOX_KEY"
  save_install_credential WEAVIATE_API_KEY "$DIFY_WEAVIATE_KEY"

  printf '%s\n' "ai_enabled=1" >"$MARKER_FILE"
  ver="$(read_dify_version)"
  [ -z "$ver" ] && ver="$DEFAULT_DIFY_VERSION"
  dest="$(read_dify_install_dir)"
  info "Dify 版本: $ver  目录: $dest"

  install_dify_middleware || return 1
  initialize_dify_plugin_database || return 1
  if dify_rootfs_bundle_complete >/dev/null 2>&1; then
    ROOTFS_MODE_ACTIVE=1
    install_dify_rootfs_bundle "$dest" || return 1
  else
    clone_dify "$ver" "$dest" || return 1
    write_dify_env "$dest"
    _effective_db_pass="$(grep -E '^[[:space:]]*DB_PASSWORD=' "$dest/api/.env" 2>/dev/null | tail -n1 \
      | sed 's/^[[:space:]]*DB_PASSWORD=//' | tr -d '\r' \
      | sed 's/[[:space:]]+#.*$//' | sed "s/^['\"]//;s/['\"]$//")"
    if [ -n "$_effective_db_pass" ]; then
      DIFY_DB_PASS="$_effective_db_pass"
      save_install_credential DIFY_DB_PASSWORD "$DIFY_DB_PASS"
      save_install_credential DB_PASSWORD "$DIFY_DB_PASS"
    fi
    install_dify_python_deps "$dest"
    install_dify_web_deps "$dest"
    install_dify_plugin_daemon "$dest"
    install_dify_sandbox "$dest"
  fi

  {
    printf 'DIFY_DB_PASSWORD=%s\n' "$DIFY_DB_PASS"
    printf 'DIFY_PLUGIN_DAEMON_KEY=%s\n' "$DIFY_PLUGIN_DAEMON_KEY"
    printf 'DIFY_INNER_API_KEY=%s\n' "$DIFY_INNER_API_KEY"
    printf 'DIFY_SANDBOX_KEY=%s\n' "$DIFY_SANDBOX_KEY"
    printf 'DIFY_WEAVIATE_KEY=%s\n' "$DIFY_WEAVIATE_KEY"
    printf 'DIFY_EMAIL='
    shell_quote_value "$DIFY_CONSOLE_EMAIL"
    printf '\n'
    printf 'DIFY_PASSWORD='
    shell_quote_value "$DIFY_CONSOLE_PASSWORD"
    printf '\n'
    printf 'DIFY_CONSOLE_NAME='
    shell_quote_value "$DIFY_CONSOLE_NAME"
    printf '\n'
    printf 'DIFY_ROOTFS_MODE=%s\n' "$ROOTFS_MODE_ACTIVE"
    printf 'DIFY_INSTALL_DIR=%s\n' "$dest"
    printf 'DIFY_PUBLIC_HOST=%s\n' "$(resolve_dify_public_host)"
    _py="$(resolve_python311_bin 2>/dev/null || true)"
    [ -n "$_py" ] && printf 'DIFY_PYTHON=%s\n' "$_py"
  } >"$INSTALL_DIR/.dify-install.env"
  info "Dify 裸机组件已安装（启动: sh install/native/start-dify.sh）"
  return 0
}

if [ "${AICODEAUDIT_WIZARD:-}" = "1" ] || [ $# -eq 0 ]; then
  install_dify_full
else
  install_dify_full "$@"
fi
