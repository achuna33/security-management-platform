#!/bin/sh
# Dify 裸机全栈安装（PostgreSQL + Redis + Weaviate + 源码）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/prompt-common.sh"
. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"
. "$INSTALL_DIR/lib/install-secrets.sh"

DIFY_REPO="${DIFY_REPO:-https://github.com/langgenius/dify.git}"
DEFAULT_DIFY_VERSION="${DEFAULT_DIFY_VERSION:-1.11.4}"
MARKER_FILE="$INSTALL_DIR/.install-ai-enabled"
WEAVIATE_VERSION="${WEAVIATE_VERSION:-1.27.0}"
DIFY_DB_PASS="${DIFY_DB_PASS:-}"
DIFY_SECRET="${DIFY_SECRET:-}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

if [ $# -gt 0 ] && [ "${AICODEAUDIT_WIZARD:-}" != "1" ]; then
  warn "请通过 install/native/install.sh 运行"
  exit 1
fi

detect_install_layout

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
  run_privileged su - postgres -c "psql -c \"ALTER USER dify WITH PASSWORD '${_pass}';\"" 2>/dev/null || true
}

install_redis_rhel() {
  pm="$1"
  run_privileged "$pm" install -y redis || return 1
  run_privileged systemctl enable --now redis 2>/dev/null || true
}

install_weaviate_binary() {
  if port_open 8080; then
    info "Weaviate 8080 已监听"
    return 0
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
    sed "s|ROOT_DIR_PLACEHOLDER|$ROOT_DIR|g" "$INSTALL_DIR/templates/weaviate.service" \
      | run_privileged tee /etc/systemd/system/weaviate.service >/dev/null
    run_privileged systemctl daemon-reload
    enable_start_systemd weaviate.service
  else
    run_privileged /opt/weaviate/weaviate --host 0.0.0.0 --port 8080 --scheme http >/var/log/weaviate.log 2>&1 &
  fi
  wait_port 8080 "Weaviate" 30 || warn "Weaviate 未就绪"
}

install_dify_middleware() {
  pkg="$(detect_pkg)"
  info "── 安装 Dify 中间件 ──"
  prepare_container_network
  case "$pkg" in
    dnf|yum)
      install_postgresql_rhel "$pkg" || return 1
      install_redis_rhel "$pkg" || return 1
      install_weaviate_binary || warn "Weaviate 安装失败，Dify 知识库可能不可用"
      ;;
    apt)
      run_privileged apt-get update
      run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql redis-server
      run_privileged systemctl enable --now postgresql redis-server 2>/dev/null || true
      install_weaviate_binary || true
      ;;
    brew)
      run_brew install postgresql@15 redis
      run_brew services start postgresql@15 redis
      install_weaviate_binary || true
      ;;
    *)
      warn "请手动安装 PostgreSQL / Redis / Weaviate"
      return 1
      ;;
  esac
  return 0
}

# 优先使用离线包，避免生产机访问 GitHub
# 查找顺序：已有目录 → 旁路/包内解压目录 → 旁路/包内 tar.gz → git clone
find_dify_offline_dir() {
  ver="$1"
  for d in \
    "$ROOT_DIR/dify" \
    "$ROOT_DIR/dify-offline-${ver}" \
    "$ROOT_DIR/../dify" \
    "$ROOT_DIR/../dify-offline-${ver}" \
    "$ROOT_DIR/third-party/dify" \
    "$ROOT_DIR/third-party/dify-offline-${ver}"
  do
    if [ -d "$d/api" ]; then
      printf '%s\n' "$d"
      return 0
    fi
  done
  return 1
}

find_dify_offline_tarball() {
  ver="$1"
  for f in \
    "$ROOT_DIR/dify-offline-${ver}.tar.gz" \
    "$ROOT_DIR/../dify-offline-${ver}.tar.gz" \
    "$ROOT_DIR/third-party/dify-offline-${ver}.tar.gz" \
    "$ROOT_DIR/dify-offline-"*.tar.gz \
    "$ROOT_DIR/../dify-offline-"*.tar.gz
  do
    # 通配无匹配时字面量保留，需判断真实文件
    if [ -f "$f" ]; then
      printf '%s\n' "$f"
      return 0
    fi
  done
  return 1
}

extract_dify_offline_tarball() {
  tarball="$1"
  dest="$2"
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/dify-offline.XXXXXX")"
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
    return 0
  fi
  if [ -d "$dest/.git" ]; then
    info "Dify 目录已存在: $dest"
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
    return 0
  fi

  # 旁路 tar.gz
  offline_tar="$(find_dify_offline_tarball "$ver" || true)"
  if [ -n "${offline_tar:-}" ] && [ -f "$offline_tar" ]; then
    extract_dify_offline_tarball "$offline_tar" "$dest" || return 1
    return 0
  fi

  # 最后才走 GitHub
  command -v git >/dev/null 2>&1 || { err "需要 git，或提供离线包 dify-offline-${ver}.tar.gz"; return 1; }
  info "未找到离线包，从 GitHub 克隆 Dify ${ver} -> ${dest}"
  if ! git clone --depth 1 --branch "refs/tags/${ver}" "$DIFY_REPO" "$dest" 2>/dev/null; then
    git clone --depth 1 "$DIFY_REPO" "$dest" || return 1
    (cd "$dest" && git fetch --depth 1 origin "refs/tags/${ver}:refs/tags/${ver}" \
      && git checkout "$ver") || return 1
  fi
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
    info "保留已有 $api_env"
    return 0
  fi
  sed \
    -e "s|CHANGE_ME_SECRET|${DIFY_SECRET}|g" \
    -e "s|CHANGE_ME_DB|${DIFY_DB_PASS}|g" \
    "$tpl" >"$api_env"
  info "已生成 $api_env"
}

install_dify_python_deps() {
  dest="$1"
  if [ ! -d "$dest/api" ]; then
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
    (cd "$dest/api" && uv run flask db upgrade) 2>/dev/null \
      || warn "flask db upgrade 未成功（首次启动可能仍需迁移）"
  else
    (cd "$dest/api" && poetry run flask db upgrade) 2>/dev/null \
      || warn "flask db upgrade 未成功（首次启动可能仍需迁移）"
  fi
  return 0
}

install_dify_web_deps() {
  dest="$1"
  if [ ! -d "$dest/web" ]; then
    return 0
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
  log_install_secret "Dify PostgreSQL" \
    "DB_USERNAME=dify" \
    "DB_PASSWORD=${DIFY_DB_PASS}"
  log_install_secret "Dify API" \
    "SECRET_KEY=${DIFY_SECRET}"

  printf '%s\n' "ai_enabled=1" >"$MARKER_FILE"
  ver="$(read_dify_version)"
  [ -z "$ver" ] && ver="$DEFAULT_DIFY_VERSION"
  dest="$(read_dify_install_dir)"
  info "Dify 版本: $ver  目录: $dest"

  install_dify_middleware || warn "中间件安装未完全成功"
  clone_dify "$ver" "$dest" || return 1
  write_dify_env "$dest"
  install_dify_python_deps "$dest"
  install_dify_web_deps "$dest"

  {
    printf 'DIFY_DB_PASSWORD=%s\n' "$DIFY_DB_PASS"
    printf 'DIFY_INSTALL_DIR=%s\n' "$dest"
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
