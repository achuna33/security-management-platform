# 安装随机凭据与日志（需已设置 INSTALL_DIR）

INSTALL_LOG_FILE="${INSTALL_DIR}/.logs/install.log"

install_log_init() {
  _dir="$(dirname "$INSTALL_LOG_FILE")"
  mkdir -p "$_dir"
  if [ ! -f "$INSTALL_LOG_FILE" ]; then
    {
      printf '# AICodeaudit native install log\n'
      printf '# 含自动生成的数据库密码，请妥善保管（权限 600）\n'
      printf '# started: %s\n\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date)"
    } >>"$INSTALL_LOG_FILE"
  fi
  umask 077
  chmod 600 "$INSTALL_LOG_FILE" 2>/dev/null || true
}

random_install_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 24 | tr -d '/+=' | head -c 24
    return 0
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    date +%s.%N 2>/dev/null | sha256sum | awk '{print substr($1,1,24)}'
    return 0
  fi
  date +%s.%N 2>/dev/null | shasum -a 256 2>/dev/null | awk '{print substr($1,1,24)}'
}

# log_install_secret "MySQL" "MYSQL_USER=root" "MYSQL_PASSWORD=..."
log_install_secret() {
  _component="$1"
  shift
  install_log_init
  {
    printf '\n[%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date)" "$_component"
    while [ $# -gt 0 ]; do
      printf '%s\n' "$1"
      shift
    done
  } >>"$INSTALL_LOG_FILE"
  printf '\033[1;34m[INFO]\033[0m %s 随机凭据已写入 %s\n' "$_component" "$INSTALL_LOG_FILE"
}
