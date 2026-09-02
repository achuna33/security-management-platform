# 安装步骤状态（install/native/.install-status）
# 需已设置 INSTALL_DIR

STATUS_FILE="${INSTALL_DIR}/.install-status"

install_status_set() {
  _key="$1"
  _val="$2"
  _tmp="${STATUS_FILE}.tmp.$$"
  (
    umask 077
    touch "$STATUS_FILE" 2>/dev/null || true
    if [ -f "$STATUS_FILE" ]; then
      grep -v "^${_key}=" "$STATUS_FILE" 2>/dev/null >"$_tmp" || true
    else
      : >"$_tmp"
    fi
    printf '%s=%s\n' "$_key" "$_val" >>"$_tmp"
    mv "$_tmp" "$STATUS_FILE"
  )
}

install_status_get() {
  _key="$1"
  if [ ! -f "$STATUS_FILE" ]; then
    return 1
  fi
  _val="$(grep "^${_key}=" "$STATUS_FILE" 2>/dev/null | tail -n1 | cut -d= -f2-)"
  [ -n "$_val" ] || return 1
  printf '%s' "$_val"
}

install_status_is_failed() {
  install_status_get "$1" 2>/dev/null | grep -qx fail
}

install_status_list_failed() {
  if [ ! -f "$STATUS_FILE" ]; then
    return 0
  fi
  grep '=fail$' "$STATUS_FILE" 2>/dev/null | cut -d= -f1
}

install_status_summary() {
  if [ ! -f "$STATUS_FILE" ]; then
    return 0
  fi
  while IFS= read -r _line; do
    [ -n "$_line" ] || continue
    _k="${_line%%=*}"
    _v="${_line#*=}"
    case "$_v" in
      ok) printf '  [OK] %s\n' "$_k" ;;
      fail) printf '  [FAIL] %s\n' "$_k" ;;
      skip) printf '  [SKIP] %s\n' "$_k" ;;
    esac
  done <"$STATUS_FILE"
}
