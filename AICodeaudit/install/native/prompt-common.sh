# 交互提示（由 install/native/*.sh source，勿直接执行）

prompt_noninteractive() {
  [ "${AICODEAUDIT_NONINTERACTIVE:-}" = "1" ]
}

prompt_has_tty() {
  if prompt_noninteractive; then
    return 1
  fi
  [ -t 0 ] 2>/dev/null
}

prompt_read_line() {
  _ans=""
  if prompt_noninteractive; then
    :
  elif prompt_has_tty; then
    IFS= read -r _ans </dev/tty 2>/dev/null || _ans=""
  else
    IFS= read -r _ans 2>/dev/null || _ans=""
  fi
  printf '%s' "$_ans"
}

prompt_yes_no() {
  # 用法: prompt_yes_no "问题" [default_y|n]
  # 返回 0=是 1=否
  _msg="$1"
  _default="${2:-n}"
  if prompt_noninteractive; then
    case "$_default" in
      y|Y) return 0 ;;
      *) return 1 ;;
    esac
  fi
  if [ "$_default" = "y" ] || [ "$_default" = "Y" ]; then
    _hint="[Y/n]"
  else
    _hint="[y/N]"
  fi
  printf '%s %s ' "$_msg" "$_hint" >&2
  _ans="$(prompt_read_line)"
  if [ -z "$_ans" ]; then
    _ans="$_default"
  fi
  case "$_ans" in
    y|Y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

prompt_continue() {
  if prompt_noninteractive; then
    return 0
  fi
  _msg="${1:-按 Enter 继续...}"
  printf '%s' "$_msg " >&2
  prompt_read_line >/dev/null || true
  return 0
}

# 用法: val="$(prompt_text "提示" [默认值])"
prompt_text() {
  _msg="$1"
  _default="${2:-}"
  if [ -n "$_default" ]; then
    printf '%s [%s] ' "$_msg" "$_default" >&2
  else
    printf '%s ' "$_msg" >&2
  fi
  _ans="$(prompt_read_line)"
  if [ -z "$_ans" ] && [ -n "$_default" ]; then
    _ans="$_default"
  fi
  printf '%s' "$_ans"
}

# 用法: val="$(prompt_password "提示")"（输入不回显）
prompt_password() {
  _msg="$1"
  printf '%s ' "$_msg" >&2
  if prompt_has_tty; then
    stty -echo </dev/tty 2>/dev/null || true
    _ans="$(prompt_read_line)"
    stty echo </dev/tty 2>/dev/null || true
    printf '\n' >&2
  else
    _ans="$(prompt_read_line)"
  fi
  printf '%s' "$_ans"
}
