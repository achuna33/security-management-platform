# 安装步骤重试（需 source prompt-common.sh 与 install-status.sh）

retry_err() {
  printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2
}

retry_warn() {
  printf '\033[1;33m[WARN]\033[0m %s\n' "$*"
}

run_step_with_retry() {
  # 用法: run_step_with_retry <step_key> <显示名> <命令...>
  _step="$1"
  _label="$2"
  shift 2
  _attempt=0

  while :; do
    _attempt=$((_attempt + 1))
    if "$@"; then
      install_status_set "$_step" ok
      return 0
    fi
    install_status_set "$_step" fail

    if prompt_noninteractive; then
      _max="${AICODEAUDIT_RETRY_MAX:-3}"
      if [ "$_attempt" -ge "$_max" ]; then
        retry_err "$_label 安装失败（已重试 $_max 次）"
        return 1
      fi
      retry_warn "$_label 安装失败，自动重试 ($_attempt/$_max)..."
      continue
    fi

    if ! prompt_yes_no "$_label 安装失败，是否重新安装" "y"; then
      retry_err "$_label 已跳过（可稍后执行: sh install/native/retry-install.sh $_step）"
      return 1
    fi
  done
}
