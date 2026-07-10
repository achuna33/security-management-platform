# 从官方 GitHub 安装/同步 Dify（由 install.sh 引用，勿单独执行）
# 版本以 .env 中 DIFY_VERSION 为准（默认 1.11.4，对应当前项目验证的 Dify 镜像版本）

DIFY_REPO_URL="${DIFY_REPO_URL:-https://github.com/langgenius/dify.git}"
DEFAULT_DIFY_VERSION="${DEFAULT_DIFY_VERSION:-1.11.4}"

dify_trim_spaces() {
  printf '%s' "$1" | tr -d ' \t\r\n'
}

dify_read_env() {
  key="$1"
  file="${ROOT_DIR}/.env"
  if [ ! -f "$file" ]; then
    return 1
  fi
  grep -E "^[[:space:]]*${key}=" "$file" 2>/dev/null | tail -n1 \
    | sed -E "s/^[[:space:]]*${key}=//" | tr -d '\r' \
    | sed -E 's/[[:space:]]+#.*$//' \
    | sed -E 's/^["'\'']|["'\'']$//g'
}

dify_set_env() {
  key="$1"
  value="$2"
  file="${ROOT_DIR}/.env"
  tmp="$(mktemp)"
  if [ -f "$file" ]; then
    grep -vE "^[[:space:]]*${key}=" "$file" >"$tmp" || true
  fi
  printf '%s=%s\n' "$key" "$value" >>"$tmp"
  mv "$tmp" "$file"
}

dify_set_key_in_file() {
  file="$1"
  key="$2"
  value="$3"
  tmp="$(mktemp)"
  if [ -f "$file" ]; then
    grep -vE "^[[:space:]]*${key}=" "$file" >"$tmp" || true
  fi
  printf '%s=%s\n' "$key" "$value" >>"$tmp"
  mv "$tmp" "$file"
}

dify_normalize_path() {
  p="$1"
  case "$p" in
    /*) ;;
    *) p="${ROOT_DIR}/${p}" ;;
  esac
  dir="$(cd "$(dirname "$p")" 2>/dev/null && pwd)" || dir="$(dirname "$p")"
  base="$(basename "$p")"
  echo "${dir}/${base}"
}

# 将绝对路径写回 .env 时尽量保持相对仓库根的路径
dify_to_env_path() {
  abs="$1"
  rel="${abs#"${ROOT_DIR}/"}"
  if [ "$rel" != "$abs" ]; then
    echo "$rel"
  else
    echo "$abs"
  fi
}

dify_random_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif command -v sha256sum >/dev/null 2>&1; then
    date +%s | sha256sum | awk '{print substr($1,1,64)}'
  else
    date +%s | shasum -a 256 2>/dev/null | awk '{print substr($1,1,64)}'
  fi
}

docker_named_volume_exists() {
  suffix="$1"
  docker volume ls -q 2>/dev/null | grep -E "(^|_)${suffix}$" | head -n1
}

validate_dify_docker_dir() {
  dir_rel="$1"
  dir="$(dify_normalize_path "$dir_rel")"
  if [ ! -f "${dir}/docker-compose.yaml" ] && [ ! -f "${dir}/docker-compose.yml" ]; then
    echo "[ERR] DIFY_DOCKER_DIR 无效（缺少 compose 文件）: ${dir}" >&2
    return 1
  fi
  return 0
}

ensure_dify_docker_env() {
  docker_dir="$1"
  env_file="${docker_dir}/.env"
  example="${docker_dir}/.env.example"
  just_created=0

  if [ ! -f "$env_file" ] && [ -f "$example" ]; then
    cp "$example" "$env_file"
    just_created=1
    printf '[INFO] 已从 .env.example 创建 Dify .env\n'
  fi

  if [ ! -f "$env_file" ]; then
    return 0
  fi

  sk="$(grep -E '^[[:space:]]*SECRET_KEY=' "$env_file" 2>/dev/null | tail -n1 \
    | sed -E 's/^[[:space:]]*SECRET_KEY=//' | tr -d '\r' \
    | sed -E 's/^["'\'']|["'\'']$//g')"
  case "$sk" in
    '')
      need_sk=1
      ;;
    *change*|*placeholder*|*your-secret*)
      need_sk=1
      ;;
    *)
      need_sk=0
      ;;
  esac
  if [ "$just_created" -eq 1 ] || [ "$need_sk" -eq 1 ]; then
    dify_set_key_in_file "$env_file" "SECRET_KEY" "sk-$(dify_random_hex)"
    printf '[INFO] 已生成随机 Dify SECRET_KEY\n'
  fi
}

warn_dify_env_missing_keys() {
  docker_dir="$1"
  env_file="${docker_dir}/.env"
  example="${docker_dir}/.env.example"
  missing=""

  if [ ! -f "$env_file" ] || [ ! -f "$example" ]; then
    return 0
  fi

  while IFS= read -r line || [ -n "$line" ]; do
    line_trim="$(printf '%s' "$line" | sed 's/^[[:space:]]*//')"
    case "$line_trim" in
      ''|'#'*) continue ;;
    esac
    key="${line%%=*}"
    key="$(printf '%s' "$key" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [ -z "$key" ]; then
      continue
    fi
    if ! grep -qE "^[[:space:]]*${key}=" "$env_file" 2>/dev/null; then
      missing="${missing}${missing:+ }${key}"
    fi
  done <"$example"

  if [ -n "$missing" ]; then
    printf '[WARN] Dify .env 缺少新版 .env.example 中的变量: %s\n' "$missing"
    printf '[WARN] 升级 Dify 后请核对 %s/.env.example 并补全配置\n' "$docker_dir"
  fi
}

sync_official_dify_repo() {
  version="$1"
  install_dir="$2"

  if [ ! -d "${install_dir}/.git" ]; then
    printf '[INFO] 克隆官方 Dify %s -> %s\n' "$version" "$install_dir"
    git clone --depth 1 --branch "$version" "$DIFY_REPO_URL" "$install_dir"
    return $?
  fi

  printf '[INFO] 同步官方 Dify 到版本 %s (%s)\n' "$version" "$install_dir"
  if ! git -C "$install_dir" fetch origin "refs/tags/${version}:refs/tags/${version}" --force --depth 1 2>/dev/null; then
    git -C "$install_dir" fetch origin tag "$version" --force --depth 1 2>/dev/null \
      || git -C "$install_dir" fetch --tags --force --depth 1 origin
  fi
  if ! git -C "$install_dir" checkout -f "$version"; then
    echo "[ERR] 无法 checkout Dify ${version}；可删除 ${install_dir} 后重试" >&2
    return 1
  fi
  return 0
}

ensure_official_dify() {
  version="$(dify_read_env DIFY_VERSION || true)"
  if [ -z "$version" ]; then
    version="$DEFAULT_DIFY_VERSION"
  fi

  install_dir_rel="$(dify_read_env DIFY_INSTALL_DIR || true)"
  if [ -z "$install_dir_rel" ]; then
    install_dir_rel="../dify"
  fi

  install_dir="$(dify_normalize_path "$install_dir_rel")"
  docker_dir="${install_dir}/docker"

  if ! command -v git >/dev/null 2>&1; then
    echo "[ERR] 需要 git 以拉取官方 Dify" >&2
    return 1
  fi

  sync_official_dify_repo "$version" "$install_dir" || return 1

  if ! validate_dify_docker_dir "$(dify_to_env_path "$docker_dir")"; then
    echo "[ERR] 官方 Dify 目录无效: ${docker_dir}（tag ${version}）" >&2
    return 1
  fi

  ensure_dify_docker_env "$docker_dir"
  warn_dify_env_missing_keys "$docker_dir"

  dify_set_env DIFY_VERSION "$version"
  dify_set_env DIFY_INSTALL_DIR "$(dify_to_env_path "$install_dir")"
  dify_set_env DIFY_DOCKER_DIR "$(dify_to_env_path "$docker_dir")"

  echo "$docker_dir"
}
