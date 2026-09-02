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

# 离线优先：third-party/dify-offline-<ver>.tar.gz 或已解压目录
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
    if [ -d "$d/docker" ] || [ -d "$d/api" ]; then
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
    "$ROOT_DIR/third-party/dify-offline-"*.tar.gz \
    "$ROOT_DIR/dify-offline-"*.tar.gz \
    "$ROOT_DIR/../dify-offline-"*.tar.gz
  do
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
  printf '[INFO] 解压 Dify 离线包: %s\n' "$tarball"
  tar -xzf "$tarball" -C "$tmp"
  src="$(find "$tmp" -maxdepth 3 -type d -name docker 2>/dev/null | head -n1 | sed 's|/docker$||')"
  if [ -z "$src" ] || [ ! -d "$src" ]; then
    src="$(find "$tmp" -maxdepth 3 -type d -name api 2>/dev/null | head -n1 | sed 's|/api$||')"
  fi
  if [ -z "$src" ] || { [ ! -d "$src/docker" ] && [ ! -d "$src/api" ]; }; then
    echo "[ERR] 离线包内未找到有效 Dify 目录（需含 docker/ 或 api/）" >&2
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
  printf '[INFO] 已从离线包安装 Dify -> %s\n' "$dest"
  return 0
}

install_dify_from_offline() {
  version="$1"
  install_dir="$2"

  # 目标已就绪
  if [ -d "${install_dir}/docker" ] || [ -d "${install_dir}/api" ]; then
    printf '[INFO] Dify 目录已存在: %s\n' "$install_dir"
    return 0
  fi

  offline_dir="$(find_dify_offline_dir "$version" || true)"
  if [ -n "${offline_dir:-}" ]; then
    if [ "$offline_dir" = "$install_dir" ]; then
      printf '[INFO] 使用已有 Dify 目录: %s\n' "$install_dir"
      return 0
    fi
    printf '[INFO] 使用离线 Dify 目录: %s -> %s\n' "$offline_dir" "$install_dir"
    mkdir -p "$(dirname "$install_dir")"
    cp -R "$offline_dir" "$install_dir"
    return 0
  fi

  offline_tar="$(find_dify_offline_tarball "$version" || true)"
  if [ -n "${offline_tar:-}" ] && [ -f "$offline_tar" ]; then
    extract_dify_offline_tarball "$offline_tar" "$install_dir" || return 1
    return 0
  fi

  return 1
}

sync_official_dify_repo() {
  version="$1"
  install_dir="$2"

  # 离线优先（发布包内 third-party/dify-offline-*.tar.gz）
  if install_dify_from_offline "$version" "$install_dir"; then
    return 0
  fi

  if [ ! -d "${install_dir}/.git" ]; then
    if ! command -v git >/dev/null 2>&1; then
      echo "[ERR] 未找到离线包 third-party/dify-offline-${version}.tar.gz，且本机无 git" >&2
      return 1
    fi
    printf '[INFO] 未找到离线包，克隆官方 Dify %s -> %s\n' "$version" "$install_dir"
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
