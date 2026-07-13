# 发布脚本共享函数（请使用 . ./scripts/release-common.sh 加载）

release_root_dir() {
  cd "$(dirname "$0")/.." && pwd
}

read_pom_version() {
  pom="$1"
  awk '
    /<artifactId>code-audit-backend<\/artifactId>/ { found=1; next }
    found && /<version>/ {
      gsub(/.*<version>|<\/version>.*/, "")
      print
      exit
    }
  ' "$pom"
}

# v1.0.0 -> 1.0.0
normalize_release_version() {
  ver="$1"
  case "$ver" in
    v*) ver="${ver#v}" ;;
  esac
  echo "$ver"
}

resolve_release_version() {
  if [ -n "${RELEASE_VERSION:-}" ]; then
    normalize_release_version "$RELEASE_VERSION"
    return
  fi
  if [ -n "${GITHUB_REF_NAME:-}" ]; then
    normalize_release_version "$GITHUB_REF_NAME"
    return
  fi
  root="$(release_root_dir)"
  read_pom_version "$root/backend/pom.xml"
}

release_git_sha() {
  root="${1:-$(release_root_dir)}"
  if command -v git >/dev/null 2>&1 && git -C "$root" rev-parse --short HEAD >/dev/null 2>&1; then
    git -C "$root" rev-parse --short HEAD
  else
    echo "unknown"
  fi
}

release_build_time() {
  date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S'
}

write_sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}' >"${file}.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}' >"${file}.sha256"
  else
    echo "[ERR] 需要 sha256sum 或 shasum" >&2
    return 1
  fi
}

release_info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
release_err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

# 读取 .env.example 中的 DIFY_VERSION（默认 1.11.4）
release_dify_version() {
  root="${1:-$(release_root_dir)}"
  if [ -n "${DIFY_VERSION:-}" ]; then
    printf '%s\n' "$DIFY_VERSION"
    return
  fi
  if [ -f "$root/.env.example" ]; then
    ver="$(grep -E '^[[:space:]]*DIFY_VERSION=' "$root/.env.example" 2>/dev/null | tail -n1 \
      | sed -E 's/^[[:space:]]*DIFY_VERSION=//' | tr -d '\r' | sed -E 's/^["'\'']|["'\'']$//g')"
    if [ -n "$ver" ]; then
      printf '%s\n' "$ver"
      return
    fi
  fi
  printf '%s\n' "1.11.4"
}

# 将 third-party/dify-offline-*.tar.gz 复制到发布暂存目录
release_copy_dify_offline() {
  root="$1"
  staging="$2"
  ver="$(release_dify_version "$root")"
  src="$root/third-party/dify-offline-${ver}.tar.gz"
  mkdir -p "$staging/third-party"
  if [ -f "$src" ]; then
    cp "$src" "$staging/third-party/"
    if [ -f "${src}.sha256" ]; then
      cp "${src}.sha256" "$staging/third-party/"
    fi
    release_info "已打入 Dify 离线包: third-party/dify-offline-${ver}.tar.gz"
    return 0
  fi
  # 通配兜底
  found="$(ls "$root"/third-party/dify-offline-*.tar.gz 2>/dev/null | head -n1 || true)"
  if [ -n "$found" ] && [ -f "$found" ]; then
    cp "$found" "$staging/third-party/"
    release_info "已打入 Dify 离线包: $(basename "$found")"
    return 0
  fi
  release_info "未找到 Dify 离线包（可选）。生成: sh scripts/pack-dify-offline.sh"
  touch "$staging/third-party/.gitkeep"
  return 0
}

# 将 CodeQL 离线 zip 打入 third-party/（默认 Linux 服务器包；INCLUDE_ALL_CODEQL=1 打入全部）
release_copy_codeql_offline() {
  root="$1"
  staging="$2"
  mkdir -p "$staging/third-party"
  copied=0
  if [ "${INCLUDE_ALL_CODEQL:-0}" = "1" ]; then
    for f in codeql-linux64.zip codeql-osx64.zip codeql-win64.zip codeql-cli.zip; do
      if [ -f "$root/third-party/$f" ]; then
        cp "$root/third-party/$f" "$staging/third-party/"
        release_info "已打入 CodeQL: third-party/$f"
        copied=1
      fi
    done
  else
    # 服务器部署默认 Linux x64
    for f in codeql-linux64.zip codeql-cli.zip; do
      if [ -f "$root/third-party/$f" ]; then
        cp "$root/third-party/$f" "$staging/third-party/"
        release_info "已打入 CodeQL: third-party/$f"
        copied=1
        break
      fi
    done
  fi
  if [ "$copied" -eq 0 ]; then
    release_info "未找到 CodeQL zip（可选）。请将 codeql-linux64.zip 放到 third-party/"
  fi
  if [ -f "$root/third-party/README.md" ]; then
    cp "$root/third-party/README.md" "$staging/third-party/"
  fi
  return 0
}
