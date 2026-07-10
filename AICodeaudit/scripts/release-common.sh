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
