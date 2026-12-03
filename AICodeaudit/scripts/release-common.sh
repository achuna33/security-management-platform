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
    LC_ALL=C LANG=C sha256sum "$file" | awk '{print $1}' >"${file}.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    LC_ALL=C LANG=C shasum -a 256 "$file" | awk '{print $1}' >"${file}.sha256"
  else
    echo "[ERR] 需要 sha256sum 或 shasum" >&2
    return 1
  fi
}

release_info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
release_err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

release_target_arch() {
  _arch="${TARGET_ARCH:-$(uname -m 2>/dev/null || true)}"
  case "$_arch" in
    x86_64|amd64) printf '%s\n' x86_64 ;;
    aarch64|arm64) printf '%s\n' aarch64 ;;
    *) printf '%s\n' "$_arch" ;;
  esac
}

release_target_runtime_tag() {
  printf '%s\n' "${TARGET_RUNTIME_TAG:-}"
}

release_rpm_tree_matches_target() {
  _dir="$1"
  _arch="$(release_target_arch)"
  case "$_arch" in
    aarch64)
      find "$_dir" -maxdepth 2 -type f -name '*.x86_64.rpm' -print -quit 2>/dev/null | grep -q . \
        && return 1
      find "$_dir" -maxdepth 2 -type f -name '*.aarch64.rpm' -print -quit 2>/dev/null | grep -q .
      ;;
    x86_64)
      find "$_dir" -maxdepth 2 -type f -name '*.aarch64.rpm' -print -quit 2>/dev/null | grep -q . \
        && return 1
      find "$_dir" -maxdepth 2 -type f -name '*.x86_64.rpm' -print -quit 2>/dev/null | grep -q .
      ;;
    *)
      return 1
      ;;
  esac
}

release_copy_mysql_tree() {
  src_dir="$1"
  staging="$2"
  release_rpm_tree_matches_target "$src_dir/runtime-rpms" || return 1
  dir_name="$(basename "$src_dir")"
  copied=0
  mkdir -p "$staging/third-party/$dir_name"
  if [ -d "$src_dir/runtime-rpms" ]; then
    mkdir -p "$staging/third-party/$dir_name/runtime-rpms"
    cp "$src_dir"/runtime-rpms/*.rpm "$staging/third-party/$dir_name/runtime-rpms/" 2>/dev/null || true
    if [ -d "$src_dir/runtime-rpms/repodata" ]; then
      cp -R "$src_dir/runtime-rpms/repodata" "$staging/third-party/$dir_name/runtime-rpms/"
    fi
    if ls "$staging/third-party/$dir_name/runtime-rpms"/*.rpm >/dev/null 2>&1; then
      release_info "已打入 MySQL runtime-rpms: third-party/$dir_name/runtime-rpms/"
      copied=1
    fi
  fi
  if [ "${INCLUDE_MYSQL_TAR:-0}" = "1" ]; then
    for f in "$src_dir"/*.runtime-rpms.tar "$src_dir"/*.rpm-bundle.tar "$src_dir"/checksums.sha256; do
      [ -f "$f" ] || continue
      cp "$f" "$staging/third-party/$dir_name/"
      release_info "已额外打入 MySQL 归档: third-party/$dir_name/$(basename "$f")"
    done
  fi
  [ "$copied" -eq 1 ]
}

# 将所有已下载的离线资源打入发布包。
# 仅排除构建缓存与 Docker 镜像；这些不是裸机安装依赖。
release_copy_all_offline_assets() {
  root="$1"
  staging="$2"
  src="$root/third-party"
  dest="$staging/third-party"
  [ -d "$src" ] || {
    release_info "未找到 third-party/，无法复制全量离线资源"
    return 1
  }
  mkdir -p "$dest"
  for item in "$src"/* "$src"/.[!.]*; do
    [ -e "$item" ] || continue
    name="$(basename "$item")"
    case "$name" in
      .build-cache|docker-images) continue ;;
    esac
    cp -R "$item" "$dest/"
  done
  release_info "已打入全部裸机离线资源（x86_64/aarch64、多发行版 RPM、完整归档）"
}

# 将 MySQL / Neo4j 离线包打入 third-party/（目标机无外网时用）
# MySQL 默认打入 runtime-rpms（约 60MB）；INCLUDE_MYSQL_FULL_BUNDLE=1 时额外打入完整 rpm-bundle
release_copy_db_offline() {
  root="$1"
  staging="$2"
  mkdir -p "$staging/third-party/neo4j"
  copied=0
  _target_runtime_tag="$(release_target_runtime_tag)"
  for mysql_dir in "$root"/third-party/mysql-*; do
    [ -d "$mysql_dir" ] || continue
    if [ -n "$_target_runtime_tag" ]; then
      case "$(basename "$mysql_dir")" in
        "mysql-${_target_runtime_tag}-"*) ;;
        *) continue ;;
      esac
    fi
    release_rpm_tree_matches_target "$mysql_dir/runtime-rpms" || continue
    if release_copy_mysql_tree "$mysql_dir" "$staging"; then
      copied=1
    fi
  done
  for f in "$root"/third-party/neo4j/neo4j-community-*-unix.tar.gz \
           "$root"/third-party/neo4j/neo4j-community-*-unix.tar.gz.sha256 \
           "$root"/third-party/neo4j-community-*-unix.tar.gz; do
    [ -f "$f" ] || continue
    dest_dir="$staging/third-party/neo4j"
    case "$f" in
      */third-party/neo4j-community-*) dest_dir="$staging/third-party" ;;
    esac
    mkdir -p "$dest_dir"
    cp "$f" "$dest_dir/"
    release_info "已打入 Neo4j 离线包: $(basename "$f")"
    copied=1
  done
  if [ "$copied" -eq 0 ]; then
    release_info "未找到 MySQL/Neo4j 离线包（可选）。见 third-party/README.md"
  fi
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
    case "${CODEQL_ARCH:-}" in
      arm64|aarch64) _codeql_candidates="codeql-linux-arm64.zip codeql-cli.zip" ;;
      *) _codeql_candidates="codeql-linux64.zip codeql-cli.zip" ;;
    esac
    for f in $_codeql_candidates; do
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

# 将 JDK / runtime / tools / wheels 等离线资源打入发布包
release_copy_offline_runtime() {
  root="$1"
  staging="$2"
  mkdir -p "$staging/third-party"
  copied=0
  _target_arch="$(release_target_arch)"
  _target_runtime_tag="$(release_target_runtime_tag)"
  if [ -d "$root/third-party/jdk" ]; then
    mkdir -p "$staging/third-party/jdk"
    case "$_target_arch" in
      x86_64) _jdk_patterns="*x64*.tar.gz *x86_64*.tar.gz" ;;
      aarch64) _jdk_patterns="*aarch64*.tar.gz *arm64*.tar.gz" ;;
      *) _jdk_patterns="" ;;
    esac
    for _pat in $_jdk_patterns; do
      for _jdk in "$root"/third-party/jdk/$_pat; do
        [ -f "$_jdk" ] || continue
        cp "$_jdk" "$staging/third-party/jdk/"
        [ -f "${_jdk}.sha256" ] && cp "${_jdk}.sha256" "$staging/third-party/jdk/"
      done
    done
    cp "$root"/third-party/jdk/README.md "$staging/third-party/jdk/" 2>/dev/null || true
    if ls "$staging"/third-party/jdk/*.tar.gz >/dev/null 2>&1; then
      release_info "已打入 JDK 离线包: third-party/jdk/"
      copied=1
    fi
  fi
  for runtime_dir in "$root"/third-party/runtime-*; do
    [ -d "$runtime_dir/rpms" ] || continue
    if [ -n "$_target_runtime_tag" ]; then
      case "$(basename "$runtime_dir")" in
        "runtime-${_target_runtime_tag}-${_target_arch}") ;;
        *) continue ;;
      esac
    fi
    release_rpm_tree_matches_target "$runtime_dir/rpms" || continue
    _runtime_name="$(basename "$runtime_dir")"
    mkdir -p "$staging/third-party/$_runtime_name/rpms"
    cp "$runtime_dir"/rpms/*.rpm "$staging/third-party/$_runtime_name/rpms/" 2>/dev/null || true
    if [ -d "$runtime_dir/rpms/repodata" ]; then
      cp -R "$runtime_dir/rpms/repodata" "$staging/third-party/$_runtime_name/rpms/"
    fi
    if ls "$staging/third-party/$_runtime_name/rpms"/*.rpm >/dev/null 2>&1; then
      release_info "已打入 runtime RPM: third-party/$_runtime_name/rpms/"
      copied=1
    fi
  done
  if [ -d "$root/third-party/tools" ]; then
    mkdir -p "$staging/third-party/tools"
    _tools_copied=0
    for _tool_dir in \
      "$root/third-party/tools/uv-${_target_arch}" \
      "$root/third-party/tools/uv-${_target_arch}-unknown-linux-gnu"; do
      [ -e "$_tool_dir" ] || continue
      cp -R "$_tool_dir" "$staging/third-party/tools/"
      copied=1
      _tools_copied=1
    done
    [ "$_tools_copied" -eq 1 ] && release_info "已打入当前架构离线工具: third-party/tools/"
  fi
  _wheels_src="$root/third-party/python-wheels-${_target_arch}"
  if [ -d "$_wheels_src" ]; then
    mkdir -p "$staging/third-party/python-wheels-${_target_arch}"
    cp "$_wheels_src"/*.whl "$staging/third-party/python-wheels-${_target_arch}/" 2>/dev/null || true
    release_info "已打入 Linux ${_target_arch} Python wheels"
    copied=1
  fi
  if [ "$copied" -eq 0 ]; then
    release_info "未找到完整离线运行环境。生成: sh scripts/pack-offline-runtime.sh"
  fi
  return 0
}

release_file_sha256() {
  _file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    LC_ALL=C LANG=C sha256sum "$_file" | awk '{print $1}'
  else
    LC_ALL=C LANG=C shasum -a 256 "$_file" | awk '{print $1}'
  fi
}

# 镜像平台标识（os-arch，如 linux-amd64）：IMAGE_PLATFORM 可覆盖；默认取本机 docker daemon 平台
release_image_platform() {
  if [ -n "${IMAGE_PLATFORM:-}" ]; then
    printf '%s\n' "$IMAGE_PLATFORM"
    return 0
  fi
  if command -v docker >/dev/null 2>&1 && \
     docker version --format '{{.Server.Os}}-{{.Server.Arch}}' >/dev/null 2>&1; then
    docker version --format '{{.Server.Os}}-{{.Server.Arch}}'
  else
    printf '%s\n' unknown
  fi
}

# 发布包敏感文件守卫：包内只允许 *.example 配置，不得出现 .env 实值、License、证书与私钥。
# 发现即失败，防止把本地凭据打进对外分发的安装包。
release_forbid_sensitive_files() {
  _dir="$1"
  _found="$(find "$_dir" \
    \( -name '.env' -o \( -name '.env.*' ! -name '.env.example' \) \
       -o -name '*.lic' -o -name '*.pem' -o -name '*.key' -o -name '*.p12' \
       -o -name 'id_rsa*' -o -name 'secrets.*' \) -print 2>/dev/null | head -n 20)"
  if [ -n "$_found" ]; then
    release_err "发布包内发现敏感文件，已中止打包："
    printf '%s\n' "$_found" >&2
    return 1
  fi
}
