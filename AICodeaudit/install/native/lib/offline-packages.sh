#!/bin/sh
# 离线包定位：MySQL / Neo4j / Dify 等压缩包
# 搜索顺序（优先级从高到低）：
#   1. ROOT_DIR          — 与 install.sh 同级（推荐手动放置）
#   2. INSTALL_DIR       — 与 install/native/*.sh 同级
#   3. ROOT_DIR/third-party — 发布包默认目录
# 由 install-deps-baremetal.sh source；依赖 ROOT_DIR / INSTALL_DIR

# 列出所有离线包搜索根目录（去重，每行一个绝对路径）
offline_bundle_roots() {
  _seen=""
  for _d in \
    "${ROOT_DIR:-}" \
    "${ROOT_DIR:-}/.." \
    "${INSTALL_DIR:-}" \
    "${ROOT_DIR:-}/third-party" \
    "${INSTALL_DIR:-}/../../third-party" \
    "${INSTALL_DIR:-}/../third-party"
  do
    [ -n "$_d" ] || continue
    [ -d "$_d" ] || continue
    _abs="$(cd "$_d" 2>/dev/null && pwd)" || continue
    case "$_seen" in *"|${_abs}|"*) continue ;; esac
    _seen="${_seen}|${_abs}|"
    printf '%s\n' "$_abs"
  done
}

# 兼容旧名：优先返回 third-party 目录，否则返回第一个搜索根
offline_third_party_dir() {
  _root=""
  for _root in $(offline_bundle_roots); do
    case "$_root" in */third-party)
      printf '%s\n' "$_root"
      return 0
      ;;
  esac
  done
  offline_bundle_roots | head -n1
}

# 选择可执行文件的临时目录：部分加固环境 / Docker 会把 /tmp 挂成 noexec，
# 导致解压后的 bin/* 无法通过 [ -x ] 校验。优先 /var/tmp。
ensure_offline_tmpdir() {
  _probe="${TMPDIR:-}"
  if [ -n "$_probe" ] && [ -d "$_probe" ] && [ -w "$_probe" ]; then
    _t="$_probe/.aicodeaudit-exec-probe.$$"
    if printf '#!/bin/sh\nexit 0\n' >"$_t" 2>/dev/null; then
      chmod +x "$_t" 2>/dev/null || true
      if [ -x "$_t" ]; then
        rm -f "$_t"
        return 0
      fi
      rm -f "$_t"
    fi
  fi
  for _cand in /var/tmp /opt /root /usr/local/tmp; do
    [ -d "$_cand" ] && [ -w "$_cand" ] || continue
    _t="$_cand/.aicodeaudit-exec-probe.$$"
    if printf '#!/bin/sh\nexit 0\n' >"$_t" 2>/dev/null; then
      chmod +x "$_t" 2>/dev/null || true
      if [ -x "$_t" ]; then
        rm -f "$_t"
        export TMPDIR="$_cand"
        return 0
      fi
      rm -f "$_t"
    fi
  done
  # 兜底：即使无法探测，也尽量避开默认 /tmp
  if [ -d /var/tmp ] && [ -w /var/tmp ]; then
    export TMPDIR=/var/tmp
  fi
  return 0
}

offline_mktemp_dir() {
  _prefix="${1:-aicodeaudit-offline}"
  ensure_offline_tmpdir
  mktemp -d "${TMPDIR:-/var/tmp}/${_prefix}.XXXXXX"
}

offline_machine_arch() {
  printf '%s\n' "${AICODEAUDIT_TARGET_ARCH:-$(uname -m 2>/dev/null || true)}"
}

offline_normalized_arch() {
  case "$(offline_machine_arch)" in
    x86_64|amd64) printf '%s\n' x86_64 ;;
    aarch64|arm64) printf '%s\n' aarch64 ;;
    *) offline_machine_arch ;;
  esac
}

offline_arch_aliases() {
  _arch="$(offline_normalized_arch)"
  case "$_arch" in
    x86_64|amd64) printf '%s\n' x86_64 amd64 ;;
    aarch64|arm64) printf '%s\n' aarch64 arm64 ;;
    *) [ -n "$_arch" ] && printf '%s\n' "$_arch" ;;
  esac
}

offline_runtime_tag_aliases() {
  _seen=""
  _tag=""
  for _tag in ${AICODEAUDIT_TARGET_RUNTIME_TAG:-} $(os_runtime_tag_candidates 2>/dev/null || true); do
    [ -n "$_tag" ] || continue
    case "$_seen" in *"|${_tag}|"*) continue ;; esac
    _seen="${_seen}|${_tag}|"
    printf '%s\n' "$_tag"
  done
  if [ "${AICODEAUDIT_DISABLE_RUNTIME_TAG_AUTO:-0}" != "1" ]; then
    for _tag in $(offline_available_runtime_tags 2>/dev/null || true); do
      [ -n "$_tag" ] || continue
      offline_runtime_tag_supported_by_host "$_tag" || continue
      case "$_seen" in *"|${_tag}|"*) continue ;; esac
      _seen="${_seen}|${_tag}|"
      printf '%s\n' "$_tag"
    done
  fi
}

offline_runtime_tag_compatible() {
  _path="$1"
  case "$_path" in
    *runtime-el[0-9]*|*mysql-el[0-9]*|*runtime-rhel[0-9]*|*mysql-rhel[0-9]*)
      for _tag in $(offline_runtime_tag_aliases); do
        case "$_path" in
          *"/runtime-${_tag}"|*"/runtime-${_tag}/"*|*"runtime-${_tag}-"*|*"/mysql-${_tag}"|*"/mysql-${_tag}/"*|*"mysql-${_tag}-"*)
            return 0
            ;;
        esac
      done
      return 1
      ;;
  esac
  return 0
}

offline_available_runtime_tags() {
  _seen=""
  _base=""
  for _base in $(offline_bundle_roots); do
    _d=""
    for _d in "$_base"/runtime-* "$_base"/mysql-*; do
      [ -d "$_d" ] || continue
      _name="${_d##*/}"
      case "$_name" in
        runtime-*) _tag="${_name#runtime-}" ;;
        mysql-*) _tag="${_name#mysql-}" ;;
        *) continue ;;
      esac
      _tag="${_tag%%-*}"
      case "$_tag" in
        el[0-9]*|rhel[0-9]*|linux[0-9]*) ;;
        *) continue ;;
      esac
      case "$_seen" in *"|${_tag}|"*) continue ;; esac
      _seen="${_seen}|${_tag}|"
      printf '%s\n' "$_tag"
    done
  done
}

offline_runtime_tag_supported_by_host() {
  _tag="$1"
  _glibc="$(offline_glibc_version 2>/dev/null || true)"
  case "$_tag" in
    el9|rhel9|linux9)
      [ -n "$_glibc" ] && offline_version_ge "$_glibc" 2.34
      ;;
    el8|rhel8|linux8)
      [ -n "$_glibc" ] && offline_version_ge "$_glibc" 2.28
      ;;
    el7|rhel7|linux7|centos7)
      [ -n "$_glibc" ] && offline_version_ge "$_glibc" 2.17
      ;;
    *)
      return 1
      ;;
  esac
}

offline_tag_diagnostics() {
  _tags="$(offline_runtime_tag_aliases 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true)"
  _available="$(offline_available_runtime_tags 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true)"
  _id="$(os_id 2>/dev/null || true)"
  _ver="$(os_version_id 2>/dev/null || true)"
  _glibc="$(offline_glibc_version 2>/dev/null || true)"
  printf 'pkg=%s arch=%s os=%s/%s glibc=%s tags=[%s] available=[%s]' \
    "${AICODEAUDIT_TARGET_PKG:-$(detect_pkg 2>/dev/null || true)}" \
    "$(offline_normalized_arch)" \
    "${_id:-unknown}" "${_ver:-unknown}" "${_glibc:-unknown}" \
    "${_tags:-none}" "${_available:-none}"
}

offline_rpm_dir_arch_compatible() {
  _dir="$1"
  _arch="$(offline_normalized_arch)"
  [ -d "$_dir" ] || return 1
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

offline_binary_path_arch_compatible() {
  _path="$1"
  _arch="$(offline_normalized_arch)"
  case "$_arch:$_path" in
    aarch64:*x86_64*|aarch64:*amd64*) return 1 ;;
    x86_64:*aarch64*|x86_64:*arm64*) return 1 ;;
  esac
  return 0
}

find_dify_plugin_daemon_binary() {
  _base=""
  for _base in $(offline_bundle_roots); do
    _arch=""
    for _arch in $(offline_arch_aliases); do
      for _f in \
        "$_base/plugin-daemon/$_arch/dify-plugin-daemon" \
        "$_base/plugin-daemon/dify-plugin-daemon-$_arch" \
        "$_base/dify-plugin-daemon-$_arch"
      do
        [ -f "$_f" ] || continue
        printf '%s\n' "$_f"
        return 0
      done
    done
    # ARM 不允许回退到扁平路径：发布包中的扁平旧路径可能是 x86_64。
    _machine="$(offline_machine_arch)"
    case "$_machine" in
      x86_64|amd64)
        for _f in "$_base/plugin-daemon/dify-plugin-daemon" "$_base/dify-plugin-daemon"; do
          [ -f "$_f" ] || continue
          printf '%s\n' "$_f"
          return 0
        done
        ;;
    esac
  done
  return 1
}

find_dify_sandbox_dir() {
  _machine="$(offline_machine_arch)"
  case "$_machine" in
    x86_64|amd64) _arches="x86_64 amd64" ;;
    aarch64|arm64) _arches="aarch64 arm64" ;;
    *) return 1 ;;
  esac
  for _base in $(offline_bundle_roots); do
    for _arch in $_arches; do
      for _dir in \
        "$_base/dify-sandbox/$_arch" \
        "$_base/sandbox/$_arch"; do
        if [ -f "$_dir/rootfs.tar.gz" ]; then
          printf '%s\n' "$_dir"
          return 0
        fi
      done
    done
  done
  return 1
}

find_squid_offline_rpms_dir() {
  _machine="$(offline_machine_arch)"
  case "$_machine" in
    x86_64|amd64) _arches="x86_64 amd64" ;;
    aarch64|arm64) _arches="aarch64 arm64" ;;
    *) return 1 ;;
  esac
  for _base in $(offline_bundle_roots); do
    _tag=""
    for _tag in $(offline_runtime_tag_aliases); do
      for _arch in $_arches; do
        for _dir in \
          "$_base/squid/${_tag}-${_arch}" \
          "$_base/squid/${_arch}-${_tag}"
        do
          if [ -d "$_dir" ] && ls "$_dir"/*.rpm >/dev/null 2>&1 \
            && offline_rpm_dir_arch_compatible "$_dir"; then
            printf '%s\n' "$_dir"
            return 0
          fi
        done
      done
    done
    for _arch in $_arches; do
      _dir="$_base/squid/$_arch"
      if [ -d "$_dir" ] && ls "$_dir"/*.rpm >/dev/null 2>&1 \
        && offline_rpm_dir_arch_compatible "$_dir"; then
        printf '%s\n' "$_dir"
        return 0
      fi
    done
  done
  return 1
}

install_squid_from_offline() {
  _dir="$(find_squid_offline_rpms_dir || true)"
  [ -n "${_dir:-}" ] || return 1
  install_rpms_from_dir "$_dir" squid || return 1
  configure_dify_squid
}

configure_dify_squid() {
  command -v squid >/dev/null 2>&1 || return 1
  [ -f "$INSTALL_DIR/templates/dify-squid.conf" ] || return 1
  run_privileged mkdir -p /etc/squid /var/log/squid /var/spool/squid
  run_privileged cp "$INSTALL_DIR/templates/dify-squid.conf" /etc/squid/squid.conf
  run_privileged squid -z -f /etc/squid/squid.conf >/dev/null 2>&1 || true
  if systemctl_available 2>/dev/null || command -v systemctl >/dev/null 2>&1; then
    run_privileged systemctl enable squid 2>/dev/null || true
    run_privileged systemctl restart squid 2>/dev/null || run_privileged systemctl start squid 2>/dev/null || true
  fi
  # systemctl 失败（容器无 dbus）时直接拉起
  if ! port_open 3128 2>/dev/null; then
    run_privileged squid -f /etc/squid/squid.conf -sY >/var/log/squid/native.log 2>&1 &
    sleep 1
  fi
  if command -v wait_port >/dev/null 2>&1; then
    wait_port 3128 "Squid SSRF proxy" 30
  else
    _i=0
    while [ "$_i" -lt 30 ]; do
      port_open 3128 2>/dev/null && return 0
      # fallback without port_open helper
      (echo >/dev/tcp/127.0.0.1/3128) >/dev/null 2>&1 && return 0
      _i=$((_i + 1))
      sleep 1
    done
    return 1
  fi
}

offline_runtime_rpm_dir_candidates() {
  _base="$1"
  _tag=""
  for _tag in ${AICODEAUDIT_TARGET_RUNTIME_TAG:-} $(os_runtime_tag_candidates 2>/dev/null || true); do
    _arch=""
    for _arch in $(offline_arch_aliases); do
      printf '%s\n' "$_base/runtime-${_tag}-${_arch}/rpms"
      printf '%s\n' "$_base/runtime-${_tag}-${_arch}"
    done
    printf '%s\n' "$_base/runtime-${_tag}/rpms"
    printf '%s\n' "$_base/runtime-${_tag}"
  done
  for _d in "$_base"/runtime-*; do
    [ -d "$_d" ] || continue
    printf '%s\n' "$_d/rpms"
    printf '%s\n' "$_d"
  done
  printf '%s\n' "$_base/runtime/rpms"
  printf '%s\n' "$_base/runtime"
  printf '%s\n' "$_base/rpms"
}

offline_mysql_dir_candidates() {
  _base="$1"
  _tag=""
  for _tag in ${AICODEAUDIT_TARGET_RUNTIME_TAG:-} $(os_runtime_tag_candidates 2>/dev/null || true); do
    _arch=""
    for _arch in $(offline_arch_aliases); do
      printf '%s\n' "$_base/mysql-${_tag}-${_arch}/runtime-rpms"
      printf '%s\n' "$_base/mysql-${_tag}-${_arch}"
    done
    printf '%s\n' "$_base/mysql-${_tag}/runtime-rpms"
    printf '%s\n' "$_base/mysql-${_tag}"
  done
  for _d in "$_base"/mysql-*; do
    [ -d "$_d" ] || continue
    printf '%s\n' "$_d/runtime-rpms"
    printf '%s\n' "$_d"
  done
  printf '%s\n' "$_base/mysql/runtime-rpms"
  printf '%s\n' "$_base/mysql"
  printf '%s\n' "$_base/runtime-rpms"
}

offline_mysql_source_arch_compatible() {
  _src="$1"
  _arch="$(offline_normalized_arch)"
  if [ -d "$_src" ]; then
    offline_rpm_dir_arch_compatible "$_src"
    return $?
  fi
  case "$_arch:$_src" in
    aarch64:*x86_64*|aarch64:*amd64*) return 1 ;;
    x86_64:*aarch64*|x86_64:*arm64*) return 1 ;;
  esac
  case "$_arch" in
    aarch64) printf '%s\n' "$_src" | grep -Eq 'aarch64|arm64' ;;
    x86_64) printf '%s\n' "$_src" | grep -Eq 'x86_64|amd64' ;;
    *) return 1 ;;
  esac
}

offline_rpm_repo_complete() {
  _dir="$1"
  [ -d "$_dir" ] || return 1
  [ -f "$_dir/repodata/repomd.xml" ] || return 1
  ls "$_dir"/*.rpm >/dev/null 2>&1
}

mysql_offline_rpm_dir_complete() {
  _dir="$1"
  [ -d "$_dir" ] || return 1
  ls "$_dir"/*.rpm >/dev/null 2>&1 || return 1
  find "$_dir" -maxdepth 2 -type f \
    \( -name 'mysql-community-server-*.rpm' -o -name 'mysql-server-*.rpm' \) \
    ! -name '*-debuginfo-*' ! -name '*-debugsource-*' ! -name '*-test-*' ! -name '*-devel-*' \
    -print -quit 2>/dev/null | grep -q .
}

# 返回 MySQL el9 RPM bundle tar、runtime-rpms.tar，或已解压目录中含 mysql-community-server*.rpm 的路径
find_mysql_offline_bundle() {
  _base=""
  for _base in $(offline_bundle_roots); do
    _tag=""
    _f=""
    for _tag in ${AICODEAUDIT_TARGET_RUNTIME_TAG:-} $(os_runtime_tag_candidates 2>/dev/null || true); do
      _arch=""
      for _arch in $(offline_arch_aliases); do
        for _f in \
          "$_base/mysql-${_tag}-${_arch}/mysql-"*"${_tag}"*"${_arch}"*.runtime-rpms.tar \
          "$_base/mysql-${_tag}-${_arch}/mysql-"*"${_tag}"*"${_arch}"*.rpm-bundle.tar \
          "$_base/mysql-"*"${_tag}"*"${_arch}"*.runtime-rpms.tar \
          "$_base/mysql-"*"${_tag}"*"${_arch}"*.rpm-bundle.tar \
          "$_base/"*mysql*"${_tag}"*"${_arch}"*runtime-rpms.tar \
          "$_base/"*mysql*"${_tag}"*"${_arch}"*rpm-bundle.tar
        do
          [ -f "$_f" ] || continue
          offline_runtime_tag_compatible "$_f" || continue
          offline_mysql_source_arch_compatible "$_f" || continue
          printf '%s\n' "$_f"
          return 0
        done
      done
      for _f in \
        "$_base/mysql-${_tag}/mysql-"*"${_tag}"*.runtime-rpms.tar \
        "$_base/mysql-${_tag}/mysql-"*"${_tag}"*.rpm-bundle.tar \
        "$_base/mysql-"*"${_tag}"*.runtime-rpms.tar \
        "$_base/mysql-"*"${_tag}"*.rpm-bundle.tar \
        "$_base/"*mysql*"${_tag}"*runtime-rpms.tar \
        "$_base/"*mysql*"${_tag}"*rpm-bundle.tar
      do
        [ -f "$_f" ] || continue
        offline_runtime_tag_compatible "$_f" || continue
        offline_mysql_source_arch_compatible "$_f" || continue
        printf '%s\n' "$_f"
        return 0
      done
    done
    _machine="$(offline_machine_arch)"
    case "$_machine" in
      x86_64|amd64)
        for _f in \
          "$_base/mysql-8.0."*-1.*.x86_64.runtime-rpms.tar \
          "$_base/mysql-8.0."*-1.*.x86_64.rpm-bundle.tar \
          "$_base/mysql/mysql-8.0."*-1.*.x86_64.runtime-rpms.tar \
          "$_base/mysql/mysql-8.0."*-1.*.x86_64.rpm-bundle.tar \
          "$_base/mysql-"*.runtime-rpms.tar \
          "$_base/mysql-"*.rpm-bundle.tar \
          "$_base/"*mysql*runtime-rpms.tar \
          "$_base/"*mysql*rpm-bundle.tar
        do
          [ -f "$_f" ] || continue
          case "$_f" in *aarch64*|*arm64*) continue ;; esac
          offline_runtime_tag_compatible "$_f" || continue
          offline_mysql_source_arch_compatible "$_f" || continue
          printf '%s\n' "$_f"
          return 0
        done
        ;;
      aarch64|arm64)
        for _f in \
          "$_base/mysql-8.0."*-1.*.aarch64.runtime-rpms.tar \
          "$_base/mysql-8.0."*-1.*.aarch64.rpm-bundle.tar \
          "$_base/mysql/mysql-8.0."*-1.*.aarch64.runtime-rpms.tar \
          "$_base/mysql/mysql-8.0."*-1.*.aarch64.rpm-bundle.tar \
          "$_base/"*mysql*aarch64*runtime-rpms.tar \
          "$_base/"*mysql*aarch64*rpm-bundle.tar \
          "$_base/"*mysql*arm64*runtime-rpms.tar \
          "$_base/"*mysql*arm64*rpm-bundle.tar
        do
          [ -f "$_f" ] || continue
          offline_runtime_tag_compatible "$_f" || continue
          offline_mysql_source_arch_compatible "$_f" || continue
          printf '%s\n' "$_f"
          return 0
        done
        ;;
    esac
    for _f in $(offline_mysql_dir_candidates "$_base"); do
      [ -d "$_f" ] || continue
      offline_runtime_tag_compatible "$_f" || continue
      offline_mysql_source_arch_compatible "$_f" || continue
      mysql_offline_rpm_dir_complete "$_f" || continue
      printf '%s\n' "$_f"
      return 0
    done
  done
  return 1
}

find_neo4j_offline_tarball() {
  _base=""
  for _base in $(offline_bundle_roots); do
    _f=""
    for _f in \
      "$_base/neo4j/neo4j-community-"*-unix.tar.gz \
      "$_base/neo4j-community-"*-unix.tar.gz \
      "$_base/neo4j/"*.tar.gz \
      "$_base/"*neo4j-community-*-unix.tar.gz
    do
      [ -f "$_f" ] || continue
      case "$_f" in *.sha256) continue ;; esac
      printf '%s\n' "$_f"
      return 0
    done
  done
  return 1
}

offline_sha256() {
  _file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$_file" 2>/dev/null | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$_file" 2>/dev/null | awk '{print $NF}'
  elif command -v shasum >/dev/null 2>&1; then
    LC_ALL=C LANG=C shasum -a 256 "$_file" 2>/dev/null | awk '{print $1}'
  else
    return 1
  fi
}

offline_sidecar_sha256_matches() {
  _file="$1"
  _sidecar="${_file}.sha256"
  [ -f "$_sidecar" ] || return 0
  _expected="$(awk 'NF { print $1; exit }' "$_sidecar" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
  _actual="$(offline_sha256 "$_file" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
  [ -n "$_expected" ] && [ "$_actual" = "$_expected" ]
}

neo4j_offline_bundle_complete() {
  _tar="$(find_neo4j_offline_tarball 2>/dev/null || true)"
  [ -n "${_tar:-}" ] || return 1
  offline_sidecar_sha256_matches "$_tar" || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '/bin/neo4j$' || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '/bin/neo4j-admin$' || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '/bin/cypher-shell$'
}

# 从离线 RPM bundle / 本地 RPM 目录安装 MySQL
install_mysql_from_offline() {
  _src="$(find_mysql_offline_bundle || true)"
  if [ -z "${_src:-}" ]; then
    return 1
  fi
  info "使用离线 MySQL 包: $_src"

  _tmpdir=""
  _rpmdir=""
  if [ -f "$_src" ]; then
    _tmpdir="$(offline_mktemp_dir mysql-offline)"
    if ! tar -xf "$_src" -C "$_tmpdir"; then
      err "解压 MySQL RPM bundle 失败"
      rm -rf "$_tmpdir"
      return 1
    fi
    _rpmdir="$_tmpdir"
  else
    _rpmdir="$_src"
  fi

  if find "$_rpmdir" -maxdepth 2 -type f -name 'mysql-server-*.rpm' 2>/dev/null | grep -q .; then
    install_rpms_from_dir "$_rpmdir" mysql-server || {
      [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
      return 1
    }
    [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
    return 0
  fi

  # 安装顺序：perl/net-tools → deps → common → client-plugins → libs → libs-compat → client → ICU → server
  # 注意：mysql-community-libs-*.rpm 会误匹配 libs-compat，必须分开排除。
  # 不要对整个 runtime-rpms 目录 yum localinstall（里面常夹带会冲突的系统升级 RPM）。
  _rpms=""
  for _pat in \
    'perl-*.rpm' \
    'net-tools-*.rpm' \
    'libaio-*.rpm' \
    'numactl-libs-*.rpm' \
    'mysql-community-common-*.rpm' \
    'mysql-community-client-plugins-*.rpm' \
    'mysql-community-libs-*.rpm' \
    'mysql-community-libs-compat-*.rpm' \
    'mysql-community-client-*.rpm' \
    'mysql-community-icu-data-files-*.rpm' \
    'mysql-community-server-*.rpm'
  do
    _m=""
    case "$_pat" in
      'perl-*.rpm')
        # 仅主包与 server 依赖的模块，避免把无关 perl-* 全塞进参数过长命令行
        _m="$(find "$_rpmdir" -maxdepth 2 -type f \( \
          -name 'perl-5*.rpm' -o -name 'perl-libs-*.rpm' -o -name 'perl-macros-*.rpm' \
          -o -name 'perl-Getopt-Long-*.rpm' -o -name 'perl-Carp-*.rpm' \
          -o -name 'perl-Exporter-*.rpm' -o -name 'perl-constant-*.rpm' \
          -o -name 'perl-PathTools-*.rpm' -o -name 'perl-Scalar-List-Utils-*.rpm' \
          -o -name 'perl-Socket-*.rpm' -o -name 'perl-Storable-*.rpm' \
          -o -name 'perl-File-Path-*.rpm' -o -name 'perl-File-Temp-*.rpm' \
          -o -name 'perl-Pod-*.rpm' -o -name 'perl-Encode-*.rpm' \
          -o -name 'perl-Filter-*.rpm' -o -name 'perl-HTTP-Tiny-*.rpm' \
          -o -name 'perl-parent-*.rpm' -o -name 'perl-podlators-*.rpm' \
          -o -name 'perl-Text-ParseWords-*.rpm' -o -name 'perl-Time-*.rpm' \
          -o -name 'perl-threads*.rpm' \
          \) ! -name '._*' 2>/dev/null | LC_ALL=C sort | tr '\n' ' ')"
        ;;
      'mysql-community-libs-*.rpm')
        _m="$(find "$_rpmdir" -maxdepth 2 -type f -name 'mysql-community-libs-*.rpm' \
          ! -name '*-compat-*' ! -name '*-debuginfo-*' ! -name '*-debugsource-*' \
          2>/dev/null | head -n1 || true)"
        ;;
      'mysql-community-client-*.rpm')
        # client 通配会误匹配 client-plugins；已先装 plugins，跳过重复
        _m="$(find "$_rpmdir" -maxdepth 2 -type f -name 'mysql-community-client-*.rpm' \
          ! -name '*-plugins-*' ! -name '*-debug*' 2>/dev/null | head -n1 || true)"
        ;;
      *)
        _m="$(find "$_rpmdir" -maxdepth 2 -type f -name "$_pat" \
          ! -name '*-debuginfo-*' ! -name '*-debugsource-*' ! -name '*-test-*' ! -name '*-devel-*' \
          2>/dev/null | head -n1 || true)"
        ;;
    esac
    [ -n "$_m" ] || continue
    _rpms="$_rpms $_m"
  done

  if [ -z "$(echo "$_rpms" | tr -d '[:space:]')" ]; then
    err "离线包中未找到 mysql-community-*.rpm"
    [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
    return 1
  fi

  info "rpm 本地安装:$_rpms"
  if command -v dnf >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    run_privileged dnf install -y --allowerasing --disablerepo='*' --setopt=localpkg_gpgcheck=0 $_rpms || {
      err "MySQL 离线 RPM 依赖不完整或存在版本冲突"
      [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
      return 1
    }
  elif command -v yum >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    run_privileged yum --disablerepo='*' localinstall -y $_rpms || {
      err "MySQL 离线 RPM 依赖不完整或存在版本冲突"
      [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
      return 1
    }
  else
    err "离线 RPM 安装需要 dnf 或 yum 进行依赖解析"
    [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
    return 1
  fi

  [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
  return 0
}

# 从离线 unix tarball 安装 Neo4j 到 /opt/neo4j 并注册 systemd
install_neo4j_from_offline() {
  _tar="$(find_neo4j_offline_tarball || true)"
  if [ -z "${_tar:-}" ]; then
    return 1
  fi
  info "使用离线 Neo4j 包: $_tar"

  _tmpdir="$(offline_mktemp_dir neo4j-offline)"
  if ! tar -xzf "$_tar" -C "$_tmpdir"; then
    err "解压 Neo4j 离线包失败"
    rm -rf "$_tmpdir"
    return 1
  fi
  # 排除 macOS AppleDouble 目录/文件（._neo4j-*）
  _src_dir="$(find "$_tmpdir" -mindepth 1 -maxdepth 1 -type d -name 'neo4j*' ! -name '._*' | head -n1 || true)"
  if [ -z "$_src_dir" ] || [ ! -f "$_src_dir/bin/neo4j" ]; then
    err "离线包内容无效（缺少 bin/neo4j）"
    rm -rf "$_tmpdir"
    return 1
  fi

  _dest="${NEO4J_HOME_OFFLINE:-/opt/neo4j}"
  run_privileged mkdir -p "$_dest"
  run_privileged rm -rf "$_dest"/*
  run_privileged cp -a "$_src_dir"/. "$_dest"/
  run_privileged chmod +x "$_dest/bin/neo4j" "$_dest/bin/neo4j-admin" "$_dest/bin/cypher-shell" 2>/dev/null || true
  run_privileged mkdir -p "$_dest/data" "$_dest/logs" "$_dest/run"
  if ! id neo4j >/dev/null 2>&1; then
    run_privileged useradd --system --home "$_dest" --shell /sbin/nologin neo4j 2>/dev/null \
      || run_privileged adduser --system --home "$_dest" --shell /usr/sbin/nologin neo4j 2>/dev/null \
      || true
  fi
  if id neo4j >/dev/null 2>&1; then
    run_privileged chown -R neo4j:neo4j "$_dest" 2>/dev/null || true
  fi

  # PATH 软链
  run_privileged ln -sfn "$_dest/bin/neo4j" /usr/local/bin/neo4j 2>/dev/null || true
  run_privileged ln -sfn "$_dest/bin/neo4j-admin" /usr/local/bin/neo4j-admin 2>/dev/null || true
  run_privileged ln -sfn "$_dest/bin/cypher-shell" /usr/local/bin/cypher-shell 2>/dev/null || true

  # systemd unit（无官方 rpm 时）
  if systemctl_available 2>/dev/null || command -v systemctl >/dev/null 2>&1; then
    _jhome="$(resolve_neo4j_java_home 2>/dev/null || true)"
    # Neo4j 版本不同，所需 Java 不同；统一走 resolve_neo4j_java_home
    if [ -z "$_jhome" ] && [ -n "${JAVA_HOME:-}" ]; then
      _jhome="$JAVA_HOME"
    fi
    run_privileged sh -c "cat > /etc/systemd/system/neo4j.service <<EOF
[Unit]
Description=Neo4j Graph Database (offline)
After=local-fs.target

[Service]
Type=forking
User=neo4j
Group=neo4j
Environment=NEO4J_HOME=${_dest}
Environment=JAVA_HOME=${_jhome:-/usr}
ExecStart=${_dest}/bin/neo4j start
ExecStop=${_dest}/bin/neo4j stop
PIDFile=${_dest}/run/neo4j.pid
Restart=on-failure
LimitNOFILE=60000

[Install]
WantedBy=multi-user.target
EOF"
    run_privileged systemctl daemon-reload 2>/dev/null || true
    run_privileged systemctl enable neo4j 2>/dev/null || true
  fi

  # 默认仅监听 localhost；改为 0.0.0.0 便于远程/容器外访问
  if command -v configure_neo4j_listen_address >/dev/null 2>&1; then
    configure_neo4j_listen_address || true
  elif [ -f "$_dest/conf/neo4j.conf" ]; then
    run_privileged sed -i -E \
      -e 's|^[[:space:]]*#?[[:space:]]*server\.default_listen_address=.*|server.default_listen_address=0.0.0.0|' \
      -e 's|^[[:space:]]*#?[[:space:]]*server\.bolt\.listen_address=.*|server.bolt.listen_address=0.0.0.0:7687|' \
      -e 's|^[[:space:]]*#?[[:space:]]*server\.http\.listen_address=.*|server.http.listen_address=0.0.0.0:7474|' \
      "$_dest/conf/neo4j.conf"
    if ! grep -q '^server.default_listen_address=' "$_dest/conf/neo4j.conf" 2>/dev/null; then
      run_privileged sh -c "printf '\nserver.default_listen_address=0.0.0.0\nserver.bolt.listen_address=0.0.0.0:7687\nserver.http.listen_address=0.0.0.0:7474\n' >>'$_dest/conf/neo4j.conf'"
    fi
  fi

  rm -rf "$_tmpdir"
  info "Neo4j 已安装到 $_dest"
  return 0
}

# ── 完全离线安装检测 ──────────────────────────────────────────
# 默认启用离线（AICODEAUDIT_OFFLINE=0 可显式允许联网回退）
offline_read_dify_version() {
  _ver=""
  _ver="$(grep '^DIFY_VERSION=' "${ROOT_DIR:-}/config/env.example" 2>/dev/null \
    | tail -n1 | sed 's/^DIFY_VERSION=//' | tr -d '\r' \
    | sed 's/[[:space:]]+#.*$//' | sed "s/^['\"]//;s/['\"]$//")"
  [ -n "$_ver" ] || _ver="$(grep '^DIFY_VERSION=' "${ROOT_DIR:-}/.env.example" 2>/dev/null \
    | tail -n1 | sed 's/^DIFY_VERSION=//' | tr -d '\r' || true)"
  [ -n "$_ver" ] || _ver="1.11.4"
  printf '%s\n' "$_ver"
}

# Dify 离线 tar 是否已预构建 Python/Node 依赖
dify_offline_tar_prebuilt() {
  _ver="$(offline_read_dify_version)"
  _tar="$(find_dify_offline_tarball "$_ver" 2>/dev/null || true)"
  [ -n "${_tar:-}" ] || return 1
  dify_offline_tar_arch_compatible "$_tar" || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '\.aicodeaudit-dify-deps-ready' || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '/\.aicodeaudit-dify-version$' || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '/\.aicodeaudit-dify-arch$' || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '/api/\.venv/bin/python$' || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '/api/\.venv/bin/flask$' || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '/api/\.venv/bin/celery$' || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '/web/\.next/static/$' || return 1
  tar -tzf "$_tar" 2>/dev/null | grep -q '/web/server\.js$'
}

dify_offline_tar_arch_compatible() {
  _tar="$1"
  _arch="$(offline_normalized_arch)"
  _list="$(tar -tzf "$_tar" 2>/dev/null || true)"
  [ -n "$_list" ] || return 1

  _marker_member="$(printf '%s\n' "$_list" | grep '/\.aicodeaudit-dify-arch$' | head -n1 || true)"
  if [ -n "$_marker_member" ]; then
    _marker="$(tar -xOf "$_tar" "$_marker_member" 2>/dev/null | head -n1 | tr -d '\r' || true)"
    if [ -n "$_marker" ]; then
      case "$_arch:$_marker" in
        x86_64:x86_64|aarch64:aarch64) return 0 ;;
        *) return 1 ;;
      esac
    fi
  fi

  case "$_arch" in
    aarch64)
      printf '%s\n' "$_list" | grep -Eq 'x86_64-linux-gnu|linux-x64|linux-amd64|macosx|darwin' \
        && return 1
      printf '%s\n' "$_list" | grep -Eq 'aarch64-linux-gnu|linux-arm64|linux-aarch64'
      ;;
    x86_64)
      printf '%s\n' "$_list" | grep -Eq 'aarch64-linux-gnu|linux-arm64|linux-aarch64|macosx|darwin' \
        && return 1
      printf '%s\n' "$_list" | grep -Eq 'x86_64-linux-gnu|linux-x64|linux-amd64'
      ;;
    *)
      return 1
      ;;
  esac
}

dify_offline_tar_arch_value() {
  _tar="$1"
  _marker_member="$(tar -tzf "$_tar" 2>/dev/null | grep '/\.aicodeaudit-dify-arch$' | head -n1 || true)"
  [ -n "$_marker_member" ] || return 1
  tar -xOf "$_tar" "$_marker_member" 2>/dev/null | head -n1 | tr -d '\r'
}

dify_offline_tar_glibc_required() {
  _tar="$1"
  _marker_member="$(tar -tzf "$_tar" 2>/dev/null | grep '/\.aicodeaudit-dify-glibc-max$' | head -n1 || true)"
  if [ -n "$_marker_member" ]; then
    tar -xOf "$_tar" "$_marker_member" 2>/dev/null | head -n1 | tr -d '\r'
    return 0
  fi
  _arch="$(dify_offline_tar_arch_value "$_tar" 2>/dev/null || true)"
  case "$_arch" in
    x86_64) printf '%s\n' 2.28 ;;
    aarch64) printf '%s\n' 2.34 ;;
  esac
}

offline_glibc_version() {
  if command -v getconf >/dev/null 2>&1; then
    getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $NF; exit}'
    return 0
  fi
  if command -v ldd >/dev/null 2>&1; then
    ldd --version 2>/dev/null | head -n1 | sed 's/.* //'
  fi
}

offline_version_ge() {
  _have="$1"
  _need="$2"
  [ -n "$_have" ] && [ -n "$_need" ] || return 1
  _first="$(printf '%s\n%s\n' "$_need" "$_have" | sort -V | head -n1)"
  [ "$_first" = "$_need" ]
}

dify_offline_tar_has_macos_metadata() {
  _ver="$(offline_read_dify_version)"
  _tar="$(find_dify_offline_tarball "$_ver" 2>/dev/null || true)"
  [ -n "${_tar:-}" ] || return 1
  tar -tzf "$_tar" 2>/dev/null \
    | grep -Eq '(^|/)(\.DS_Store|\._[^/]*|__MACOSX)(/|$)'
}

dify_rootfs_bundle_tarball() {
  _component="$1"
  _base=""
  for _base in $(offline_bundle_roots); do
    for _arch in $(offline_arch_aliases); do
      for _f in \
        "$_base/dify-rootfs/${_arch}/${_component}.tar.gz" \
        "$_base/dify-rootfs/${_component}-${_arch}.tar.gz" \
        "$_base/dify-rootfs/${_component}.tar.gz"
      do
        [ -f "$_f" ] || continue
        printf '%s\n' "$_f"
        return 0
      done
    done
  done
  return 1
}

dify_rootfs_bundle_complete() {
  dify_rootfs_bundle_tarball api >/dev/null 2>&1 \
    && dify_rootfs_bundle_tarball web >/dev/null 2>&1 \
    && dify_rootfs_bundle_tarball plugin-daemon >/dev/null 2>&1
}

aicodeaudit_offline_install() {
  case "${AICODEAUDIT_OFFLINE:-}" in
    0|no|false) return 1 ;;
    1|yes|true) return 0 ;;
  esac
  _base=""
  for _base in $(offline_bundle_roots); do
    [ -f "$_base/.offline-install" ] && return 0
  done
  find_runtime_el9_rpms_dir >/dev/null 2>&1 && return 0
  dify_offline_tar_prebuilt >/dev/null 2>&1 && return 0
  find_mysql_offline_bundle >/dev/null 2>&1 && return 0
  find_neo4j_offline_tarball >/dev/null 2>&1 && return 0
  find_dify_offline_tarball "$(offline_read_dify_version)" >/dev/null 2>&1 && return 0
  [ "${RELEASE_LAYOUT:-0}" = "1" ] && return 0
  return 1
}

offline_network_blocked() {
  aicodeaudit_offline_install
}

# 安装前校验完全离线所需资源；失败时打印缺失项
offline_preflight_check() {
  _fail=0
  _ver="$(offline_read_dify_version)"
  _pkg="${AICODEAUDIT_TARGET_PKG:-$(detect_pkg 2>/dev/null || true)}"
  _arch="$(offline_machine_arch)"

  case "$_pkg" in
    dnf|yum)
      :
      ;;
    apt)
      err "  [不支持] 完全离线安装包当前仅支持 RHEL 系 Linux x86_64/aarch64；检测到 Debian/Ubuntu"
      err "          请改用 Alibaba Cloud Linux 3 / Rocky 9，或另行制作 Debian 离线包"
      _fail=1
      ;;
    brew)
      err "  [不支持] 完全离线安装包当前仅支持 RHEL 系 Linux x86_64/aarch64；检测到 macOS"
      _fail=1
      ;;
    apk|pacman|zypper|"")
      err "  [不支持] 完全离线安装包当前仅支持 RHEL 系 Linux x86_64/aarch64；当前包管理器: ${_pkg:-unknown}"
      _fail=1
      ;;
  esac

  case "$_arch" in
    x86_64|amd64|aarch64|arm64)
      :
      ;;
    "")
      err "  [不支持] 无法识别 CPU 架构"
      _fail=1
      ;;
    *)
      err "  [不支持] 完全离线安装包当前仅支持 x86_64/aarch64；检测到架构: $_arch"
      _fail=1
      ;;
  esac

  if ! runtime_offline_bundle_complete >/dev/null 2>&1; then
    err "  [缺] runtime-<系统>-<架构>/rpms/（JDK8/nginx/postgresql/redis 等宿主运行依赖）"
    err "        $(offline_tag_diagnostics)"
    _fail=1
  fi

  if ! find_mysql_offline_bundle >/dev/null 2>&1; then
    err "  [缺] MySQL 离线包（mysql-*/ 或 mysql-*.runtime-rpms.tar）"
    err "        $(offline_tag_diagnostics)"
    _fail=1
  fi

  if ! neo4j_offline_bundle_complete >/dev/null 2>&1; then
    err "  [缺/损坏] Neo4j 完整离线包（需 bin/neo4j、neo4j-admin、cypher-shell，校验和必须匹配）"
    _fail=1
  fi

  if ! find_jdk21_offline_tarball >/dev/null 2>&1 \
    && ! runtime_offline_bundle_complete >/dev/null 2>&1; then
    err "  [缺] JDK 21 离线包（Neo4j 5.x 需要 Java 17/21；Neo4j 4.x 需要 Java 11）"
    _fail=1
  fi

  if [ "$_fail" -ne 0 ] && [ "${AICODEAUDIT_PREFLIGHT_EXHAUSTIVE:-0}" != "1" ]; then
    err "  [终止] 基础离线 RPM 资源不匹配，跳过 Dify 大包深度扫描。"
    err "          如需完整缺失清单，可设置 AICODEAUDIT_PREFLIGHT_EXHAUSTIVE=1 后重试。"
    return "$_fail"
  fi

  if dify_rootfs_bundle_complete >/dev/null 2>&1; then
    :
  else
    # rootfs 不完整时优先报告缺件，避免误走高 glibc 的 dify-offline tar 导致假失败
    _missing_rootfs=""
    dify_rootfs_bundle_tarball api >/dev/null 2>&1 || _missing_rootfs="${_missing_rootfs} api"
    dify_rootfs_bundle_tarball web >/dev/null 2>&1 || _missing_rootfs="${_missing_rootfs} web"
    dify_rootfs_bundle_tarball plugin-daemon >/dev/null 2>&1 || _missing_rootfs="${_missing_rootfs} plugin-daemon"
    _dify_tar="$(find_dify_offline_tarball "$_ver" 2>/dev/null || true)"
    _glibc_have="$(offline_glibc_version 2>/dev/null || true)"
    if [ -n "$_dify_tar" ]; then
      _glibc_req="$(dify_offline_tar_glibc_required "$_dify_tar" 2>/dev/null || true)"
      if [ -n "$_glibc_req" ] && [ -n "$_glibc_have" ] \
        && ! offline_version_ge "$_glibc_have" "$_glibc_req"; then
        err "  [缺] Dify rootfs 不完整（缺:${_missing_rootfs}）"
        err "        CentOS7/glibc ${_glibc_have} 不能使用 dify-offline tar（要求 glibc ${_glibc_req}）"
        err "        请补齐 third-party/dify-rootfs/<arch>/{api,web,plugin-daemon}.tar.gz"
        _fail=1
      elif ! dify_offline_tar_prebuilt >/dev/null 2>&1; then
        err "  [缺] Dify rootfs 不完整（缺:${_missing_rootfs}），且 dify-offline 预构建包不可用"
        _fail=1
      elif dify_offline_tar_has_macos_metadata >/dev/null 2>&1; then
        err "  [损坏] Dify 离线包包含 macOS AppleDouble 文件（._* / .DS_Store / __MACOSX），请重新打包"
        _fail=1
      fi
    else
      err "  [缺] Dify rootfs 不完整（缺:${_missing_rootfs}），且无 dify-offline-${_ver}.tar.gz"
      err "        CentOS7 请使用: sh scripts/pack-dify-rootfs.sh"
      _fail=1
    fi

    if ! find_dify_plugin_daemon_binary >/dev/null 2>&1; then
      # plugin-daemon 可由 rootfs 提供；仅在无 rootfs 且无独立二进制时失败
      if ! dify_rootfs_bundle_tarball plugin-daemon >/dev/null 2>&1; then
        err "  [缺] Dify plugin-daemon 二进制或 rootfs/plugin-daemon.tar.gz"
        _fail=1
      fi
    fi
  fi

  if ! find_dify_sandbox_dir >/dev/null 2>&1; then
    err "  [缺] Dify Sandbox 0.2.12（当前架构 rootfs.tar.gz；宿主 dify-sandbox 二进制仅作兼容保留）"
    _fail=1
  fi

  if ! find_squid_offline_rpms_dir >/dev/null 2>&1; then
    err "  [缺] Squid SSRF Proxy 离线 RPM（squid/<arch>/*.rpm）"
    _fail=1
  fi

  if ! find_uv_offline_binary >/dev/null 2>&1; then
    err "  [缺] uv 当前架构离线二进制（Dify plugin-daemon 安装插件所需）"
    _fail=1
  fi

  if ! find_weaviate_offline_binary >/dev/null 2>&1; then
    err "  [缺] Weaviate 1.27.0 当前架构二进制（weaviate/<arch>/weaviate）"
    _fail=1
  fi

  # CentOS7/EL7 自带 PostgreSQL 9.2，Dify 1.11+ / plugin-daemon 需要 PG≥10
  _runtime_tag="$(detect_runtime_tag 2>/dev/null || true)"
  case "${AICODEAUDIT_TARGET_RUNTIME_TAG:-$_runtime_tag}" in
    el7|centos7|rhel7)
      if ! find_postgresql_rootfs_tarball >/dev/null 2>&1; then
        # find_postgresql_rootfs_tarball 在 postgresql-rootfs.sh；未 source 时用路径探测
        _pg_ok=0
        for _base in $(offline_bundle_roots); do
          for _arch in $(offline_arch_aliases); do
            [ -f "$_base/postgresql-rootfs/${_arch}/postgres15.tar.gz" ] && _pg_ok=1 && break
          done
          [ "$_pg_ok" -eq 1 ] && break
        done
        if [ "$_pg_ok" -ne 1 ]; then
          err "  [缺] PostgreSQL 15 rootfs（third-party/postgresql-rootfs/<arch>/postgres15.tar.gz；EL7 必需）"
          _fail=1
        fi
      fi
      ;;
  esac

  return "$_fail"
}

# ── JDK 21（Neo4j）离线 tar ───────────────────────────────────
find_jdk21_offline_tarball() {
  _base=""
  _machine="$(offline_normalized_arch)"
  for _base in $(offline_bundle_roots); do
    _f=""
    _arch=""
    for _arch in $(offline_arch_aliases); do
      for _f in \
        "$_base"/jdk/*jdk*21*"${_arch}"*.tar.gz \
        "$_base"/jdk/OpenJDK21U-jdk_*"${_arch}"*_linux_hotspot_*.tar.gz \
        "$_base"/*jdk*21*"${_arch}"*.tar.gz
      do
        [ -f "$_f" ] || continue
        case "$_f" in *.sha256) continue ;; esac
        printf '%s\n' "$_f"
        return 0
      done
    done
    case "$_machine" in
      x86_64)
        for _f in \
          "$_base/jdk/OpenJDK21U-jdk_x64_linux_hotspot_"*.tar.gz \
          "$_base/jdk/"*jdk*21*x64*.tar.gz \
          "$_base/jdk/"*jdk*21*x86_64*.tar.gz \
          "$_base/"*jdk*21*x64*.tar.gz \
          "$_base/"*jdk*21*x86_64*.tar.gz
        do
          [ -f "$_f" ] || continue
          case "$_f" in *.sha256) continue ;; esac
          printf '%s\n' "$_f"
          return 0
        done
        ;;
      aarch64)
        # ARM 严禁回退到扁平的旧 x64 JDK 包。
        ;;
    esac
  done
  return 1
}

install_jdk21_from_offline() {
  _tar="$(find_jdk21_offline_tarball || true)"
  [ -n "${_tar:-}" ] || return 1
  _dest="${JDK21_OFFLINE_DIR:-/opt/java/jdk-21}"
  info "使用离线 JDK 21: $_tar -> $_dest"
  run_privileged mkdir -p "$(dirname "$_dest")"
  _tmpdir="$(offline_mktemp_dir jdk21-offline)"
  if ! tar -xzf "$_tar" -C "$_tmpdir"; then
    err "解压 JDK 21 离线包失败"
    rm -rf "$_tmpdir"
    return 1
  fi
  _src="$(find "$_tmpdir" -maxdepth 1 -type d -name 'jdk-*' ! -name '._*' | head -n1 || true)"
  [ -n "$_src" ] && [ -f "$_src/bin/java" ] || {
    err "JDK 21 离线包无效"
    rm -rf "$_tmpdir"
    return 1
  }
  run_privileged rm -rf "$_dest"
  run_privileged mkdir -p "$_dest"
  run_privileged cp -a "$_src"/. "$_dest"/
  run_privileged chmod 755 "$(dirname "$_dest")" "$_dest" 2>/dev/null || true
  run_privileged chmod +x "$_dest/bin/java" "$_dest/bin/"* 2>/dev/null || true
  rm -rf "$_tmpdir"
  export NEO4J_JAVA_HOME="$_dest"
  export JAVA21_HOME="$_dest"
  run_privileged ln -sfn "$_dest/bin/java" /usr/local/bin/java21 2>/dev/null || true
  info "JDK 21 已安装到 $_dest"
  return 0
}

# ── Weaviate 离线二进制 ───────────────────────────────────────
find_weaviate_offline_binary() {
  _base=""
  for _base in $(offline_bundle_roots); do
    _f=""
    _arch=""
    for _arch in $(offline_arch_aliases); do
      for _f in \
        "$_base/weaviate/$_arch/weaviate" \
        "$_base/weaviate/weaviate-${_arch}" \
        "$_base/weaviate/weaviate-"*"-linux-${_arch}" \
        "$_base/weaviate-"*"-linux-${_arch}"
      do
        [ -f "$_f" ] || continue
        printf '%s\n' "$_f"
        return 0
      done
    done
    _machine="$(offline_machine_arch)"
    case "$_machine" in
      x86_64|amd64)
        for _f in \
          "$_base/weaviate/weaviate" \
          "$_base/weaviate/weaviate-"*"-linux-amd64" \
          "$_base/weaviate-"*"-linux-amd64"
        do
          [ -f "$_f" ] || continue
          printf '%s\n' "$_f"
          return 0
        done
        ;;
    esac
  done
  return 1
}

install_weaviate_from_offline() {
  _src="$(find_weaviate_offline_binary || true)"
  [ -n "${_src:-}" ] || return 1
  info "使用离线 Weaviate: $_src"
  run_privileged mkdir -p /opt/weaviate
  if [ "$_src" != "/opt/weaviate/weaviate" ]; then
    run_privileged cp "$_src" /opt/weaviate/weaviate
  fi
  run_privileged chmod +x /opt/weaviate/weaviate
  run_privileged mkdir -p /etc/weaviate /var/lib/weaviate
  _weaviate_key="${DIFY_WEAVIATE_KEY:-WVF5YThaHlkYwhGUSmCRgsX3tD5ngdN8pkih}"
  {
    printf 'PERSISTENCE_DATA_PATH=/var/lib/weaviate\n'
    printf 'QUERY_DEFAULTS_LIMIT=25\n'
    printf 'AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true\n'
    printf 'DEFAULT_VECTORIZER_MODULE=none\n'
    printf 'CLUSTER_HOSTNAME=node1\n'
    printf 'AUTHENTICATION_APIKEY_ENABLED=true\n'
    printf 'AUTHENTICATION_APIKEY_ALLOWED_KEYS=%s\n' "$_weaviate_key"
    printf 'AUTHENTICATION_APIKEY_USERS=hello@dify.ai\n'
    printf 'AUTHORIZATION_ADMINLIST_ENABLED=true\n'
    printf 'AUTHORIZATION_ADMINLIST_USERS=hello@dify.ai\n'
    printf 'DISABLE_TELEMETRY=true\n'
    printf 'ENABLE_TOKENIZER_GSE=false\n'
    printf 'ENABLE_TOKENIZER_KAGOME_JA=false\n'
    printf 'ENABLE_TOKENIZER_KAGOME_KR=false\n'
  } | run_privileged tee /etc/weaviate/aicodeaudit.env >/dev/null
  run_privileged chmod 600 /etc/weaviate/aicodeaudit.env 2>/dev/null || true
  if systemctl_available 2>/dev/null || command -v systemctl >/dev/null 2>&1; then
    sed "s|ROOT_DIR_PLACEHOLDER|${ROOT_DIR:-}|g" "$INSTALL_DIR/templates/weaviate.service" \
      | run_privileged tee /etc/systemd/system/weaviate.service >/dev/null
    run_privileged systemctl daemon-reload 2>/dev/null || true
    enable_start_systemd weaviate.service 2>/dev/null || \
      run_privileged systemctl enable --now weaviate 2>/dev/null || true
  fi
  if ! port_open 8080 2>/dev/null; then
    # 无 systemd 或 systemctl 失败时：带上离线 env 直接拉起
    run_privileged sh -c '
      set -a
      [ -f /etc/weaviate/aicodeaudit.env ] && . /etc/weaviate/aicodeaudit.env
      set +a
      nohup /opt/weaviate/weaviate --host 0.0.0.0 --port 8080 --scheme http \
        >/var/log/weaviate.log 2>&1 &
    '
    sleep 2
  fi
  if wait_http "http://127.0.0.1:8080/v1/.well-known/ready" 45; then
    return 0
  fi
  # 部分 Weaviate 版本 ready 长时间 503，但 /v1/meta 已可用
  if wait_http "http://127.0.0.1:8080/v1/meta" 15; then
    warn "Weaviate ready 未返回 200，但 /v1/meta 可用，继续安装"
    return 0
  fi
  err "Weaviate 健康检查失败"
  return 1
}

# ── uv 离线二进制 ─────────────────────────────────────────────
find_uv_offline_binary() {
  _base=""
  _machine="$(offline_normalized_arch)"
  _verify_uv_exec=1
  case "$(detect_pkg 2>/dev/null || true)" in
    dnf|yum|apt|apk) _verify_uv_exec=1 ;;
    *) _verify_uv_exec=0 ;;
  esac
  for _base in $(offline_bundle_roots); do
    _f=""
    _arch=""
    for _arch in $(offline_arch_aliases); do
      for _f in \
        "$_base/tools/uv-${_arch}/uv" \
        "$_base/tools/uv-${_arch}" \
        "$_base/tools/uv-${_arch}-unknown-linux-gnu/uv"
      do
        [ -x "$_f" ] || continue
        offline_binary_path_arch_compatible "$_f" || continue
        [ "$_verify_uv_exec" -eq 0 ] || "$_f" --version >/dev/null 2>&1 || continue
        printf '%s\n' "$_f"
        return 0
      done
    done
    case "$_machine" in
      x86_64)
        for _f in \
          "$_base/tools/uv/uv" \
          "$_base/tools/uv-x86_64-unknown-linux-gnu/uv" \
          "$_base/tools/uv" \
          "$_base/uv"
        do
          [ -x "$_f" ] || continue
          [ "$_verify_uv_exec" -eq 0 ] || "$_f" --version >/dev/null 2>&1 || continue
          printf '%s\n' "$_f"
          return 0
        done
        ;;
    esac
  done
  return 1
}

install_uv_from_offline() {
  _bin="$(find_uv_offline_binary || true)"
  [ -n "${_bin:-}" ] || return 1
  info "使用离线 uv: $_bin"
  run_privileged mkdir -p /usr/local/bin
  run_privileged cp "$_bin" /usr/local/bin/uv
  run_privileged chmod +x /usr/local/bin/uv
  command -v uv >/dev/null 2>&1
}

# ── Python wheels（poetry/uv 等）离线 ─────────────────────────
find_python_wheels_dir() {
  _base=""
  _arch="$(offline_normalized_arch)"
  for _base in $(offline_bundle_roots); do
    _d=""
    for _d in \
      "$_base/python-wheels-${_arch}" \
      "$_base/pip-wheels-${_arch}" \
      "$_base/python-wheels" \
      "$_base/pip-wheels"; do
      if [ -d "$_d" ] && ls "$_d"/*.whl >/dev/null 2>&1; then
        find "$_d" -maxdepth 1 -type f \
          \( -name '*macosx*.whl' -o -name '*win*.whl' \) \
          -print -quit 2>/dev/null | grep -q . && continue
        case "$_arch" in
          aarch64)
            find "$_d" -maxdepth 1 -type f \
              \( -name '*x86_64*.whl' -o -name '*amd64*.whl' \) \
              -print -quit 2>/dev/null | grep -q . && continue
            ;;
          x86_64)
            find "$_d" -maxdepth 1 -type f \
              \( -name '*aarch64*.whl' -o -name '*arm64*.whl' \) \
              -print -quit 2>/dev/null | grep -q . && continue
            ;;
        esac
        printf '%s\n' "$_d"
        return 0
      fi
    done
  done
  return 1
}

# Dify 插件依赖 wheels（plugin-daemon uv pip install --no-index）
find_plugin_python_wheels_dir() {
  _base=""
  _arch="$(offline_normalized_arch)"
  for _base in $(offline_bundle_roots); do
    for _d in \
      "$_base/python-wheels-plugins-${_arch}" \
      "$_base/plugin-python-wheels-${_arch}" \
      "$_base/python-wheels-plugins"; do
      if [ -d "$_d" ] && ls "$_d"/*.whl >/dev/null 2>&1; then
        find "$_d" -maxdepth 1 -type f \
          \( -name '*macosx*.whl' -o -name '*win*.whl' \) \
          -print -quit 2>/dev/null | grep -q . && continue
        case "$_arch" in
          aarch64)
            find "$_d" -maxdepth 1 -type f \
              \( -name '*x86_64*.whl' -o -name '*amd64*.whl' \) \
              -print -quit 2>/dev/null | grep -q . && continue
            ;;
          x86_64)
            find "$_d" -maxdepth 1 -type f \
              \( -name '*aarch64*.whl' -o -name '*arm64*.whl' \) \
              -print -quit 2>/dev/null | grep -q . && continue
            ;;
        esac
        printf '%s\n' "$_d"
        return 0
      fi
    done
  done
  return 1
}

install_plugin_python_wheels_offline() {
  # 拷贝到 plugin-daemon storage，便于 rootfs bind-mount 后 chroot 内可见
  _dest_storage="${1:-}"
  [ -n "$_dest_storage" ] || return 1
  _src="$(find_plugin_python_wheels_dir || true)"
  [ -n "${_src:-}" ] || return 1
  _dst="$_dest_storage/python-wheels"
  mkdir -p "$_dst"
  # 增量同步：避免每次全量覆盖拖慢安装
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete "$_src"/ "$_dst"/ 2>/dev/null || cp -f "$_src"/*.whl "$_dst/"
  else
    cp -f "$_src"/*.whl "$_dst/"
  fi
  ls "$_dst"/*.whl >/dev/null 2>&1 || return 1
  printf '%s\n' "$_dst"
}

install_pip_wheel_offline() {
  _pkg="$1"
  _wheels="$(find_python_wheels_dir || true)"
  _py="${2:-$(command -v pip3 2>/dev/null || command -v python3 2>/dev/null)}"
  [ -n "${_wheels:-}" ] || return 1
  [ -n "${_py:-}" ] || return 1
  if command -v pip3 >/dev/null 2>&1; then
    run_privileged env PIP_NO_INDEX=1 PIP_FIND_LINKS="$_wheels" \
      pip3 install --no-index --find-links="$_wheels" "$_pkg" 2>/dev/null \
      || pip3 install --user --no-index --find-links="$_wheels" "$_pkg" 2>/dev/null
    return $?
  fi
  return 1
}

# ── RHEL 系 RPM 离线包 ────────────────────────────────────────
find_runtime_offline_rpms_dir() {
  _base=""
  for _base in $(offline_bundle_roots); do
    _d=""
    for _d in $(offline_runtime_rpm_dir_candidates "$_base"); do
      if [ -d "$_d" ] && ls "$_d"/*.rpm >/dev/null 2>&1 \
        && offline_runtime_tag_compatible "$_d" \
        && offline_rpm_dir_arch_compatible "$_d"; then
        printf '%s\n' "$_d"
        return 0
      fi
    done
  done
  return 1
}

runtime_offline_bundle_complete() {
  _dir="$(find_runtime_offline_rpms_dir 2>/dev/null || true)"
  [ -n "${_dir:-}" ] || return 1
  for _pattern in \
    'java-1.8.0-openjdk-headless-*.rpm' \
    'nginx-*.rpm' \
    'postgresql-server-*.rpm' \
    'postgresql-contrib-*.rpm' \
    'redis-*.rpm'
  do
    find "$_dir" -maxdepth 1 -type f -name "$_pattern" -print -quit 2>/dev/null | grep -q . \
      || return 1
  done
  return 0
}

find_runtime_el9_rpms_dir() {
  find_runtime_offline_rpms_dir
}

# Dify 离线 tar.gz（与 install.sh 同级或 third-party/）
find_dify_offline_tarball() {
  ver="${1:-1.11.4}"
  _base=""
  for _base in $(offline_bundle_roots); do
    _f=""
    for _arch in $(offline_arch_aliases); do
      for _f in \
        "$_base/dify-offline-${ver}-${_arch}.tar.gz" \
        "$_base"/dify-offline-*"${_arch}"*.tar.gz
      do
        [ -f "$_f" ] || continue
        case "$_f" in *.sha256) continue ;; esac
        dify_offline_tar_arch_compatible "$_f" || continue
        printf '%s\n' "$_f"
        return 0
      done
    done
    for _f in \
      "$_base/dify-offline-${ver}.tar.gz" \
      "$_base/dify-offline-"*.tar.gz
    do
      [ -f "$_f" ] || continue
      case "$_f" in *.sha256) continue ;; esac
      dify_offline_tar_arch_compatible "$_f" || continue
      printf '%s\n' "$_f"
      return 0
    done
  done
  return 1
}

# Dify 离线已解压目录
find_dify_offline_dir() {
  ver="${1:-1.11.4}"
  _base=""
  for _base in $(offline_bundle_roots); do
    _d=""
    for _d in \
      "$_base/dify" \
      "$_base/dify-offline-${ver}" \
      "$_base/dify-offline"
    do
      if [ -d "$_d/api" ]; then
        printf '%s\n' "$_d"
        return 0
      fi
    done
  done
  return 1
}

# EL7 离线闭包常夹带基础库小版本升级；目标机上 anaconda/旧包（libselinux-python、
# audit、dracut、glibc-devel 等）Require 精确旧 NEVRA，导致多版本冲突。
# 与系统默认 Python 2 无关。策略：yum 路径只「补装缺失包」，不升级已装系统包。
clear_offline_rpm_version_blockers() {
  _blockers="
    krb5-devel
    libkadm5
    libselinux-devel
    libsepol-devel
    libcom_err-devel
    e2fsprogs-devel
    libss-devel
    keyutils-libs-devel
    openssl-devel
    zlib-devel
    pcre-devel
    libffi-devel
    bzip2-devel
    xz-devel
    ncurses-devel
    readline-devel
    sqlite-devel
    python-devel
    python2-devel
    glibc-devel
    glibc-headers
    pam-devel
    audit-libs-devel
    libdb-devel
    device-mapper-devel
  "
  _removed=""
  for _p in $_blockers; do
    if rpm -q "$_p" >/dev/null 2>&1; then
      info "卸载阻断离线 RPM 升级的包: $_p"
      if run_privileged rpm -e --nodeps "$_p" 2>/dev/null; then
        _removed="$_removed $_p"
      elif command -v yum >/dev/null 2>&1; then
        run_privileged yum remove -y "$_p" 2>/dev/null || true
        _removed="$_removed $_p"
      fi
    fi
  done
  if [ -n "$(echo "$_removed" | tr -d '[:space:]')" ]; then
    warn "已移除版本锁定包（多为 *-devel，不影响运行时）:$_removed"
  fi
}

# 包名已在系统中：跳过离线同名 RPM，避免升级基础库触发精确依赖冲突
offline_rpm_already_installed() {
  _rpmfile="$1"
  _name=""
  _name="$(rpm -qp --qf '%{NAME}' "$_rpmfile" 2>/dev/null)" || return 1
  [ -n "$_name" ] || return 1
  rpm -q "$_name" >/dev/null 2>&1
}

# 收集离线 RPM；_mode=missing_only 只装系统尚无的包（EL7 yum 默认）
collect_offline_rpms_from_dir() {
  _rpmdir="$1"
  _mode="${2:-all}"
  _out=""
  _skipped=0
  while IFS= read -r _f; do
    [ -n "$_f" ] || continue
    if [ "$_mode" = "missing_only" ] && offline_rpm_already_installed "$_f"; then
      _skipped=$((_skipped + 1))
      continue
    fi
    _out="$_out $_f"
  done <<EOF
$(find "$_rpmdir" -maxdepth 2 -type f -name '*.rpm' \
  ! -name '._*' \
  ! -name '*-debuginfo-*' ! -name '*-debugsource-*' \
  ! -name '*-devel-*' ! -name '*-devel.*.rpm' \
  ! -name 'postgresql15*.rpm' \
  -print 2>/dev/null | LC_ALL=C sort)
EOF
  if [ "$_skipped" -gt 0 ]; then
    info "已跳过 $_skipped 个已安装 RPM（保留系统版本，仅补装缺失包）" >&2
  fi
  printf '%s\n' "$_out"
}

# 确保离线 RPM 目录有 yum repodata（CentOS7：本地 repo + 指定包名，避免整目录升级）
ensure_offline_yum_repodata() {
  _dir="$1"
  [ -d "$_dir" ] || return 1
  if [ -f "$_dir/repodata/repomd.xml" ]; then
    return 0
  fi
  info "离线 RPM 目录无 repodata，尝试生成本地 yum 仓库元数据: $_dir"
  if command -v createrepo_c >/dev/null 2>&1; then
    run_privileged createrepo_c --quiet "$_dir" 2>/dev/null && [ -f "$_dir/repodata/repomd.xml" ] && return 0
  fi
  if command -v createrepo >/dev/null 2>&1; then
    run_privileged createrepo -q "$_dir" 2>/dev/null && [ -f "$_dir/repodata/repomd.xml" ] && return 0
  fi
  # 从同目录引导安装 createrepo（仅元数据工具，不影响业务包）
  _cr="$(find "$_dir" -maxdepth 1 -type f -name 'createrepo-*.rpm' ! -name '._*' 2>/dev/null | head -n1 || true)"
  if [ -n "$_cr" ]; then
    for _dep in deltarpm python-deltarpm libxml2-python; do
      rpm -q "$_dep" >/dev/null 2>&1 && continue
      _f="$(find "$_dir" -maxdepth 1 -type f -name "${_dep}-*.rpm" \
        ! -name '._*' ! -name '*-devel-*' ! -name '*-debuginfo-*' 2>/dev/null | head -n1 || true)"
      [ -n "$_f" ] || continue
      run_privileged rpm -Uvh --nodeps "$_f" >/dev/null 2>&1 || true
    done
    rpm -q createrepo >/dev/null 2>&1 \
      || run_privileged rpm -Uvh --nodeps "$_cr" >/dev/null 2>&1 \
      || true
    if command -v createrepo >/dev/null 2>&1; then
      run_privileged createrepo -q "$_dir" 2>/dev/null && [ -f "$_dir/repodata/repomd.xml" ] && return 0
    fi
  fi
  warn "无法生成 repodata（缺少 createrepo）；将回退为按包名解析依赖闭包"
  return 1
}

# 在离线目录中按包名查找 RPM（精确匹配 NAME）
find_offline_rpm_by_name() {
  _dir="$1"
  _name="$2"
  _hit=""
  while IFS= read -r _f; do
    [ -n "$_f" ] || continue
    _n="$(rpm -qp --qf '%{NAME}' "$_f" 2>/dev/null || true)"
    if [ "$_n" = "$_name" ]; then
      _hit="$_f"
      break
    fi
  done <<EOF
$(find "$_dir" -maxdepth 2 -type f -name "${_name}-*.rpm" \
  ! -name '._*' ! -name '*-debuginfo-*' ! -name '*-debugsource-*' \
  ! -name '*-devel-*' ! -name 'postgresql15*.rpm' 2>/dev/null | LC_ALL=C sort)
EOF
  [ -n "$_hit" ] || return 1
  printf '%s\n' "$_hit"
}

# 仅收集「指定包 + 其未满足依赖」对应的本地 RPM（不拉入无关的 glibc/dracut 升级）
collect_named_rpm_closure() {
  _dir="$1"
  shift
  _queue=""
  _seen=" "
  _files=""
  for _p in "$@"; do
    _queue="$_queue $_p"
  done
  _guard=0
  while [ -n "$(echo "$_queue" | tr -d '[:space:]')" ] && [ "$_guard" -lt 500 ]; do
    _guard=$((_guard + 1))
    _next=""
    for _p in $_queue; do
      case "$_seen" in
        *" $_p "*) continue ;;
      esac
      _seen="$_seen$_p "
      if rpm -q "$_p" >/dev/null 2>&1; then
        continue
      fi
      _rpm="$(find_offline_rpm_by_name "$_dir" "$_p" 2>/dev/null || true)"
      if [ -z "$_rpm" ]; then
        continue
      fi
      _files="$_files $_rpm"
      # 未满足依赖 → 继续在离线目录中找提供者
      while IFS= read -r _req; do
        [ -n "$_req" ] || continue
        case "$_req" in
          rpmlib\(*|*/bin/*|*/usr/bin/*|*/sbin/*) continue ;;
        esac
        if rpm -q --whatprovides "$_req" >/dev/null 2>&1; then
          continue
        fi
        _prov=""
        while IFS= read -r _cand; do
          [ -n "$_cand" ] || continue
          if rpm -qp --provides "$_cand" 2>/dev/null | grep -Fxq "$_req" \
            || rpm -qp --provides "$_cand" 2>/dev/null | grep -Fq "$_req"; then
            _prov="$(rpm -qp --qf '%{NAME}' "$_cand" 2>/dev/null || true)"
            [ -n "$_prov" ] && break
          fi
        done <<EOF2
$(find "$_dir" -maxdepth 2 -type f -name '*.rpm' \
  ! -name '._*' ! -name '*-debuginfo-*' ! -name '*-devel-*' ! -name 'postgresql15*.rpm' \
  2>/dev/null)
EOF2
        if [ -n "$_prov" ]; then
          case "$_seen" in
            *" $_prov "*) ;;
            *) _next="$_next $_prov" ;;
          esac
        fi
      done <<EOF3
$(rpm -qpR "$_rpm" 2>/dev/null || true)
EOF3
    done
    _queue="$_next"
  done
  printf '%s\n' "$_files"
}

install_yum_local_repo_packages() {
  _rpmdir="$1"
  shift
  [ "$#" -gt 0 ] || return 1
  ensure_offline_yum_repodata "$_rpmdir" || return 1
  _yum="yum"
  if type rhel_pkg_real_bin >/dev/null 2>&1; then
    _yum="$(rhel_pkg_real_bin yum 2>/dev/null || printf '%s\n' yum)"
  fi
  _repo_file="/etc/yum.repos.d/aicodeaudit-local.repo"
  _tmp_repo="${TMPDIR:-/tmp}/aicodeaudit-local.repo.$$"
  {
    printf '[aicodeaudit-local]\n'
    printf 'name=AICodeaudit local offline RPMs\n'
    printf 'baseurl=file://%s\n' "$_rpmdir"
    printf 'enabled=1\n'
    printf 'gpgcheck=0\n'
    printf 'repo_gpgcheck=0\n'
  } >"$_tmp_repo"
  run_privileged cp "$_tmp_repo" "$_repo_file"
  rm -f "$_tmp_repo"
  info "yum 本地仓库安装（仅指定包，不整目录升级）: $*"
  if run_privileged "$_yum" clean metadata --disablerepo='*' --enablerepo='aicodeaudit-local' >/dev/null 2>&1 \
    && run_privileged "$_yum" --disablerepo='*' --enablerepo='aicodeaudit-local' install -y "$@"; then
    # 用完禁用，避免后续误用
    run_privileged sed -i 's/^enabled=1/enabled=0/' "$_repo_file" 2>/dev/null || true
    return 0
  fi
  run_privileged sed -i 's/^enabled=1/enabled=0/' "$_repo_file" 2>/dev/null || true
  return 1
}

install_rpms_from_dir() {
  _rpmdir="$1"
  shift
  [ -d "$_rpmdir" ] || return 1

  clear_offline_rpm_version_blockers

  # dnf：有包名 + repodata（或可生成）时走本地仓库，只装指定包
  if [ "$#" -gt 0 ] && command -v dnf >/dev/null 2>&1; then
    if ensure_offline_yum_repodata "$_rpmdir" 2>/dev/null || [ -d "$_rpmdir/repodata" ]; then
      info "dnf 本地仓库安装（完全离线，仅指定包）: $_rpmdir"
      run_privileged dnf install -y --allowerasing \
        --disablerepo='*' \
        --repofrompath=aicodeaudit-local,"file://$_rpmdir" \
        --setopt=aicodeaudit-local.gpgcheck=0 \
        --setopt=aicodeaudit-local.repo_gpgcheck=0 \
        --setopt=aicodeaudit-local.module_hotfixes=1 \
        --setopt=localpkg_gpgcheck=0 \
        "$@" && return 0
      warn "dnf 本地仓库安装失败，尝试其它回退"
    fi
  fi

  # CentOS 7 / yum：优先本地 repo + 指定包名（不会把 glibc/dracut/libselinux 整目录升级）
  if [ "$#" -gt 0 ] && command -v yum >/dev/null 2>&1 && ! command -v dnf >/dev/null 2>&1; then
    if install_yum_local_repo_packages "$_rpmdir" "$@"; then
      return 0
    fi
    warn "yum 本地仓库方式失败，回退为指定包依赖闭包 localinstall"
    _rpms="$(collect_named_rpm_closure "$_rpmdir" "$@")"
    if [ -z "$(echo "$_rpms" | tr -d '[:space:]')" ]; then
      info "指定包均已安装或离线目录中无匹配 RPM，跳过"
      return 0
    fi
    info "yum localinstall 指定包闭包（$(echo $_rpms | wc -w | tr -d ' ') 个 RPM）"
    # shellcheck disable=SC2086
    if run_privileged yum --disablerepo='*' localinstall -y $_rpms; then
      return 0
    fi
    # shellcheck disable=SC2086
    run_privileged yum --disablerepo='*' localinstall -y --skip-broken $_rpms || {
      err "离线 RPM 事务失败：指定包依赖无法满足或仍有版本冲突"
      return 1
    }
    return 0
  fi

  # 无指定包名：仅补装缺失包（禁止整目录强制升级）
  if command -v yum >/dev/null 2>&1 && ! command -v dnf >/dev/null 2>&1; then
    _rpms="$(collect_offline_rpms_from_dir "$_rpmdir" missing_only)"
    if [ -z "$(echo "$_rpms" | tr -d '[:space:]')" ]; then
      info "离线 RPM：系统已具备目录中全部包名，跳过 yum 事务"
      return 0
    fi
    info "rpm 本地补装（仅缺失包，离线）: $_rpmdir"
    # shellcheck disable=SC2086
    if run_privileged yum --disablerepo='*' localinstall -y $_rpms; then
      return 0
    fi
    warn "补装仍有冲突，尝试 --skip-broken 后重试"
    # shellcheck disable=SC2086
    run_privileged yum --disablerepo='*' localinstall -y --skip-broken $_rpms || {
      err "离线 RPM 事务失败：依赖闭包不完整或存在多版本冲突"
      return 1
    }
    return 0
  fi

  _rpms="$(collect_offline_rpms_from_dir "$_rpmdir" all)"
  if [ -z "$(echo "$_rpms" | tr -d '[:space:]')" ]; then
    err "离线 RPM 目录为空: $_rpmdir"
    return 1
  fi
  info "rpm 本地安装（离线）: $_rpmdir"
  if command -v dnf >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    if ! run_privileged dnf install -y --allowerasing --disablerepo='*' --setopt=localpkg_gpgcheck=0 $_rpms; then
      warn "全量离线 RPM 事务失败，改为仅补装缺失包后重试"
      _rpms="$(collect_offline_rpms_from_dir "$_rpmdir" missing_only)"
      # shellcheck disable=SC2086
      run_privileged dnf install -y --allowerasing --disablerepo='*' --setopt=localpkg_gpgcheck=0 $_rpms || {
        err "离线 RPM 事务失败：依赖闭包不完整或存在多版本冲突"
        return 1
      }
    fi
  else
    err "离线 RPM 安装需要 dnf 或 yum，禁止使用 rpm --nodeps 绕过依赖"
    return 1
  fi
}

install_runtime_from_offline() {
  _dir="$(find_runtime_offline_rpms_dir || true)"
  [ -n "${_dir:-}" ] || return 1
  install_rpms_from_dir "$_dir" \
    java-1.8.0-openjdk-headless \
    curl git nginx iproute nmap-ncat \
    postgresql-server postgresql-contrib redis
  return $?
}

install_runtime_el9_from_offline() {
  install_runtime_from_offline
}

# Dify 离线包依赖/构建产物检查
dify_api_prebuilt() {
  _root="$1"
  [ -d "$_root/api/.venv" ]
}

dify_web_node_modules_ready() {
  _root="$1"
  [ -d "$_root/web/node_modules" ]
}

dify_web_build_ready() {
  _root="$1"
  [ -d "$_root/web/.next/static" ] \
    && [ -f "$_root/web/server.js" ]
}

dify_offline_deps_prebuilt() {
  _root="$1"
  dify_api_prebuilt "$_root" && dify_web_build_ready "$_root"
}
