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

offline_arch_aliases() {
  _arch="$(uname -m 2>/dev/null || true)"
  case "$_arch" in
    x86_64|amd64) printf '%s\n' x86_64 amd64 ;;
    aarch64|arm64) printf '%s\n' aarch64 arm64 ;;
    *) [ -n "$_arch" ] && printf '%s\n' "$_arch" ;;
  esac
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
    _machine="$(uname -m 2>/dev/null || true)"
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
  _machine="$(uname -m 2>/dev/null || true)"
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
  _machine="$(uname -m 2>/dev/null || true)"
  case "$_machine" in
    x86_64|amd64) _arches="x86_64 amd64" ;;
    aarch64|arm64) _arches="aarch64 arm64" ;;
    *) return 1 ;;
  esac
  for _base in $(offline_bundle_roots); do
    for _arch in $_arches; do
      _dir="$_base/squid/$_arch"
      if [ -d "$_dir" ] && ls "$_dir"/*.rpm >/dev/null 2>&1; then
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
  install_rpms_from_dir "$_dir" || return 1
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
  else
    run_privileged squid -f /etc/squid/squid.conf -sY >/var/log/squid/native.log 2>&1 || true
  fi
  wait_port 3128 "Squid SSRF proxy" 30
}

offline_runtime_rpm_dir_candidates() {
  _base="$1"
  _tag=""
  for _tag in $(os_runtime_tag_candidates 2>/dev/null || true); do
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
  for _tag in $(os_runtime_tag_candidates 2>/dev/null || true); do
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

# 返回 MySQL el9 RPM bundle tar、runtime-rpms.tar，或已解压目录中含 mysql-community-server*.rpm 的路径
find_mysql_offline_bundle() {
  _base=""
  for _base in $(offline_bundle_roots); do
    _tag=""
    _f=""
    for _tag in $(os_runtime_tag_candidates 2>/dev/null || true); do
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
        printf '%s\n' "$_f"
        return 0
      done
    done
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
      printf '%s\n' "$_f"
      return 0
    done
    for _f in $(offline_mysql_dir_candidates "$_base"); do
      [ -d "$_f" ] || continue
      if ls "$_f"/mysql-community-server-*.rpm >/dev/null 2>&1 \
        || ls "$_f"/mysql-server-*.rpm >/dev/null 2>&1; then
        printf '%s\n' "$_f"
        return 0
      fi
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
    _tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/mysql-offline.XXXXXX")"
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
    install_rpms_from_dir "$_rpmdir" || {
      [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
      return 1
    }
    [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
    return 0
  fi

  # 安装顺序：common → client-plugins → libs → client → ICU → server（跳过 debug/test/devel）
  _rpms=""
  for _pat in \
    'mysql-community-common-*.rpm' \
    'mysql-community-client-plugins-*.rpm' \
    'mysql-community-libs-*.rpm' \
    'mysql-community-client-*.rpm' \
    'mysql-community-icu-data-files-*.rpm' \
    'mysql-community-server-*.rpm'
  do
    _m="$(find "$_rpmdir" -maxdepth 2 -type f -name "$_pat" ! -name '*-debuginfo-*' ! -name '*-debugsource-*' ! -name '*-test-*' ! -name '*-devel-*' 2>/dev/null | head -n1 || true)"
    # client 通配会误匹配 client-plugins；已先装 plugins，跳过重复
    if [ "$_pat" = 'mysql-community-client-*.rpm' ]; then
      _m="$(find "$_rpmdir" -maxdepth 2 -type f -name 'mysql-community-client-*.rpm' ! -name '*-plugins-*' ! -name '*-debug*' 2>/dev/null | head -n1 || true)"
    fi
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
    if ! run_privileged dnf install -y --disablerepo='*' --setopt=localpkg_gpgcheck=0 $_rpms; then
      # shellcheck disable=SC2086
      run_privileged rpm -Uvh --nodeps $_rpms || {
        [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
        return 1
      }
    fi
  elif command -v yum >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    run_privileged yum localinstall -y $_rpms \
      || run_privileged rpm -Uvh --nodeps $_rpms || {
        [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
        return 1
      }
  else
    # shellcheck disable=SC2086
    run_privileged rpm -Uvh --nodeps $_rpms || {
      [ -n "$_tmpdir" ] && rm -rf "$_tmpdir"
      return 1
    }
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

  _tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/neo4j-offline.XXXXXX")"
  if ! tar -xzf "$_tar" -C "$_tmpdir"; then
    err "解压 Neo4j 离线包失败"
    rm -rf "$_tmpdir"
    return 1
  fi
  _src_dir="$(find "$_tmpdir" -maxdepth 1 -type d -name 'neo4j*' | head -n1 || true)"
  if [ -z "$_src_dir" ] || [ ! -x "$_src_dir/bin/neo4j" ]; then
    err "离线包内容无效（缺少 bin/neo4j）"
    rm -rf "$_tmpdir"
    return 1
  fi

  _dest="${NEO4J_HOME_OFFLINE:-/opt/neo4j}"
  run_privileged mkdir -p "$_dest"
  run_privileged rm -rf "$_dest"/*
  run_privileged cp -a "$_src_dir"/. "$_dest"/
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
After=network-online.target
Wants=network-online.target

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
  tar -tzf "$_tar" 2>/dev/null | grep -q '\.aicodeaudit-dify-deps-ready'
}

dify_offline_tar_has_macos_metadata() {
  _ver="$(offline_read_dify_version)"
  _tar="$(find_dify_offline_tarball "$_ver" 2>/dev/null || true)"
  [ -n "${_tar:-}" ] || return 1
  tar -tzf "$_tar" 2>/dev/null \
    | grep -Eq '(^|/)(\.DS_Store|\._[^/]*|__MACOSX)(/|$)'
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
  _pkg="$(detect_pkg 2>/dev/null || true)"
  _arch="$(uname -m 2>/dev/null || true)"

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

  if ! find_runtime_offline_rpms_dir >/dev/null 2>&1; then
    if ! command -v java >/dev/null 2>&1 \
      || ! resolve_python311_bin >/dev/null 2>&1 \
      || ! command -v nginx >/dev/null 2>&1; then
      err "  [缺] runtime-*/rpms/（JDK/nginx/python/postgresql/redis/node）"
      _fail=1
    fi
  fi

  if ! find_mysql_offline_bundle >/dev/null 2>&1 && ! port_open 3306; then
    err "  [缺] MySQL 离线包（mysql-*/ 或 mysql-*.runtime-rpms.tar）"
    _fail=1
  fi

  if ! find_neo4j_offline_tarball >/dev/null 2>&1 && ! port_open 7687; then
    err "  [缺] Neo4j 离线包（neo4j-community-*-unix.tar.gz）"
    _fail=1
  fi

  if ! find_jdk21_offline_tarball >/dev/null 2>&1 \
    && ! find_runtime_offline_rpms_dir >/dev/null 2>&1 \
    && ! resolve_neo4j_java_home >/dev/null 2>&1 \
    && ! port_open 7687; then
    err "  [缺] JDK 21 离线包（Neo4j 5.x 需要 Java 17/21；Neo4j 4.x 需要 Java 11）"
    _fail=1
  fi

  if ! find_dify_offline_tarball "$_ver" >/dev/null 2>&1; then
    err "  [缺] Dify 离线包（dify-offline-${_ver}.tar.gz）"
    _fail=1
  elif ! dify_offline_tar_prebuilt >/dev/null 2>&1; then
    err "  [缺] Dify 预构建依赖（请用 BUILD_OFFLINE_DEPS=1 重新打包 dify-offline）"
    _fail=1
  elif dify_offline_tar_has_macos_metadata >/dev/null 2>&1; then
    err "  [损坏] Dify 离线包包含 macOS AppleDouble 文件（._* / .DS_Store / __MACOSX），请重新打包"
    _fail=1
  fi

  if ! find_dify_plugin_daemon_binary >/dev/null 2>&1 && ! port_open 5002; then
    err "  [缺] Dify plugin-daemon 离线二进制（plugin-daemon/<arch>/dify-plugin-daemon）"
    _fail=1
  fi

  if ! find_dify_sandbox_dir >/dev/null 2>&1 && ! port_open 8194; then
    err "  [缺] Dify Sandbox 0.2.12（当前架构 rootfs.tar.gz；宿主 dify-sandbox 二进制仅作兼容保留）"
    _fail=1
  fi

  if ! find_squid_offline_rpms_dir >/dev/null 2>&1 \
    && ! command -v squid >/dev/null 2>&1 \
    && ! port_open 3128; then
    err "  [缺] Squid SSRF Proxy 离线 RPM（squid/<arch>/*.rpm）"
    _fail=1
  fi

  if ! find_uv_offline_binary >/dev/null 2>&1 \
    && ! find_python_wheels_dir >/dev/null 2>&1 \
    && ! command -v uv >/dev/null 2>&1; then
    warn "  [可选] uv 离线二进制（tools/uv/uv）或 python-wheels/uv*.whl（Dify 预构建包可跳过）"
  fi

  if ! find_weaviate_offline_binary >/dev/null 2>&1 && ! port_open 8080; then
    err "  [缺] Weaviate 1.27.0 当前架构二进制（weaviate/<arch>/weaviate）"
    _fail=1
  fi

  return "$_fail"
}

# ── JDK 21（Neo4j）离线 tar ───────────────────────────────────
find_jdk21_offline_tarball() {
  _base=""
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
    for _f in \
      "$_base/jdk/OpenJDK21U-jdk_x64_linux_hotspot_"*.tar.gz \
      "$_base/jdk/"*jdk*21*.tar.gz \
      "$_base/jdk/"*.tar.gz \
      "$_base/"*jdk*21*.tar.gz \
      "$_base/OpenJDK21U-"*.tar.gz
    do
      [ -f "$_f" ] || continue
      case "$_f" in *.sha256) continue ;; esac
      printf '%s\n' "$_f"
      return 0
    done
  done
  return 1
}

install_jdk21_from_offline() {
  _tar="$(find_jdk21_offline_tarball || true)"
  [ -n "${_tar:-}" ] || return 1
  _dest="${JDK21_OFFLINE_DIR:-/opt/java/jdk-21}"
  info "使用离线 JDK 21: $_tar -> $_dest"
  run_privileged mkdir -p "$(dirname "$_dest")"
  _tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/jdk21-offline.XXXXXX")"
  if ! tar -xzf "$_tar" -C "$_tmpdir"; then
    err "解压 JDK 21 离线包失败"
    rm -rf "$_tmpdir"
    return 1
  fi
  _src="$(find "$_tmpdir" -maxdepth 1 -type d -name 'jdk-*' | head -n1 || true)"
  [ -n "$_src" ] && [ -x "$_src/bin/java" ] || {
    err "JDK 21 离线包无效"
    rm -rf "$_tmpdir"
    return 1
  }
  run_privileged rm -rf "$_dest"
  run_privileged mkdir -p "$_dest"
  run_privileged cp -a "$_src"/. "$_dest"/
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
    _machine="$(uname -m 2>/dev/null || true)"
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
    printf 'DISABLE_TELEMETRY=false\n'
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
  else
    run_privileged /opt/weaviate/weaviate --host 0.0.0.0 --port 8080 --scheme http \
      >/var/log/weaviate.log 2>&1 &
  fi
  if ! wait_http "http://127.0.0.1:8080/v1/.well-known/ready" 45; then
    err "Weaviate 健康检查失败"
    return 1
  fi
  return 0
}

# ── uv 离线二进制 ─────────────────────────────────────────────
find_uv_offline_binary() {
  _base=""
  for _base in $(offline_bundle_roots); do
    _f=""
    _arch=""
    for _arch in $(offline_arch_aliases); do
      for _f in \
        "$_base/tools/uv-${_arch}/uv" \
        "$_base/tools/uv-${_arch}" \
        "$_base/tools/uv-${_arch}-unknown-linux-gnu/uv" \
        "$_base/tools/uv-aarch64-unknown-linux-gnu/uv" \
        "$_base/tools/uv-x86_64-unknown-linux-gnu/uv"
      do
        [ -x "$_f" ] && printf '%s\n' "$_f" && return 0
      done
    done
    for _f in \
      "$_base/tools/uv/uv" \
      "$_base/tools/uv-x86_64-unknown-linux-gnu/uv" \
      "$_base/tools/uv" \
      "$_base/uv"
    do
      [ -x "$_f" ] && printf '%s\n' "$_f" && return 0
    done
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
  for _base in $(offline_bundle_roots); do
    _d=""
    for _d in "$_base/python-wheels" "$_base/pip-wheels"; do
      if [ -d "$_d" ] && ls "$_d"/*.whl >/dev/null 2>&1; then
        printf '%s\n' "$_d"
        return 0
      fi
    done
  done
  return 1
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
      if [ -d "$_d" ] && ls "$_d"/*.rpm >/dev/null 2>&1; then
        printf '%s\n' "$_d"
        return 0
      fi
    done
  done
  return 1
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
    for _f in \
      "$_base/dify-offline-${ver}.tar.gz" \
      "$_base/dify-offline-"*.tar.gz
    do
      [ -f "$_f" ] || continue
      case "$_f" in *.sha256) continue ;; esac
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

install_rpms_from_dir() {
  _rpmdir="$1"
  [ -d "$_rpmdir" ] || return 1
  _rpms=""
  _skipped=0
  for _rpm in "$_rpmdir"/*.rpm; do
    [ -f "$_rpm" ] || continue
    _name="$(rpm -qp --qf '%{NAME}' "$_rpm" 2>/dev/null || true)"
    if [ -n "$_name" ] && rpm -q "$_name" >/dev/null 2>&1; then
      _skipped=$((_skipped + 1))
      continue
    fi
    _rpms="$_rpms $_rpm"
  done
  if [ "$_skipped" -gt 0 ]; then
    info "跳过已安装的离线 RPM: ${_skipped} 个"
  fi
  if [ -z "$(echo "$_rpms" | tr -d '[:space:]')" ]; then
    info "离线 RPM 均已安装，无需重复安装"
    return 0
  fi
  info "rpm 本地安装（离线）: $_rpmdir"
  if command -v dnf >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    run_privileged dnf install -y --disablerepo='*' --setopt=localpkg_gpgcheck=0 $_rpms \
      || run_privileged rpm -Uvh --replacepkgs --nodeps $_rpms
  elif command -v yum >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    run_privileged yum localinstall -y $_rpms \
      || run_privileged rpm -Uvh --replacepkgs --nodeps $_rpms
  else
    # shellcheck disable=SC2086
    run_privileged rpm -Uvh --replacepkgs --nodeps $_rpms
  fi
}

install_runtime_from_offline() {
  _dir="$(find_runtime_offline_rpms_dir || true)"
  [ -n "${_dir:-}" ] || return 1
  install_rpms_from_dir "$_dir"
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
  [ -d "$_root/web/.next/static" ]
}

dify_offline_deps_prebuilt() {
  _root="$1"
  dify_api_prebuilt "$_root" && dify_web_build_ready "$_root"
}
