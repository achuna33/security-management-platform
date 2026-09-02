# 服务端口与就绪检测（由 install/native/*.sh source）

port_open() {
  _port="$1"
  _host="${2:-127.0.0.1}"
  # 优先 bash /dev/tcp 与 ss：CentOS7 容器中 nmap-ncat 常因 OpenSSL PRNG 失败误报端口未开
  if command -v bash >/dev/null 2>&1; then
    bash -c "echo >/dev/tcp/${_host}/${_port}" 2>/dev/null && return 0
  fi
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | grep -qE ":${_port}[[:space:]]" && return 0
  fi
  if command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | grep -qE ":${_port}[[:space:]]" && return 0
  fi
  if command -v nc >/dev/null 2>&1; then
    nc -z -w 1 "$_host" "$_port" 2>/dev/null && return 0
  fi
  return 1
}

wait_port() {
  _port="$1"
  _label="${2:-port $_port}"
  _max="${3:-60}"
  _i=0
  while [ "$_i" -lt "$_max" ]; do
    if port_open "$_port"; then
      return 0
    fi
    _i=$((_i + 1))
    sleep 2
  done
  return 1
}

wait_http() {
  _url="$1"
  _max="${2:-60}"
  _i=0
  if ! command -v curl >/dev/null 2>&1; then
    return 1
  fi
  while [ "$_i" -lt "$_max" ]; do
    if curl -fsS -o /dev/null "$_url" 2>/dev/null; then
      return 0
    fi
    _i=$((_i + 1))
    sleep 2
  done
  return 1
}

systemctl_available() {
  command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] 2>/dev/null
}

nginx_safe_library_path() {
  _path="${AICODEAUDIT_NGINX_LD_LIBRARY_PATH:-}"
  if [ -n "$_path" ]; then
    printf '%s\n' "$_path"
    return 0
  fi
  _out=""
  for _d in /usr/lib64 /lib64 /usr/lib /lib; do
    [ -d "$_d" ] || continue
    case ":$_out:" in *":$_d:"*) continue ;; esac
    if [ -z "$_out" ]; then
      _out="$_d"
    else
      _out="$_out:$_d"
    fi
  done
  printf '%s\n' "${_out:-/usr/lib64:/lib64:/usr/lib:/lib}"
}

run_nginx_safe() {
  _nginx="${NGINX_BIN:-$(command -v nginx 2>/dev/null || true)}"
  [ -n "$_nginx" ] || return 127
  run_privileged env \
    LD_LIBRARY_PATH="$(nginx_safe_library_path)" \
    "$_nginx" "$@"
}

ensure_nginx_systemd_env() {
  systemctl_available || return 0
  _ld_path="$(nginx_safe_library_path)"
  _dir="/etc/systemd/system/nginx.service.d"
  _file="$_dir/aicodeaudit-openssl.conf"
  run_privileged mkdir -p "$_dir" 2>/dev/null || return 0
  {
    printf '[Service]\n'
    printf 'Environment="LD_LIBRARY_PATH=%s"\n' "$_ld_path"
  } | run_privileged tee "$_file" >/dev/null 2>&1 || return 0
  run_privileged systemctl daemon-reload 2>/dev/null || true
}

enable_start_systemd() {
  _unit="$1"
  if systemctl_available; then
    run_privileged systemctl enable "$_unit" 2>/dev/null || true
    run_privileged systemctl start "$_unit" 2>/dev/null || true
  fi
}

# Neo4j 4.x 需要 Java 11；Neo4j 5.x 需要 Java 17 或 21；AICodeaudit 后端需要 Java 8 — 三者可并存
resolve_java11_home() {
  _home=""
  if [ -n "${JAVA11_HOME:-}" ] && [ -x "${JAVA11_HOME}/bin/java" ]; then
    printf '%s' "$JAVA11_HOME"
    return 0
  fi
  for _home in \
    /usr/lib/jvm/java-11-alibaba-dragonwell \
    /usr/lib/jvm/java-11-alibaba-dragonwell-* \
    /usr/lib/jvm/jre-11-alibaba-dragonwell \
    /usr/lib/jvm/jre-11-alibaba-dragonwell-* \
    /usr/lib/jvm/java-11-openjdk \
    /usr/lib/jvm/jre-11-openjdk \
    /usr/lib/jvm/java-11-openjdk-* \
    /usr/lib/jvm/jre-11-openjdk-* \
    /usr/lib/jvm/java-11-openjdk-amd64; do
    if [ -x "$_home/bin/java" ] 2>/dev/null; then
      printf '%s' "$_home"
      return 0
    fi
  done
  if command -v /usr/libexec/java_home >/dev/null 2>&1; then
    _home="$(/usr/libexec/java_home -v 11 2>/dev/null || true)"
    if [ -n "$_home" ] && [ -x "$_home/bin/java" ]; then
      printf '%s' "$_home"
      return 0
    fi
  fi
  return 1
}

# 解析适合 Neo4j 5.x 的 JDK：优先 21，其次 17
resolve_neo4j_modern_java_home() {
  _home=""
  if [ -n "${NEO4J_JAVA_HOME:-}" ] && [ -x "${NEO4J_JAVA_HOME}/bin/java" ]; then
    printf '%s' "$NEO4J_JAVA_HOME"
    return 0
  fi
  if [ -n "${JAVA21_HOME:-}" ] && [ -x "${JAVA21_HOME}/bin/java" ]; then
    printf '%s' "$JAVA21_HOME"
    return 0
  fi
  if [ -n "${JAVA17_HOME:-}" ] && [ -x "${JAVA17_HOME}/bin/java" ]; then
    printf '%s' "$JAVA17_HOME"
    return 0
  fi
  for _home in \
    /opt/java/jdk-21 \
    /opt/java/jdk-17 \
    /usr/lib/jvm/java-21-alibaba-dragonwell \
    /usr/lib/jvm/java-21-alibaba-dragonwell-* \
    /usr/lib/jvm/jre-21-alibaba-dragonwell \
    /usr/lib/jvm/jre-21-alibaba-dragonwell-* \
    /usr/lib/jvm/java-17-alibaba-dragonwell \
    /usr/lib/jvm/java-17-alibaba-dragonwell-* \
    /usr/lib/jvm/jre-17-alibaba-dragonwell \
    /usr/lib/jvm/jre-17-alibaba-dragonwell-* \
    /usr/lib/jvm/java-21-openjdk \
    /usr/lib/jvm/java-21-openjdk-* \
    /usr/lib/jvm/jre-21-openjdk \
    /usr/lib/jvm/jre-21-openjdk-* \
    /usr/lib/jvm/java-17-openjdk \
    /usr/lib/jvm/java-17-openjdk-* \
    /usr/lib/jvm/jre-17-openjdk \
    /usr/lib/jvm/jre-17-openjdk-*; do
    if [ -x "$_home/bin/java" ] 2>/dev/null; then
      printf '%s' "$_home"
      return 0
    fi
  done
  if command -v /usr/libexec/java_home >/dev/null 2>&1; then
    for _ver in 21 17; do
      _home="$(/usr/libexec/java_home -v "$_ver" 2>/dev/null || true)"
      if [ -n "$_home" ] && [ -x "$_home/bin/java" ]; then
        printf '%s' "$_home"
        return 0
      fi
    done
  fi
  # Debian/Ubuntu 常见路径
  for _home in \
    /usr/lib/jvm/java-21-openjdk-amd64 \
    /usr/lib/jvm/java-17-openjdk-amd64; do
    if [ -x "$_home/bin/java" ]; then
      printf '%s' "$_home"
      return 0
    fi
  done
  return 1
}

neo4j_version_from_text() {
  printf '%s\n' "$1" | sed -n 's/.*\([0-9][0-9]*\.[0-9][0-9.]*\).*/\1/p' | head -n1
}

detect_neo4j_version() {
  _ver=""
  if command -v rpm >/dev/null 2>&1; then
    _ver="$(rpm -q --qf '%{VERSION}' neo4j 2>/dev/null || true)"
    case "$_ver" in ""|*not\ installed*) _ver="" ;; esac
    if [ -n "$_ver" ]; then
      printf '%s\n' "$_ver"
      return 0
    fi
  fi
  if command -v dpkg-query >/dev/null 2>&1; then
    _ver="$(dpkg-query -W -f='${Version}' neo4j 2>/dev/null | sed 's/[-+~].*$//' || true)"
    if [ -n "$_ver" ]; then
      printf '%s\n' "$_ver"
      return 0
    fi
  fi
  for _jar in /usr/share/neo4j/lib/neo4j-kernel-*.jar /opt/neo4j/lib/neo4j-kernel-*.jar; do
    [ -f "$_jar" ] || continue
    _ver="$(basename "$_jar" | sed -n 's/^neo4j-kernel-\([0-9][0-9.]*\)\.jar$/\1/p')"
    if [ -n "$_ver" ]; then
      printf '%s\n' "$_ver"
      return 0
    fi
  done
  for _bin in "$(command -v neo4j 2>/dev/null || true)" /usr/share/neo4j/bin/neo4j /opt/neo4j/bin/neo4j; do
    [ -n "$_bin" ] || continue
    [ -x "$_bin" ] || continue
    _ver="$(neo4j_version_from_text "$("$_bin" --version 2>/dev/null || true)")"
    if [ -n "$_ver" ]; then
      printf '%s\n' "$_ver"
      return 0
    fi
  done
  return 1
}

detect_neo4j_major_version() {
  _ver="$(detect_neo4j_version 2>/dev/null || true)"
  [ -n "$_ver" ] || return 1
  printf '%s\n' "$_ver" | sed 's/\..*$//'
}

# 解析当前已安装 Neo4j 的运行时 JDK：4.x -> Java 11，5.x/未知 -> Java 21/17
resolve_neo4j_java_home() {
  _major="$(detect_neo4j_major_version 2>/dev/null || true)"
  case "$_major" in
    4)
      resolve_java11_home
      return $?
      ;;
    5|"")
      resolve_neo4j_modern_java_home
      return $?
      ;;
    *)
      resolve_neo4j_modern_java_home || resolve_java11_home
      return $?
      ;;
  esac
}

resolve_java8_bin() {
  _bin=""
  if [ -n "${JAVA8_HOME:-}" ] && [ -x "${JAVA8_HOME}/bin/java" ]; then
    _bin="${JAVA8_HOME}/bin/java"
    if "$_bin" -version 2>&1 | head -n1 | grep -Eq 'version "(1\.8|8\.)'; then
      printf '%s' "$_bin"
      return 0
    fi
  fi
  for _bin in \
    /usr/lib/jvm/jre-1.8.0-openjdk/bin/java \
    /usr/lib/jvm/jre-1.8.0-openjdk-*/bin/java \
    /usr/lib/jvm/java-1.8.0-openjdk/bin/java \
    /usr/lib/jvm/java-1.8.0-openjdk-*/bin/java \
    /usr/lib/jvm/java-1.8.0-openjdk-*/jre/bin/java \
    /usr/lib/jvm/java-8-openjdk-amd64/bin/java \
    /usr/lib/jvm/java-8-openjdk-*/bin/java \
    /usr/java/jdk1.8*/bin/java \
    /usr/java/jre1.8*/bin/java; do
    if [ -x "$_bin" ] 2>/dev/null \
      && "$_bin" -version 2>&1 | head -n1 | grep -Eq 'version "(1\.8|8\.)'; then
      printf '%s' "$_bin"
      return 0
    fi
  done
  if command -v java >/dev/null 2>&1; then
    _bin="$(command -v java)"
    if "$_bin" -version 2>&1 | head -n1 | grep -Eq 'version "(1\.8|8\.)'; then
      printf '%s' "$_bin"
      return 0
    fi
  fi
  return 1
}

ensure_java11_installed() {
  if resolve_java11_home >/dev/null 2>&1; then
    return 0
  fi
  if aicodeaudit_offline_install 2>/dev/null; then
    install_runtime_from_offline 2>/dev/null || true
    resolve_java11_home >/dev/null 2>&1
    return $?
  fi
  _pkg="$(detect_pkg 2>/dev/null || true)"
  case "$_pkg" in
    dnf|yum)
      run_privileged "$_pkg" install -y java-11-openjdk-headless 2>/dev/null \
        || run_privileged "$_pkg" install -y java-11-openjdk 2>/dev/null \
        || return 1
      ;;
    apt)
      run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y \
        openjdk-11-jdk-headless 2>/dev/null \
        || run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y \
        openjdk-11-jre-headless 2>/dev/null \
        || return 1
      ;;
    brew)
      run_brew install openjdk@11 2>/dev/null || return 1
      ;;
    *)
      return 1
      ;;
  esac
  resolve_java11_home >/dev/null 2>&1
}

# 安装当前 Neo4j 所需 JDK：4.x 装 Java 11，5.x 装 Java 21/17
ensure_neo4j_java_installed() {
  if resolve_neo4j_java_home >/dev/null 2>&1; then
    return 0
  fi
  _major="$(detect_neo4j_major_version 2>/dev/null || true)"
  if [ "$_major" = "4" ]; then
    ensure_java11_installed
    return $?
  fi
  install_jdk21_from_offline 2>/dev/null || true
  if resolve_neo4j_java_home >/dev/null 2>&1; then
    return 0
  fi
  if aicodeaudit_offline_install 2>/dev/null; then
    return 1
  fi
  prepare_container_network 2>/dev/null || true
  _pkg="$(detect_pkg 2>/dev/null || true)"
  case "$_pkg" in
    dnf|yum)
      run_privileged "$_pkg" install -y java-21-openjdk-headless 2>/dev/null \
        || run_privileged "$_pkg" install -y java-21-openjdk 2>/dev/null \
        || run_privileged "$_pkg" install -y java-17-openjdk-headless 2>/dev/null \
        || run_privileged "$_pkg" install -y java-17-openjdk 2>/dev/null \
        || return 1
      ;;
    apt)
      run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y \
        openjdk-21-jdk-headless 2>/dev/null \
        || run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y \
        openjdk-21-jre-headless 2>/dev/null \
        || run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y \
        openjdk-17-jdk-headless 2>/dev/null \
        || run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y \
        openjdk-17-jre-headless 2>/dev/null \
        || return 1
      ;;
    brew)
      run_brew install openjdk@21 2>/dev/null \
        || run_brew install openjdk@17 2>/dev/null \
        || return 1
      ;;
    *)
      return 1
      ;;
  esac
  resolve_neo4j_java_home >/dev/null 2>&1
}

# 将 Neo4j Bolt/HTTP 监听绑定到 0.0.0.0（默认 localhost 仅本机可连）
configure_neo4j_listen_address() {
  _listen="${NEO4J_LISTEN_ADDRESS:-0.0.0.0}"
  _conf=""
  for _cand in \
    /opt/neo4j/conf/neo4j.conf \
    /etc/neo4j/neo4j.conf \
    /usr/share/neo4j/conf/neo4j.conf \
    /var/lib/neo4j/conf/neo4j.conf
  do
    if [ -f "$_cand" ]; then
      _conf="$_cand"
      break
    fi
  done
  if [ -z "$_conf" ]; then
    warn "未找到 neo4j.conf，跳过监听地址配置"
    return 1
  fi

  for _pair in \
    "server.default_listen_address=${_listen}" \
    "server.bolt.listen_address=${_listen}:7687" \
    "server.http.listen_address=${_listen}:7474"
  do
    _k="${_pair%%=*}"
    _v="${_pair#*=}"
    if grep -qE "^[[:space:]]*#?[[:space:]]*${_k}=" "$_conf" 2>/dev/null; then
      run_privileged sed -i -E "s|^[[:space:]]*#?[[:space:]]*${_k}=.*|${_k}=${_v}|" "$_conf"
    else
      run_privileged sh -c "printf '\n%s=%s\n' '$_k' '$_v' >>'$_conf'"
    fi
  done
  # Neo4j 3.x 兼容键（若存在则同步改写）
  if grep -qE "^[[:space:]]*#?[[:space:]]*dbms\.(connectors\.default_listen_address|connector\.bolt\.listen_address)=" "$_conf" 2>/dev/null; then
    for _pair in \
      "dbms.connectors.default_listen_address=${_listen}" \
      "dbms.connector.bolt.listen_address=${_listen}:7687" \
      "dbms.connector.http.listen_address=${_listen}:7474"
    do
      _k="${_pair%%=*}"
      _v="${_pair#*=}"
      if grep -qE "^[[:space:]]*#?[[:space:]]*${_k}=" "$_conf" 2>/dev/null; then
        run_privileged sed -i -E "s|^[[:space:]]*#?[[:space:]]*${_k}=.*|${_k}=${_v}|" "$_conf"
      fi
    done
  fi
  info "Neo4j 监听已设为 ${_listen}（$_conf）"
  return 0
}

# 为 Neo4j systemd 注入 JAVA_HOME（按 Neo4j 大版本选择）
configure_neo4j_java() {
  if ! ensure_neo4j_java_installed; then
    return 1
  fi
  _jhome="$(resolve_neo4j_java_home)" || return 1
  if systemctl_available; then
    run_privileged mkdir -p /etc/systemd/system/neo4j.service.d
    run_privileged sh -c "cat > /etc/systemd/system/neo4j.service.d/aicodeaudit-java.conf <<EOF
[Service]
Environment=JAVA_HOME=${_jhome}
Environment=PATH=${_jhome}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
EOF"
    # 清理旧 Java11 drop-in，避免覆盖
    run_privileged rm -f /etc/systemd/system/neo4j.service.d/aicodeaudit-java11.conf 2>/dev/null || true
    run_privileged systemctl daemon-reload 2>/dev/null || true
  fi
  return 0
}

# 兼容旧调用名
configure_neo4j_java11() {
  configure_neo4j_java "$@"
}

# neo4j-admin 以 root 运行时可能生成 root 拥有的 auth.ini，导致 neo4j 服务无法启动
fix_neo4j_data_ownership() {
  _dir=""
  for _dir in /var/lib/neo4j /usr/share/neo4j/data /opt/neo4j/data; do
    [ -d "$_dir" ] || continue
    if id neo4j >/dev/null 2>&1; then
      run_privileged chown -R neo4j:neo4j "$_dir" 2>/dev/null || true
    elif id _neo4j >/dev/null 2>&1; then
      run_privileged chown -R _neo4j:_neo4j "$_dir" 2>/dev/null || true
    fi
  done
  return 0
}

run_neo4j_admin() {
  _jhome="$(resolve_neo4j_java_home 2>/dev/null || true)"
  if [ -z "$_jhome" ]; then
    _jhome="$(resolve_java11_home 2>/dev/null || true)"
  fi
  if [ -z "$_jhome" ]; then
    return 1
  fi
  _rc=0
  if id neo4j >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    run_privileged env JAVA_HOME="$_jhome" runuser -u neo4j -- neo4j-admin "$@" || _rc=$?
  else
    run_privileged env JAVA_HOME="$_jhome" neo4j-admin "$@" || _rc=$?
    fix_neo4j_data_ownership || true
  fi
  return "$_rc"
}

# Dify 1.11+ API 需要 Python 3.11–3.12。
# Web 预构建产物只需要 Node 运行时；仅在线构建时需要 Node 22+ 与 pnpm 10。
resolve_python311_bin() {
  _bin=""
  for _bin in python3.12 python3.11; do
    if command -v "$_bin" >/dev/null 2>&1 \
      && "$_bin" -c 'import sys; raise SystemExit(0 if (3,11) <= sys.version_info < (3,13) else 1)' 2>/dev/null; then
      command -v "$_bin"
      return 0
    fi
  done
  return 1
}

ensure_python311_installed() {
  if resolve_python311_bin >/dev/null 2>&1; then
    return 0
  fi
  if aicodeaudit_offline_install 2>/dev/null; then
    install_runtime_from_offline 2>/dev/null || true
    resolve_python311_bin >/dev/null 2>&1 && return 0
    return 1
  fi
  prepare_container_network
  _pkg="$(detect_pkg 2>/dev/null || true)"
  case "$_pkg" in
    dnf|yum)
      run_privileged "$_pkg" install -y python3.11 python3.11-pip 2>/dev/null \
        || run_privileged "$_pkg" install -y python3.11 2>/dev/null \
        || return 1
      ;;
    apt)
      run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y \
        python3.11 python3.11-venv python3.11-dev 2>/dev/null \
        || return 1
      ;;
    brew)
      run_brew install python@3.11 2>/dev/null || return 1
      ;;
    *)
      return 1
      ;;
  esac
  resolve_python311_bin >/dev/null 2>&1
}

ensure_uv_installed() {
  if command -v uv >/dev/null 2>&1; then
    return 0
  fi
  if install_uv_from_offline 2>/dev/null; then
    return 0
  fi
  if aicodeaudit_offline_install 2>/dev/null; then
    install_pip_wheel_offline uv 2>/dev/null && command -v uv >/dev/null 2>&1 && return 0
    return 1
  fi
  prepare_container_network
  _py="$(resolve_python311_bin 2>/dev/null || true)"
  if [ -n "$_py" ]; then
    run_privileged env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
      -u ALL_PROXY -u all_proxy \
      "$_py" -m pip install -U uv 2>/dev/null \
      && command -v uv >/dev/null 2>&1 && return 0
  fi
  if command -v pip3 >/dev/null 2>&1; then
    run_privileged env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
      -u ALL_PROXY -u all_proxy \
      pip3 install -U uv 2>/dev/null \
      && command -v uv >/dev/null 2>&1 && return 0
  fi
  if command -v curl >/dev/null 2>&1; then
    env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
      -u ALL_PROXY -u all_proxy \
      curl -LsSf https://astral.sh/uv/install.sh | sh 2>/dev/null \
      || true
    export PATH="${HOME}/.local/bin:/usr/local/bin:${PATH}"
  fi
  command -v uv >/dev/null 2>&1
}

dify_api_has_uv_lock() {
  _root="$1"
  [ -f "$_root/api/uv.lock" ]
}

ensure_dify_python_build_deps() {
  if aicodeaudit_offline_install 2>/dev/null; then
    install_runtime_from_offline 2>/dev/null || true
    command -v gcc >/dev/null 2>&1 && return 0
    return 1
  fi
  _pkg="$(detect_pkg 2>/dev/null || true)"
  prepare_container_network
  case "$_pkg" in
    dnf|yum)
      run_privileged "$_pkg" install -y gcc python3.11-devel \
        gmp-devel mpfr-devel libmpc-devel 2>/dev/null \
        || run_privileged "$_pkg" install -y gcc python3-devel \
        gmp-devel mpfr-devel libmpc-devel 2>/dev/null \
        || return 1
      ;;
    apt)
      run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y \
        gcc python3.11-dev libgmp-dev libmpfr-dev libmpc-dev 2>/dev/null \
        || return 1
      ;;
    brew)
      run_brew install gmp mpfr libmpc 2>/dev/null || true
      ;;
    *)
      command -v gcc >/dev/null 2>&1 || return 1
      ;;
  esac
  return 0
}

node_major_at_least() {
  _min="$1"
  command -v node >/dev/null 2>&1 || return 1
  node -e "const m=parseInt(process.version.slice(1).split('.')[0],10); process.exit(m>=parseInt('$_min',10)?0:1)" 2>/dev/null
}

ensure_node_runtime() {
  node_major_at_least 22
}

ensure_node_dify() {
  if node_major_at_least 22 && command -v pnpm >/dev/null 2>&1; then
    return 0
  fi
  if aicodeaudit_offline_install 2>/dev/null; then
    # 完全离线包必须预构建 Web；目标机不执行 corepack/npm/pnpm 下载。
    return 1
  fi
  _pkg="$(detect_pkg 2>/dev/null || true)"
  prepare_container_network
  case "$_pkg" in
    dnf|yum)
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL https://rpm.nodesource.com/setup_22.x | run_privileged bash - 2>/dev/null \
          || return 1
      else
        return 1
      fi
      run_privileged "$_pkg" remove -y nodejs npm 2>/dev/null || true
      if ! run_privileged "$_pkg" install -y --allowerasing nodejs 2>/dev/null; then
        run_privileged "$_pkg" install -y nodejs 2>/dev/null || return 1
      fi
      ;;
    apt)
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL https://deb.nodesource.com/setup_22.x | run_privileged bash - 2>/dev/null \
          || return 1
      else
        return 1
      fi
      run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y nodejs 2>/dev/null \
        || return 1
      ;;
    brew)
      run_brew install node 2>/dev/null || return 1
      ;;
    *)
      return 1
      ;;
  esac
  if command -v corepack >/dev/null 2>&1; then
    run_privileged corepack enable 2>/dev/null || true
    run_privileged corepack prepare pnpm@10.27.0 --activate 2>/dev/null \
      || run_privileged npm install -g pnpm@10 2>/dev/null \
      || npm install -g pnpm@10 2>/dev/null \
      || true
  elif command -v npm >/dev/null 2>&1; then
    run_privileged npm install -g pnpm@10 2>/dev/null || npm install -g pnpm@10 2>/dev/null || true
  fi
  node_major_at_least 22 && command -v pnpm >/dev/null 2>&1
}

dify_log_tail() {
  _log="$1"
  _lines="${2:-15}"
  if [ -f "$_log" ]; then
    tail -n "$_lines" "$_log" 2>/dev/null | sed 's/^/    /'
  fi
}
