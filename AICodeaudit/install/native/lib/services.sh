# 服务端口与就绪检测（由 install/native/*.sh source）

port_open() {
  _port="$1"
  _host="${2:-127.0.0.1}"
  if command -v nc >/dev/null 2>&1; then
    nc -z "$_host" "$_port" 2>/dev/null
    return $?
  fi
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | grep -qE ":${_port}[[:space:]]"
    return $?
  fi
  if command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | grep -qE ":${_port}[[:space:]]"
    return $?
  fi
  if command -v bash >/dev/null 2>&1; then
    bash -c "echo >/dev/tcp/${_host}/${_port}" 2>/dev/null
    return $?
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

enable_start_systemd() {
  _unit="$1"
  if systemctl_available; then
    run_privileged systemctl enable "$_unit" 2>/dev/null || true
    run_privileged systemctl start "$_unit" 2>/dev/null || true
  fi
}

# Neo4j 5+ 需要 Java 11；AICodeaudit 后端需要 Java 8 — 两者并存
resolve_java11_home() {
  _home=""
  if [ -n "${JAVA11_HOME:-}" ] && [ -x "${JAVA11_HOME}/bin/java" ]; then
    printf '%s' "$JAVA11_HOME"
    return 0
  fi
  for _home in \
    /usr/lib/jvm/java-11-openjdk \
    /usr/lib/jvm/jre-11-openjdk \
    /usr/lib/jvm/java-11-openjdk-* \
    /usr/lib/jvm/jre-11-openjdk-*; do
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

resolve_java8_bin() {
  if [ -n "${JAVA8_HOME:-}" ] && [ -x "${JAVA8_HOME}/bin/java" ]; then
    printf '%s' "${JAVA8_HOME}/bin/java"
    return 0
  fi
  for _bin in \
    /usr/lib/jvm/jre-1.8.0-openjdk/bin/java \
    /usr/lib/jvm/java-1.8.0-openjdk/bin/java \
    /usr/lib/jvm/java-8-openjdk-amd64/bin/java; do
    if [ -x "$_bin" ]; then
      printf '%s' "$_bin"
      return 0
    fi
  done
  if command -v java >/dev/null 2>&1; then
    _ver="$(java -version 2>&1 | head -n1)"
    case "$_ver" in
      *1.8*|*\"8.*) command -v java; return 0 ;;
    esac
  fi
  return 1
}

ensure_java11_installed() {
  if resolve_java11_home >/dev/null 2>&1; then
    return 0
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

configure_neo4j_java11() {
  if ! ensure_java11_installed; then
    return 1
  fi
  _j11="$(resolve_java11_home)" || return 1
  if systemctl_available; then
    run_privileged mkdir -p /etc/systemd/system/neo4j.service.d
    run_privileged sh -c "cat > /etc/systemd/system/neo4j.service.d/aicodeaudit-java11.conf <<EOF
[Service]
Environment=JAVA_HOME=${_j11}
EOF"
    run_privileged systemctl daemon-reload 2>/dev/null || true
  fi
  return 0
}

# neo4j-admin 以 root 运行时可能生成 root 拥有的 auth.ini，导致 neo4j 服务无法启动
fix_neo4j_data_ownership() {
  _dir=""
  for _dir in /var/lib/neo4j /usr/share/neo4j/data; do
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
  _j11="$(resolve_java11_home 2>/dev/null || true)"
  if [ -z "$_j11" ]; then
    return 1
  fi
  _rc=0
  if id neo4j >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    run_privileged env JAVA_HOME="$_j11" runuser -u neo4j -- neo4j-admin "$@" || _rc=$?
  else
    run_privileged env JAVA_HOME="$_j11" neo4j-admin "$@" || _rc=$?
    fix_neo4j_data_ownership || true
  fi
  return "$_rc"
}

# Dify 1.11+ API 需要 Python 3.11–3.12；Web 需要 Node 22+（pnpm 10）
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

ensure_node_dify() {
  if node_major_at_least 22 && command -v pnpm >/dev/null 2>&1; then
    return 0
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
