#!/bin/sh
# 安装运行环境：JDK 8/11/17/21、curl、git、nginx、python3、Node（RHEL 主路径）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"
. "$INSTALL_DIR/paths.sh"

detect_install_layout
. "$INSTALL_DIR/lib/offline-packages.sh"
. "$INSTALL_DIR/lib/offline-network-guard.sh"
enable_offline_network_guard

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

install_uv() {
  if ensure_uv_installed; then
    info "uv $(uv --version 2>/dev/null | head -n1)"
    return 0
  fi
  if install_uv_from_offline; then
    info "uv $(uv --version 2>/dev/null | head -n1)"
    return 0
  fi
  if aicodeaudit_offline_install; then
    warn "离线模式：未找到 uv（third-party/tools/uv/）"
    return 1
  fi
  warn "未安装 uv（离线包 tools/uv-* 未提供），可稍后重试: sh install/native/retry-install.sh runtime"
  return 1
}

install_poetry() {
  if command -v poetry >/dev/null 2>&1; then
    info "Poetry $(poetry --version 2>/dev/null | head -n1)"
    return 0
  fi
  if install_pip_wheel_offline poetry; then
    command -v poetry >/dev/null 2>&1 && return 0
  fi
  if aicodeaudit_offline_install; then
    warn "离线模式：未找到 poetry wheels（third-party/python-wheels/）"
    return 1
  fi
  if command -v pip3 >/dev/null 2>&1; then
    run_privileged pip3 install -U pip setuptools wheel 2>/dev/null || true
    if run_privileged pip3 install poetry 2>/dev/null || pip3 install --user poetry 2>/dev/null; then
      command -v poetry >/dev/null 2>&1 && return 0
    fi
  fi
  warn "未安装 Poetry（离线 wheels 未提供），可稍后重试"
  return 1
}

install_node_pnpm() {
  if command -v node >/dev/null 2>&1 && command -v pnpm >/dev/null 2>&1; then
    info "Node $(node -v) / pnpm $(pnpm -v) 已安装"
    return 0
  fi
  if aicodeaudit_offline_install; then
    ensure_node_runtime || {
      err "离线模式：离线 runtime RPM 未提供 Node.js 运行时"
      return 1
    }
    return 0
  fi
  if command -v node >/dev/null 2>&1; then
    run_privileged npm install -g pnpm 2>/dev/null || npm install -g pnpm 2>/dev/null || true
    command -v pnpm >/dev/null 2>&1 && return 0
  fi
  pkg="$(detect_pkg)"
  case "$pkg" in
    dnf|yum)
      bin="$(rhel_pkg_real_bin "$pkg" 2>/dev/null || printf '%s\n' "$pkg")"
      if ! command -v node >/dev/null 2>&1; then
        run_privileged "$bin" install -y nodejs npm 2>/dev/null \
          || run_privileged "$bin" install -y nodejs 2>/dev/null \
          || true
      fi
      if command -v npm >/dev/null 2>&1; then
        run_privileged npm install -g pnpm 2>/dev/null || npm install -g pnpm 2>/dev/null || true
      fi
      ;;
    apt)
      run_privileged apt-get install -y nodejs npm 2>/dev/null || true
      run_privileged npm install -g pnpm 2>/dev/null || true
      ;;
    brew)
      run_brew install node pnpm 2>/dev/null || true
      ;;
  esac
  if command -v node >/dev/null 2>&1; then
    info "Node $(node -v)"
  else
    warn "未安装 Node.js（建议 Node 18+）"
    return 1
  fi
  return 0
}

install_runtime_repo_rhel() {
  pm="$1"
  bin="$(rhel_pkg_real_bin "$pm" 2>/dev/null || printf '%s\n' "$pm")"
  prepare_container_network
  # yum 无 --allowerasing；dnf 需要时可加
  if [ "$pm" = "dnf" ]; then
    dnf_opts="-y --allowerasing"
  else
    dnf_opts="-y"
  fi
  if ! run_privileged "$bin" install $dnf_opts \
    java-1.8.0-openjdk-headless curl git nginx iproute nmap-ncat 2>/dev/null; then
    run_privileged "$bin" install $dnf_opts \
      java-1.8.0-openjdk curl git nginx iproute nmap-ncat 2>/dev/null \
      || return 1
  fi
  run_privileged "$bin" install $dnf_opts python3 2>/dev/null || true
  run_privileged "$bin" install $dnf_opts python3-pip 2>/dev/null || true
  run_privileged "$bin" install $dnf_opts python3.11 python3.11-pip 2>/dev/null || true
  run_privileged "$bin" install $dnf_opts java-11-openjdk-headless 2>/dev/null \
    || run_privileged "$bin" install $dnf_opts java-11-openjdk 2>/dev/null \
    || true
  run_privileged "$bin" install $dnf_opts java-21-openjdk-headless 2>/dev/null \
    || run_privileged "$bin" install $dnf_opts java-21-openjdk 2>/dev/null \
    || run_privileged "$bin" install $dnf_opts java-17-openjdk-headless 2>/dev/null \
    || run_privileged "$bin" install $dnf_opts java-17-openjdk 2>/dev/null \
    || true
  return 0
}

supplement_runtime_from_offline() {
  if ! find_runtime_offline_rpms_dir >/dev/null 2>&1; then
    return 1
  fi
  info "回退安装包内本地运行环境 RPM"
  install_runtime_from_offline
}

install_runtime_rhel() {
  pm="$1"
  _ok=0

  # 优先：系统 yum/dnf 源（含本地/内网镜像）；失败再回退包内 RPM
  if rhel_system_repos_available "$pm"; then
    info "检测到可用 $pm 软件源，优先从仓库安装运行环境"
    if install_runtime_repo_rhel "$pm"; then
      info "运行环境已通过 $pm 软件源安装"
      _ok=1
    else
      warn "$pm 软件源安装失败，改用安装包内本地 RPM"
    fi
  else
    info "未检测到可用 $pm 软件源，将使用安装包内本地 RPM"
  fi

  if [ "$_ok" -eq 0 ]; then
    if find_runtime_offline_rpms_dir >/dev/null 2>&1; then
      if install_runtime_from_offline; then
        info "运行环境已从安装包本地 RPM 安装"
        _ok=1
      else
        err "运行环境本地 RPM 安装失败（依赖冲突或闭包不完整）。可稍后: sh install/native/retry-install.sh runtime"
        return 1
      fi
    else
      err "运行环境安装失败：无可用软件源，且缺少 third-party/runtime-*/rpms/"
      return 1
    fi
  fi

  install_jdk21_from_offline || true
  if ! ensure_node_pnpm; then
    if rhel_system_repos_available "$pm" || ! aicodeaudit_offline_install; then
      install_node_pnpm || true
    fi
    if ! ensure_node_pnpm; then
      warn "Node 未就绪，尝试回退安装包内本地 RPM"
      supplement_runtime_from_offline || true
      ensure_node_pnpm || true
    fi
  fi
  install_uv || true
  if ! aicodeaudit_offline_install; then
    install_poetry || true
  fi
  if systemctl_available; then
    run_privileged systemctl enable nginx 2>/dev/null || true
  fi
  return 0
}

install_runtime_apt() {
  if aicodeaudit_offline_install; then
    err "离线模式：Debian/Ubuntu 请改用 RHEL 系发行版（如 Rocky 9 / Alibaba Cloud Linux 3），或预装全部依赖后设置 AICODEAUDIT_OFFLINE=0"
    return 1
  fi
  prepare_container_network
  run_privileged apt-get update
  run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y \
    openjdk-8-jdk-headless openjdk-11-jdk-headless openjdk-17-jdk-headless \
    openjdk-21-jdk-headless curl git nginx python3 python3-pip \
    python3.11 python3.11-venv netcat-openbsd 2>/dev/null \
    || run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y \
    openjdk-8-jdk-headless openjdk-17-jdk-headless curl git nginx python3 python3-pip \
    python3.11 python3.11-venv netcat-openbsd
  ensure_node_pnpm || install_node_pnpm || true
}

install_runtime_brew() {
  if aicodeaudit_offline_install; then
    err "离线模式：macOS 不支持完全离线裸机安装，请在 RHEL 系 Linux x86_64 部署"
    return 1
  fi
  run_brew install openjdk@8 curl git nginx python@3.11 node pnpm 2>/dev/null || true
}

install_runtime() {
  pkg="$(detect_pkg)"
  info "── 安装运行环境 ──"
  if [ -z "$pkg" ]; then
    err "无法识别包管理器"
    return 1
  fi
  info "包管理器: $pkg"
  case "$pkg" in
    dnf|yum) install_runtime_rhel "$pkg" ;;
    apt) install_runtime_apt ;;
    brew) install_runtime_brew ;;
    apk)
      if aicodeaudit_offline_install; then
        err "离线模式：Alpine 不支持，请使用 RHEL 系 Linux（如 Rocky 9 / Alibaba Cloud Linux 3）"
        return 1
      fi
      prepare_container_network
      run_privileged apk add --no-cache openjdk8-jre curl git nginx python3 py3-pip netcat-openbsd
      install_node_pnpm || true
      ;;
    *)
      warn "未知包管理器，请手动安装 JDK8/curl/git/nginx"
      return 1
      ;;
  esac
  if command -v java >/dev/null 2>&1; then
    info "Java (后端): $(java -version 2>&1 | head -n1)"
  else
    err "未找到 java"
    return 1
  fi
  if resolve_neo4j_java_home >/dev/null 2>&1; then
    info "Java (Neo4j): $(resolve_neo4j_java_home)/bin/java"
  else
    warn "未找到 Neo4j 匹配的 Java，安装时将按 Neo4j 版本自动补装"
  fi
  if resolve_python311_bin >/dev/null 2>&1; then
    info "Python 3.11: $(resolve_python311_bin)"
  else
    warn "未找到 Python 3.11（离线 runtime RPM 可选）"
  fi
  if ensure_node_runtime; then
    info "Node $(node -v)"
  else
    warn "未找到 Node.js（离线 runtime RPM 可选）"
  fi
  return 0
}

if [ "${AICODEAUDIT_WIZARD:-}" = "1" ] || [ $# -eq 0 ]; then
  install_runtime
else
  install_runtime "$@"
fi
