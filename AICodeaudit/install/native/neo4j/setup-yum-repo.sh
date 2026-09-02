#!/bin/sh
# 添加 Neo4j 官方 YUM/DNF 源（RHEL/CentOS/Rocky/Alma）
set -eu

if [ -n "${INSTALL_DIR:-}" ]; then
  . "$INSTALL_DIR/os-detect.sh"
else
  . "$(cd "$(dirname "$0")/.." && pwd)/os-detect.sh"
fi

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

setup_neo4j_yum_repo() {
  case "${AICODEAUDIT_OFFLINE:-1}" in
    0|no|false) ;;
    *)
      err "完全离线模式禁止配置 Neo4j 官方仓库；请使用随包的 neo4j-community-*-unix.tar.gz"
      return 97
      ;;
  esac
  if [ -f /etc/yum.repos.d/neo4j.repo ]; then
    info "Neo4j yum 源已存在"
    return 0
  fi
  if ! run_privileged rpm --import https://debian.neo4j.com/neotechnology.gpg.key; then
    err "导入 Neo4j GPG 失败"
    return 1
  fi
  run_privileged sh -c 'cat > /etc/yum.repos.d/neo4j.repo <<EOF
[neo4j]
name=Neo4j RPM Repository
baseurl=https://yum.neo4j.com/stable
enabled=1
gpgcheck=1
EOF'
  info "已添加 Neo4j yum 源"
}

case "$(basename "$0")" in
  setup-yum-repo.sh) setup_neo4j_yum_repo ;;
esac
