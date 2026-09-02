#!/usr/bin/env bash
#
# CodeQL CLI 便捷安装入口（与 install-codeql.sh 等价，便于运维固定脚本名）。
#
# 使用前可设置:
#   export CODEQL_INSTALL_ZIP=/绝对路径/codeql-osx64.zip
# 或未设置任何变量，仅将 zip 放在仓库根 third-party/codeql-cli.zip 后执行本脚本。
#
# 详见 scripts/install-codeql.sh 与 docs/codeql-install.md
#
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/install-codeql.sh" "$@"
