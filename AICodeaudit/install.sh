#!/bin/sh
# Docker 安装入口（转发）— 实现见 install/docker/install.sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec "$ROOT/install/docker/install.sh" "$@"
