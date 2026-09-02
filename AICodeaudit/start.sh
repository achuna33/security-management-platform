#!/bin/sh
# Docker 启动入口（转发）— 实现见 install/docker/start.sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec "$ROOT/install/docker/start.sh" "$@"
