#!/bin/sh
# Docker 停止入口（转发）— 实现见 install/docker/stop.sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec "$ROOT/install/docker/stop.sh" "$@"
