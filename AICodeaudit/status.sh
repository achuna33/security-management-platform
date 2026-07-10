#!/bin/sh
# Docker 状态入口（转发）— 实现见 install/docker/status.sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec "$ROOT/install/docker/status.sh" "$@"
