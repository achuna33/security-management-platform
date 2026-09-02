#!/bin/sh
set -eu

ROOTFS="SANDBOX_ROOTFS_PLACEHOLDER"

[ -x "$ROOTFS/main" ] || {
  echo "Dify Sandbox rootfs is incomplete: $ROOTFS/main" >&2
  exit 1
}

copy_host_file() {
  _src="$1"
  _dst="$2"
  [ -f "$_src" ] || return 0
  mkdir -p "$(dirname "$_dst")"
  # 容器/bind 场景下源与目标可能是同一 inode，cp 会失败；跳过即可
  if [ -e "$_dst" ] && [ "$_src" -ef "$_dst" ]; then
    return 0
  fi
  cp -f "$_src" "$_dst" 2>/dev/null || true
}

for file in resolv.conf hosts nsswitch.conf; do
  copy_host_file "/etc/$file" "$ROOTFS/etc/$file"
done
copy_host_file /etc/localtime "$ROOTFS/etc/localtime"

mkdir -p "$ROOTFS/proc" "$ROOTFS/dev" "$ROOTFS/dev/pts"
if command -v mountpoint >/dev/null 2>&1 && ! mountpoint -q "$ROOTFS/proc" 2>/dev/null; then
  mount --bind /proc "$ROOTFS/proc" 2>/dev/null || true
fi
if command -v mountpoint >/dev/null 2>&1 && ! mountpoint -q "$ROOTFS/dev" 2>/dev/null; then
  mount --rbind /dev "$ROOTFS/dev" 2>/dev/null || true
  mount --make-rslave "$ROOTFS/dev" 2>/dev/null || true
fi

exec chroot "$ROOTFS" /main
