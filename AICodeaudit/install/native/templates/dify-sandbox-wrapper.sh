#!/bin/sh
set -eu

ROOTFS="SANDBOX_ROOTFS_PLACEHOLDER"

[ -x "$ROOTFS/main" ] || {
  echo "Dify Sandbox rootfs is incomplete: $ROOTFS/main" >&2
  exit 1
}

for file in resolv.conf hosts nsswitch.conf; do
  if [ -f "/etc/$file" ]; then
    cp "/etc/$file" "$ROOTFS/etc/$file"
  fi
done
if [ -f /etc/localtime ]; then
  cp /etc/localtime "$ROOTFS/etc/localtime"
fi

mkdir -p "$ROOTFS/proc" "$ROOTFS/dev" "$ROOTFS/dev/pts"
if command -v mountpoint >/dev/null 2>&1 && ! mountpoint -q "$ROOTFS/proc"; then
  mount --bind /proc "$ROOTFS/proc"
fi
if command -v mountpoint >/dev/null 2>&1 && ! mountpoint -q "$ROOTFS/dev"; then
  mount --rbind /dev "$ROOTFS/dev"
  mount --make-rslave "$ROOTFS/dev" 2>/dev/null || true
fi

exec chroot "$ROOTFS" /main
