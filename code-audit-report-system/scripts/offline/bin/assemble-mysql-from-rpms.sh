#!/usr/bin/env bash
# 从 MySQL Community el9 RPM 组装便携目录布局（basedir 风格）
# 用法: assemble-mysql-from-rpms.sh <rpm目录或runtime-rpms.tar> <输出目录>
set -euo pipefail

SRC="${1:?rpm dir or tar}"
OUT="${2:?output dir}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/mysql-rpm-asm.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

if [ -f "$SRC" ]; then
  info "解压 RPM bundle: $SRC"
  tar -xf "$SRC" -C "$TMP"
  RPMDIR="$TMP"
  # bundle 可能把 rpm 放在子目录
  if ! ls "$TMP"/*.rpm >/dev/null 2>&1; then
    RPMDIR="$(find "$TMP" -type f -name 'mysql-community-server-*.rpm' | head -n1 | xargs dirname)"
  fi
elif [ -d "$SRC" ]; then
  RPMDIR="$SRC"
else
  err "无效源: $SRC"
  exit 1
fi

EXTRACT="$TMP/extract"
mkdir -p "$EXTRACT"
for rpm in "$RPMDIR"/mysql-community-*.rpm; do
  [ -f "$rpm" ] || continue
  case "$(basename "$rpm")" in
    *-debuginfo-*|*-debugsource-*|*-test-*|*-devel-*) continue ;;
  esac
  info "提取 $(basename "$rpm")"
  bsdtar -xf "$rpm" -C "$EXTRACT"
done

if [ ! -f "$EXTRACT/usr/sbin/mysqld" ] && [ ! -f "$EXTRACT/usr/bin/mysqld" ]; then
  err "未找到 mysqld"
  exit 1
fi

rm -rf "$OUT"
mkdir -p "$OUT/bin" "$OUT/lib" "$OUT/share" "$OUT/etc"

# binaries
cp -a "$EXTRACT/usr/bin/"* "$OUT/bin/" 2>/dev/null || true
if [ -f "$EXTRACT/usr/sbin/mysqld" ]; then
  cp -a "$EXTRACT/usr/sbin/mysqld" "$OUT/bin/mysqld"
fi
# support tools sometimes in sbin
for f in mysqld_safe; do
  [ -f "$EXTRACT/usr/sbin/$f" ] && cp -a "$EXTRACT/usr/sbin/$f" "$OUT/bin/"
done

# libs / plugins
if [ -d "$EXTRACT/usr/lib64/mysql" ]; then
  cp -a "$EXTRACT/usr/lib64/mysql/"* "$OUT/lib/"
fi
# client .so at lib64 root
for so in "$EXTRACT"/usr/lib64/libmysqlclient.so*; do
  [ -e "$so" ] && cp -a "$so" "$OUT/lib/"
done

# messages / charsets
if [ -d "$EXTRACT/usr/share/mysql-8.0" ]; then
  cp -a "$EXTRACT/usr/share/mysql-8.0" "$OUT/share/"
elif [ -d "$EXTRACT/usr/share/mysql" ]; then
  cp -a "$EXTRACT/usr/share/mysql" "$OUT/share/mysql-8.0"
fi

chmod +x "$OUT/bin/"* 2>/dev/null || true

# 标记来源，供启停脚本识别
cat > "$OUT/.vuln-ops-mysql-layout" <<EOF
layout=rpm-assembled
mysql_version=8.0
lc_messages_dir=share/mysql-8.0
plugin_dir=lib/plugin
EOF

# RPM 中部分共享库链接可能指向 /lib64；便携目录内需改成同目录相对链接。
for link in "$OUT"/lib/*.so* "$OUT"/lib/private/*.so*; do
  [ -L "$link" ] || continue
  target="$(readlink "$link" 2>/dev/null || true)"
  case "$target" in
    /lib64/*|/usr/lib64/*)
      base="$(basename "$target")"
      dir="$(dirname "$link")"
      if [ -e "$dir/$base" ] || [ -L "$dir/$base" ]; then
        ln -sf "$base" "$link"
      fi
      ;;
  esac
done

info "组装完成: $OUT ($(du -sh "$OUT" | awk '{print $1}'))"
test -x "$OUT/bin/mysqld"
test -x "$OUT/bin/mysql"
