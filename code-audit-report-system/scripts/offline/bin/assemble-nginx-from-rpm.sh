#!/usr/bin/env bash
# 从 nginx el9 RPM 组装便携目录
# 用法: assemble-nginx-from-rpm.sh <nginx.rpm|extract-dir> <输出目录>
set -euo pipefail

SRC="${1:?rpm or extract dir}"
OUT="${2:?output dir}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/nginx-asm.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

if [ -f "$SRC" ]; then
  bsdtar -xf "$SRC" -C "$TMP"
  EX="$TMP"
elif [ -d "$SRC" ]; then
  EX="$SRC"
else
  err "无效源: $SRC"
  exit 1
fi

NGINX_BIN="$(find "$EX" -type f -path '*/sbin/nginx' ! -name 'nginx-debug' | head -n1)"
[ -n "$NGINX_BIN" ] || { err "未找到 nginx 二进制"; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/sbin" "$OUT/conf/conf.d" "$OUT/html" "$OUT/logs" "$OUT/temp/client_body" \
  "$OUT/temp/proxy" "$OUT/temp/fastcgi" "$OUT/temp/uwsgi" "$OUT/temp/scgi"

cp -a "$NGINX_BIN" "$OUT/sbin/nginx"
chmod +x "$OUT/sbin/nginx"

# 配置与 mime
CONF_SRC="$(find "$EX" -type d -path '*/etc/nginx' | head -n1)"
if [ -n "$CONF_SRC" ]; then
  cp -a "$CONF_SRC/mime.types" "$OUT/conf/" 2>/dev/null || true
  cp -a "$CONF_SRC/fastcgi_params" "$OUT/conf/" 2>/dev/null || true
fi
# 默认 html
HTML_SRC="$(find "$EX" -type d -path '*/share/nginx/html' | head -n1)"
if [ -n "$HTML_SRC" ]; then
  cp -a "$HTML_SRC/." "$OUT/html/" 2>/dev/null || true
fi

# 若无 mime.types，写一份最小集
if [ ! -f "$OUT/conf/mime.types" ]; then
  cat > "$OUT/conf/mime.types" <<'EOF'
types {
    text/html                             html htm shtml;
    text/css                              css;
    text/xml                              xml;
    image/gif                             gif;
    image/jpeg                            jpeg jpg;
    application/javascript                js;
    application/json                      json;
    image/png                             png;
    image/svg+xml                         svg;
    font/woff                             woff;
    font/woff2                            woff2;
    application/octet-stream              bin;
}
EOF
fi

cat > "$OUT/.vuln-ops-nginx-layout" <<EOF
layout=rpm-assembled
binary=sbin/nginx
EOF

info "Nginx 组装完成: $OUT ($(du -sh "$OUT" | awk '{print $1}'))"
test -x "$OUT/sbin/nginx"
