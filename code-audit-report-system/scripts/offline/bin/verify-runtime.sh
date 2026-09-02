#!/usr/bin/env bash
# Verify that every bundled native middleware can run before initialization.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_LIB="$ROOT/runtime/lib"
MYSQL_LIB="$ROOT/runtime/mysql/lib"
MYSQL_PRIVATE_LIB="$MYSQL_LIB/private"
MANIFEST="$ROOT/MANIFEST.txt"

err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }
ok() { printf '\033[1;32m[ OK ]\033[0m %s\n' "$*"; }

version_at_least() {
  local current="$1" required="$2"
  local current_major current_minor required_major required_minor
  IFS=. read -r current_major current_minor _ <<< "$current"
  IFS=. read -r required_major required_minor _ <<< "$required"
  [[ "$current_major" =~ ^[0-9]+$ ]] || return 1
  [[ "$current_minor" =~ ^[0-9]+$ ]] || return 1
  [[ "$required_major" =~ ^[0-9]+$ ]] || return 1
  [[ "$required_minor" =~ ^[0-9]+$ ]] || return 1
  (( current_major > required_major )) \
    || (( current_major == required_major && current_minor >= required_minor ))
}

manifest_get() {
  local key="$1"
  [ -f "$MANIFEST" ] || return 1
  grep -E "^${key}=" "$MANIFEST" 2>/dev/null | tail -n1 | cut -d= -f2-
}

missing=0
for file in \
  "$ROOT/runtime/jdk8/bin/java" \
  "$ROOT/runtime/mysql/bin/mysqld" \
  "$ROOT/runtime/nginx/sbin/nginx" \
  "$RUNTIME_LIB/libaio.so.1" \
  "$RUNTIME_LIB/libnuma.so.1" \
  "$RUNTIME_LIB/libstdc++.so.6" \
  "$RUNTIME_LIB/libgcc_s.so.1" \
  "$RUNTIME_LIB/libz.so.1"
do
  if [ ! -e "$file" ]; then
    err "缺少包内运行时文件: $file"
    missing=1
  fi
done
[ "$missing" = "0" ] || exit 1

if [ ! -e "$RUNTIME_LIB/libssl.so.3" ] && [ ! -e "$RUNTIME_LIB/libssl.so.10" ]; then
  err "缺少包内 OpenSSL 运行库: libssl.so.3 或 libssl.so.10"
  exit 1
fi
if [ ! -e "$RUNTIME_LIB/libcrypto.so.3" ] && [ ! -e "$RUNTIME_LIB/libcrypto.so.10" ]; then
  err "缺少包内 OpenSSL 运行库: libcrypto.so.3 或 libcrypto.so.10"
  exit 1
fi
if [ ! -e "$RUNTIME_LIB/libpcre2-8.so.0" ] && [ ! -e "$RUNTIME_LIB/libpcre.so.1" ]; then
  err "缺少包内 PCRE 运行库: libpcre2-8.so.0 或 libpcre.so.1"
  exit 1
fi

errmsg_found=0
for errmsg in \
  "$ROOT/runtime/mysql/share/mysql-8.0/english/errmsg.sys" \
  "$ROOT/runtime/mysql/share/mysql/english/errmsg.sys" \
  "$ROOT/runtime/mysql/share/english/errmsg.sys"
do
  [ -e "$errmsg" ] && errmsg_found=1
done
if [ "$errmsg_found" != "1" ]; then
  err "缺少 MySQL errmsg.sys（支持 share/mysql-8.0、share/mysql、share 三种布局）"
  exit 1
fi

machine="$(uname -m)"
case "$machine" in
  x86_64|amd64) ;;
  *)
    err "该离线包仅支持 Linux x86_64，当前架构: $machine"
    exit 1
    ;;
esac

min_glibc="$(manifest_get target_glibc_min || true)"
min_glibc="${min_glibc:-2.17}"
runtime_tag="$(manifest_get runtime_tag || true)"
runtime_tag="${runtime_tag:-el7}"
glibc_line="$(getconf GNU_LIBC_VERSION 2>/dev/null || true)"
glibc_version="${glibc_line#glibc }"
if [ "$glibc_line" = "$glibc_version" ] || ! version_at_least "$glibc_version" "$min_glibc"; then
  err "该离线包要求 glibc >= ${min_glibc}，当前: ${glibc_line:-未检测到 glibc}"
  exit 1
fi

ok "系统兼容: Linux $machine, glibc $glibc_version"

if [ "$runtime_tag" = "el7" ]; then
  for file in \
    "$RUNTIME_LIB/libssl.so.10" \
    "$RUNTIME_LIB/libcrypto.so.10" \
    "$RUNTIME_LIB/libpcre.so.1" \
    "$RUNTIME_LIB/libpcre2-8.so.0"
  do
    if [ ! -e "$file" ]; then
      err "EL7/glibc 2.17 包缺少必需运行库: $file"
      exit 1
    fi
  done
elif [ "$runtime_tag" = "el9" ]; then
  for file in \
    "$RUNTIME_LIB/libssl.so.3" \
    "$RUNTIME_LIB/libcrypto.so.3" \
    "$RUNTIME_LIB/libpcre2-8.so.0"
  do
    if [ ! -e "$file" ]; then
      err "EL9 包缺少必需运行库: $file"
      exit 1
    fi
  done
fi

export LD_LIBRARY_PATH="$RUNTIME_LIB:$MYSQL_LIB:$MYSQL_PRIVATE_LIB:${LD_LIBRARY_PATH:-}"
if [ -d "$RUNTIME_LIB/ossl-modules" ]; then
  export OPENSSL_MODULES="${OPENSSL_MODULES:-$RUNTIME_LIB/ossl-modules}"
fi

if command -v ldd >/dev/null 2>&1; then
  for exe in "$ROOT/runtime/mysql/bin/mysqld" "$ROOT/runtime/nginx/sbin/nginx" "$ROOT/runtime/jdk8/bin/java"; do
    if ldd "$exe" 2>/dev/null | grep -q 'not found'; then
      err "运行库依赖缺失: $exe"
      ldd "$exe" 2>/dev/null | grep 'not found' >&2 || true
      exit 1
    fi
  done
fi

"$ROOT/runtime/mysql/bin/mysqld" --version >/dev/null
"$ROOT/runtime/nginx/sbin/nginx" -V >/dev/null
unset LD_LIBRARY_PATH OPENSSL_MODULES
"$ROOT/runtime/jdk8/bin/java" -version >/dev/null 2>&1

ok "MySQL、Nginx、JDK 与包内运行库校验通过"
