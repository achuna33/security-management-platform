#!/bin/sh
# Resolve the browser-facing Dify host without leaking private/NAT addresses
# into Next.js public API URLs.

dify_normalize_public_host() {
  _host="$1"
  _host="${_host#http://}"
  _host="${_host#https://}"
  _host="${_host%%/*}"
  _host="${_host%/}"
  case "$_host" in
    *:*)
      # Strip a simple host:port value. IPv6 literals are not supported by the
      # bare-metal Dify URL templates used here.
      _colon_count="$(printf '%s' "$_host" | tr -cd ':' | wc -c | tr -d ' ')"
      [ "$_colon_count" = "1" ] && _host="${_host%:*}"
      ;;
  esac
  printf '%s\n' "$_host"
}

dify_ipv4_is_private_or_local() {
  _ip="$1"
  printf '%s\n' "$_ip" | awk -F. '
    NF != 4 { exit 1 }
    {
      for (i = 1; i <= 4; i++) {
        if ($i !~ /^[0-9]+$/ || $i < 0 || $i > 255) exit 1
      }
      if ($1 == 0 || $1 == 10 || $1 == 127 || $1 == 169 && $2 == 254) exit 0
      if ($1 == 172 && $2 >= 16 && $2 <= 31) exit 0
      if ($1 == 192 && $2 == 168) exit 0
      if ($1 == 100 && $2 >= 64 && $2 <= 127) exit 0
      exit 1
    }'
}

dify_ipv4_is_public() {
  _ip="$1"
  printf '%s\n' "$_ip" | awk -F. '
    NF != 4 { exit 1 }
    {
      for (i = 1; i <= 4; i++) {
        if ($i !~ /^[0-9]+$/ || $i < 0 || $i > 255) exit 1
      }
      exit 0
    }' || return 1
  dify_ipv4_is_private_or_local "$_ip" && return 1
  return 0
}

dify_try_metadata_public_host() {
  command -v curl >/dev/null 2>&1 || return 1
  for _url in \
    http://100.100.100.200/latest/meta-data/eipv4 \
    http://100.100.100.200/latest/meta-data/public-ipv4 \
    http://169.254.169.254/latest/meta-data/public-ipv4; do
    _host="$(curl --connect-timeout 1 -fsS "$_url" 2>/dev/null | head -n1 | tr -d '\r' || true)"
    _host="$(dify_normalize_public_host "$_host")"
    case "$_host" in
      ""|*" "*|*"<"*|*"not found"*|*"Not Found"*) _host="" ;;
    esac
    if [ -n "$_host" ] && dify_ipv4_is_public "$_host"; then
      printf '%s\n' "$_host"
      return 0
    fi
  done
  return 1
}

dify_try_local_public_host() {
  command -v hostname >/dev/null 2>&1 || return 1
  for _host in $(hostname -I 2>/dev/null || true); do
    _host="$(dify_normalize_public_host "$_host")"
    if [ -n "$_host" ] && dify_ipv4_is_public "$_host"; then
      printf '%s\n' "$_host"
      return 0
    fi
  done
  return 1
}

dify_resolve_public_host() {
  _host="${DIFY_PUBLIC_HOST:-}"
  if [ -n "$_host" ]; then
    dify_normalize_public_host "$_host"
    return 0
  fi

  # Metadata endpoints are link-local/cloud-local. They do not download from
  # PyPI/npm/GitHub/yum, but they are the only reliable way to discover a NAT
  # public IP on Alibaba Cloud and similar environments.
  _host="$(dify_try_metadata_public_host 2>/dev/null || true)"
  if [ -n "$_host" ]; then
    printf '%s\n' "$_host"
    return 0
  fi

  _host="$(dify_try_local_public_host 2>/dev/null || true)"
  if [ -n "$_host" ]; then
    printf '%s\n' "$_host"
    return 0
  fi

  printf '%s\n' "127.0.0.1"
}
