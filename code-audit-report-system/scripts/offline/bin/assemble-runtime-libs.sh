#!/usr/bin/env bash
# 下载/组装 MySQL、Nginx 运行所需的共享库到 runtime/lib
# 用法（打包机）:
#   assemble-runtime-libs.sh <cache-dir> <输出 runtime/lib 目录>
set -euo pipefail

CACHE="${1:?cache dir}"
OUT="${2:?output lib dir}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

mkdir -p "$CACHE/rpms" "$CACHE/extract" "$OUT"

python3 - "$CACHE" <<'PY'
import os, re, ssl, urllib.request, sys
from pathlib import Path
from urllib.parse import quote

cache = Path(sys.argv[1])
rpms = cache / "rpms"
rpms.mkdir(parents=True, exist_ok=True)

runtime_tag = os.environ.get("RUNTIME_TAG", "el9")
ssl_context = ssl._create_unverified_context()
if runtime_tag == "el7":
    bases = [
      "https://vault.centos.org/7.9.2009/updates/x86_64/Packages",
      "https://vault.centos.org/7.9.2009/os/x86_64/Packages",
      "https://mirrors.aliyun.com/centos-vault/7.9.2009/updates/x86_64/Packages",
      "https://mirrors.aliyun.com/centos-vault/7.9.2009/os/x86_64/Packages",
    ]
    patterns = [
      r'openssl-libs-\d[^"<>\s]*\.x86_64\.rpm',
      r'numactl-libs-\d[^"<>\s]*\.x86_64\.rpm',
      r'ncurses-libs-\d[^"<>\s]*\.x86_64\.rpm',
      r'pcre-\d[^"<>\s]*\.x86_64\.rpm',
      r'pcre2-\d[^"<>\s]*\.x86_64\.rpm',
      r'zlib-\d[^"<>\s]*\.x86_64\.rpm',
      r'libaio-\d[^"<>\s]*\.x86_64\.rpm',
      r'libgcc-\d[^"<>\s]*\.x86_64\.rpm',
      r'libstdc\+\+-\d[^"<>\s]*\.x86_64\.rpm',
    ]
    direct_fallbacks = {
      patterns[0]: ("https://vault.centos.org/7.9.2009/updates/x86_64/Packages", "openssl-libs-1.0.2k-26.el7_9.x86_64.rpm"),
      patterns[1]: ("https://vault.centos.org/7.9.2009/os/x86_64/Packages", "numactl-libs-2.0.12-5.el7.x86_64.rpm"),
      patterns[2]: ("https://vault.centos.org/7.9.2009/os/x86_64/Packages", "ncurses-libs-5.9-14.20130511.el7_4.x86_64.rpm"),
      patterns[3]: ("https://vault.centos.org/7.9.2009/os/x86_64/Packages", "pcre-8.32-17.el7.x86_64.rpm"),
      # nginx.org's current EL7 build links against PCRE2. This EL9 PCRE2 build only
      # requires GLIBC_2.14 and libc, so it remains runnable on the glibc 2.17 target.
      patterns[4]: ("https://mirror.stream.centos.org/9-stream/BaseOS/x86_64/os/Packages", "pcre2-10.40-6.el9.x86_64.rpm"),
      patterns[5]: ("https://vault.centos.org/7.9.2009/os/x86_64/Packages", "zlib-1.2.7-18.el7.x86_64.rpm"),
      patterns[6]: ("https://vault.centos.org/7.9.2009/os/x86_64/Packages", "libaio-0.3.109-13.el7.x86_64.rpm"),
      patterns[7]: ("https://vault.centos.org/7.9.2009/os/x86_64/Packages", "libgcc-4.8.5-44.el7.x86_64.rpm"),
      patterns[8]: ("https://vault.centos.org/7.9.2009/os/x86_64/Packages", "libstdc++-4.8.5-44.el7.x86_64.rpm"),
    }
else:
    bases = [
      "https://mirrors.aliyun.com/centos-stream/9-stream/BaseOS/x86_64/os/Packages",
      "https://mirrors.tuna.tsinghua.edu.cn/centos-stream/9-stream/BaseOS/x86_64/os/Packages",
      "https://mirror.stream.centos.org/9-stream/BaseOS/x86_64/os/Packages",
    ]
    patterns = [
      r'openssl-libs-\d[^"<>\s]*\.x86_64\.rpm',
      r'numactl-libs-\d[^"<>\s]*\.x86_64\.rpm',
      r'ncurses-libs-\d[^"<>\s]*\.x86_64\.rpm',
      r'pcre2-\d[^"<>\s]*\.x86_64\.rpm',
      r'zlib-\d[^"<>\s]*\.x86_64\.rpm',
      r'libxcrypt-\d[^"<>\s]*\.x86_64\.rpm',
      r'libgcc-\d[^"<>\s]*\.x86_64\.rpm',
      r'libstdc\+\+-\d[^"<>\s]*\.x86_64\.rpm',
    ]
    direct_fallbacks = {}

def normalize_index(html: str) -> str:
    return html.replace("&#43;", "+").replace("&amp;", "&")

def fetch_index(base: str) -> str:
    req = urllib.request.Request(base + "/", headers={"User-Agent": "Mozilla/5.0"})
    return normalize_index(urllib.request.urlopen(req, timeout=60, context=ssl_context).read().decode("utf-8", "ignore"))

cached_index = "\n".join(path.name for path in rpms.glob("*.rpm"))
cache_complete = runtime_tag != "el7" and all(re.search(pattern, cached_index) for pattern in patterns)

chosen = []
if cache_complete:
    print("Using complete local RPM cache")
    for pat in patterns:
        names = sorted(set(re.findall(pat, cached_index)))
        chosen.append(("local cache", names[-1]))
        print("PICK", names[-1])
else:
    index_cache = {}
    for pat in patterns:
        if runtime_tag == "el7" and pat in direct_fallbacks:
            found = [direct_fallbacks[pat]]
            print("PIN", direct_fallbacks[pat][1])
        else:
            found = []
            for b in bases:
                if b not in index_cache:
                    try:
                        index_cache[b] = fetch_index(b)
                        print("INDEX", b)
                    except Exception as e:
                        print("index fail", b, e)
                        index_cache[b] = ""
                names = sorted(set(re.findall(pat, index_cache[b])))
                names = [n for n in names if all(c not in n for c in '\"<>')]
                found.extend((b, n) for n in names)
        if not found:
            if pat in direct_fallbacks:
                found.append(direct_fallbacks[pat])
                print("FALLBACK", direct_fallbacks[pat][1])
            else:
                raise SystemExit("未找到: " + pat)
        chosen.append(found[-1])
        print("PICK", found[-1][1])

for base_used, name in chosen:
    out = rpms / name
    if out.exists() and out.stat().st_size > 1000:
        print("CACHED", name)
        continue
    if base_used == "local cache":
        continue
    url = base_used + "/" + quote(name)
    print("GET", url)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=180, context=ssl_context) as r, open(out, "wb") as f:
        while True:
            chunk = r.read(256 * 1024)
            if not chunk:
                break
            f.write(chunk)
    print("OK", name, out.stat().st_size)

with open(cache / "selected-rpms.txt", "w", encoding="utf-8") as fp:
    for _, name in chosen:
        fp.write(str(rpms / name) + "\n")
PY

rm -rf "$CACHE/extract"
mkdir -p "$CACHE/extract"
shopt -s nullglob
if [ -f "$CACHE/selected-rpms.txt" ]; then
  selected_rpms=()
  while IFS= read -r rpm; do
    [ -n "$rpm" ] && selected_rpms+=("$rpm")
  done < "$CACHE/selected-rpms.txt"
else
  selected_rpms=("$CACHE/rpms"/*.rpm)
fi
for rpm in "${selected_rpms[@]}"; do
  info "提取 $(basename "$rpm")"
  LC_ALL=C LANG=C bsdtar -xf "$rpm" -C "$CACHE/extract"
done

# 拷贝关键 .so 及 openssl modules（路径可能是 /usr/lib64 或 /lib64）
mkdir -p "$OUT/ossl-modules" "$OUT/engines-3"
for libroot in "$CACHE/extract/usr/lib64" "$CACHE/extract/lib64"; do
  [ -d "$libroot" ] || continue
  find "$libroot" -maxdepth 1 \( -type f -o -type l \) \( \
    -name 'libssl.so*' -o -name 'libcrypto.so*' -o \
    -name 'libnuma.so*' -o -name 'libaio.so*' -o \
    -name 'libncurses*.so*' -o -name 'libtinfo.so*' -o \
    -name 'libpcre.so*' -o -name 'libpcre2-8.so*' -o \
    -name 'libz.so*' -o -name 'libcrypt.so*' -o \
    -name 'libgcc_s.so*' -o -name 'libgcc_s-*.so*' -o -name 'libstdc++.so*' \
  \) -exec cp -a {} "$OUT/" \;
done

# RPM 中少量 .so 链接可能指向 /lib64 或 /usr/lib64；便携包内需改成同目录相对链接。
for link in "$OUT"/*.so*; do
  [ -L "$link" ] || continue
  target="$(readlink "$link" 2>/dev/null || true)"
  case "$target" in
    /lib64/*|/usr/lib64/*)
      base="$(basename "$target")"
      if [ -e "$OUT/$base" ] || [ -L "$OUT/$base" ]; then
        ln -sf "$base" "$link"
      fi
      ;;
  esac
done

if [ -d "$CACHE/extract/usr/lib64/ossl-modules" ]; then
  cp -a "$CACHE/extract/usr/lib64/ossl-modules/." "$OUT/ossl-modules/"
fi
if [ -d "$CACHE/extract/usr/lib64/engines-3" ]; then
  cp -a "$CACHE/extract/usr/lib64/engines-3/." "$OUT/engines-3/"
fi

# 校验关键 SONAME
missing=0
if [ "${RUNTIME_TAG:-el9}" = "el7" ]; then
  required_libs="libssl.so.10 libcrypto.so.10 libnuma.so.1 libaio.so.1 libpcre.so.1 libpcre2-8.so.0 libz.so.1 libncurses.so.5 libtinfo.so.5 libgcc_s.so.1 libstdc++.so.6"
else
  required_libs="libssl.so.3 libcrypto.so.3 libnuma.so.1 libpcre2-8.so.0 libz.so.1 libcrypt.so.2 libncurses.so.6 libtinfo.so.6 libgcc_s.so.1 libstdc++.so.6"
fi
for n in $required_libs; do
  if [ ! -e "$OUT/$n" ] && [ ! -L "$OUT/$n" ]; then
    err "缺少 $n"
    missing=1
  fi
done
[ "$missing" = "0" ] || exit 1

if [ "${RUNTIME_TAG:-el9}" = "el7" ]; then
  python3 - "$OUT/libpcre2-8.so.0" <<'PY'
import re
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
versions = {(int(a), int(b)) for a, b in re.findall(rb"GLIBC_(\d+)\.(\d+)", data)}
if versions and max(versions) > (2, 17):
    raise SystemExit(
        f"{sys.argv[1]} requires GLIBC_{max(versions)[0]}.{max(versions)[1]}, target is GLIBC_2.17"
    )
print(f"PCRE2 GLIBC requirement OK: {max(versions) if versions else 'none'}")
PY
fi

info "运行时库已组装: $OUT ($(du -sh "$OUT" | awk '{print $1}'))"
ls -la "$OUT" | head -50
