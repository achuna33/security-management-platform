#!/usr/bin/env bash
# 在有网络的机器上打包「漏洞管理平台」完全离线安装包。
# 内含: 应用 JAR + 前端 + JDK8 + 便携 MySQL8 + 一键安装脚本。
# 目标机安装时不再执行 maven / npm / 在线下载。
#
# 产物: dist/vuln-ops-offline-<version>-linux-x64-glibc217.tar.gz
#
# 用法:
#   ./scripts/pack-offline-native.sh
#   SKIP_BUILD=1 SKIP_JDK=0 SKIP_MYSQL=0 ./scripts/pack-offline-native.sh
#   TARGET_GLIBC=2.34 ./scripts/pack-offline-native.sh   # 生成原 EL9/glibc2.34 包

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend-java"
FRONTEND_DIR="$ROOT_DIR/frontend"
DIST_DIR="$ROOT_DIR/dist"
VERSION="${RELEASE_VERSION:-$(date +%Y%m%d)}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

MIN_GLIBC="${TARGET_GLIBC:-2.17}"
case "$MIN_GLIBC" in
  2.17|2.12) RUNTIME_TAG="el7"; ARCH="${TARGET_ARCH:-linux-x64-glibc217}" ;;
  2.34) RUNTIME_TAG="el9"; ARCH="${TARGET_ARCH:-linux-x64}" ;;
  *) err "不支持 TARGET_GLIBC=$MIN_GLIBC（支持: 2.17 / 2.34）"; exit 1 ;;
esac
PKG_NAME="vuln-ops-offline-${VERSION}-${ARCH}"
STAGING="$DIST_DIR/$PKG_NAME"
SKIP_BUILD="${SKIP_BUILD:-0}"
SKIP_JDK="${SKIP_JDK:-0}"
SKIP_MYSQL="${SKIP_MYSQL:-0}"
SKIP_NGINX="${SKIP_NGINX:-0}"

# 可覆盖的下载地址。glibc2.17 包默认使用官方 glibc2.12 generic MySQL 8，兼容范围更宽。
MYSQL_VER="${MYSQL_VER:-8.0.40}"
if [ "$RUNTIME_TAG" = "el7" ]; then
  MYSQL_TGZ_NAME="${MYSQL_TGZ_NAME:-mysql-${MYSQL_VER}-linux-glibc2.12-x86_64.tar.xz}"
else
  MYSQL_TGZ_NAME="${MYSQL_TGZ_NAME:-mysql-${MYSQL_VER}-linux-glibc2.28-x86_64.tar.xz}"
fi
MYSQL_URL_DEFAULT="https://cdn.mysql.com/archives/mysql-8.0/${MYSQL_TGZ_NAME}"
MYSQL_URL="${MYSQL_LINUX_URL:-$MYSQL_URL_DEFAULT}"

# AICodeaudit 仓库旁路：仅 el9 包复用已有 MySQL RPM；glibc2.17 包使用官方 generic tarball。
AIC_MYSQL_DIR="$(cd "$ROOT_DIR/.." && pwd)/AICodeaudit/third-party/mysql-el9"

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || { err "需要命令: $1"; exit 1; }
}

download_mysql_el7_rpms() {
  out="$1"
  mkdir -p "$out"
  for pkg in \
    mysql-community-common \
    mysql-community-client-plugins \
    mysql-community-libs \
    mysql-community-client \
    mysql-community-icu-data-files \
    mysql-community-server
  do
    rpm="${pkg}-${MYSQL_VER}-1.el7.x86_64.rpm"
    url="https://cdn.mysql.com/archives/mysql-8.0/${rpm}"
    dst="$out/$rpm"
    if [ -f "$dst" ] && [ "$(wc -c < "$dst" 2>/dev/null || echo 0)" -gt 100000 ]; then
      info "复用已缓存 MySQL EL7 RPM: $rpm"
      continue
    fi
    need_cmd curl
    info "下载 MySQL EL7 RPM: $rpm"
    curl -fL --retry 10 --retry-all-errors --retry-delay 2 \
      -A "Mozilla/5.0 (compatible; vuln-ops-pack/1.0)" \
      "$url" -o "$dst"
  done
}

run_mvn_jdk8() {
  jdk8_home="${JAVA_HOME_8:-}"
  if [ -z "$jdk8_home" ] && [ -d "/Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home" ]; then
    jdk8_home="/Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home"
  fi
  if [ -z "$jdk8_home" ] && [ -d "$HOME/.jenv/versions/1.8" ]; then
    jdk8_home="$HOME/.jenv/versions/1.8"
  fi
  if [ -n "$jdk8_home" ]; then
    (cd "$BACKEND_DIR" && JAVA_HOME="$jdk8_home" PATH="$jdk8_home/bin:$PATH" mvn "$@")
  else
    (cd "$BACKEND_DIR" && mvn "$@")
  fi
}

need_cmd tar
if [ "$SKIP_BUILD" != "1" ]; then
  need_cmd mvn
  need_cmd npm
fi

info "打包漏洞管理平台完全离线安装包 -> ${PKG_NAME}.tar.gz"
info "目标运行时: ${RUNTIME_TAG}, glibc >= ${MIN_GLIBC}"

if [ "$SKIP_BUILD" != "1" ]; then
  info "构建后端 JAR (JDK 8) ..."
  run_mvn_jdk8 -q package -DskipTests -Dmaven.test.skip=true
  info "构建前端 dist ..."
  (
    cd "$FRONTEND_DIR"
    unset NPM_CONFIG_DEVDIR npm_config_devdir 2>/dev/null || true
    if [ ! -d node_modules ]; then
      npm ci || npm install
    fi
    npm run build
  )
fi

JAR="$BACKEND_DIR/target/vulnerability-management-platform.jar"
if [ ! -f "$JAR" ]; then
  err "未找到 $JAR"
  exit 1
fi
if [ ! -f "$FRONTEND_DIR/dist/index.html" ]; then
  err "未找到前端 dist/index.html"
  exit 1
fi

rm -rf "$STAGING"
mkdir -p \
  "$STAGING/app" \
  "$STAGING/web" \
  "$STAGING/runtime" \
  "$STAGING/config" \
  "$STAGING/data/uploads" \
  "$STAGING/data/mysql" \
  "$STAGING/logs" \
  "$STAGING/bin" \
  "$STAGING/third-party"

cp "$JAR" "$STAGING/app/vulnerability-management-platform.jar"
cp -R "$FRONTEND_DIR/dist/." "$STAGING/web/"

# 安装/启停/一键脚本
cp "$ROOT_DIR/scripts/offline/install.sh" "$STAGING/install.sh"
cp "$ROOT_DIR/scripts/offline/start.sh" "$STAGING/start.sh"
cp "$ROOT_DIR/scripts/offline/stop.sh" "$STAGING/stop.sh"
cp "$ROOT_DIR/scripts/offline/status.sh" "$STAGING/status.sh"
cp "$ROOT_DIR/scripts/offline/one-click-install.sh" "$STAGING/one-click-install.sh"
cp "$ROOT_DIR/scripts/offline/one-click-install.sh" "$STAGING/一键安装.sh"
cp "$ROOT_DIR/scripts/offline/INSTALL.md" "$STAGING/INSTALL.md"
cp "$ROOT_DIR/scripts/offline/bin/mysql.sh" "$STAGING/bin/mysql.sh"
cp "$ROOT_DIR/scripts/offline/bin/nginx.sh" "$STAGING/bin/nginx.sh"
cp "$ROOT_DIR/scripts/offline/bin/load-app-config.sh" "$STAGING/bin/load-app-config.sh"
cp "$ROOT_DIR/scripts/offline/bin/verify-runtime.sh" "$STAGING/bin/verify-runtime.sh"
cp "$ROOT_DIR/scripts/offline/config/nginx.conf" "$STAGING/config/nginx.conf"
cp "$ROOT_DIR/scripts/offline/config/nginx-vuln-ops.conf.template" "$STAGING/config/nginx-vuln-ops.conf.template"
chmod +x \
  "$STAGING/install.sh" "$STAGING/start.sh" "$STAGING/stop.sh" "$STAGING/status.sh" \
  "$STAGING/one-click-install.sh" "$STAGING/一键安装.sh" \
  "$STAGING/bin/mysql.sh" "$STAGING/bin/nginx.sh" "$STAGING/bin/load-app-config.sh" \
  "$STAGING/bin/verify-runtime.sh"

cat > "$STAGING/config/application-local.properties.example" <<'EOF'
# 由一键安装生成；也可手工复制修改。
server.port=8881
spring.datasource.url=jdbc:mysql://127.0.0.1:13306/audit-report-system?useSSL=false&serverTimezone=UTC&allowPublicKeyRetrieval=true&characterEncoding=utf8
spring.datasource.username=root
spring.datasource.password=CHANGE_ME
jwt.secret=CHANGE_ME_TO_A_LONG_RANDOM_SECRET
upload.folder=./data/uploads
app.frontend.dir=./web
app.cors.allowed-origins=*
EOF

mkdir -p "$DIST_DIR/cache"

# ---- JDK 8 ----
if [ "$SKIP_JDK" != "1" ]; then
  if [ "$ARCH" = "linux-x64" ] || [ "$ARCH" = "linux-amd64" ] || [ "${ARCH#linux-x64}" != "$ARCH" ]; then
    JDK_TGZ="$DIST_DIR/cache/OpenJDK8U-jdk_x64_linux_hotspot.tgz"
    if [ ! -f "$JDK_TGZ" ]; then
      need_cmd curl
      info "下载 Temurin JDK 8 (linux x64) ..."
      JDK_URL="${JDK8_LINUX_URL:-https://github.com/adoptium/temurin8-binaries/releases/download/jdk8u432-b06/OpenJDK8U-jdk_x64_linux_hotspot_8u432b06.tar.gz}"
      curl -fL --retry 5 --retry-delay 2 -A "Mozilla/5.0 (compatible; vuln-ops-pack/1.0)" \
        "$JDK_URL" -o "$JDK_TGZ"
    else
      info "复用已缓存 JDK: $JDK_TGZ"
    fi
    info "解压 JDK -> runtime/jdk8 ..."
    mkdir -p "$STAGING/runtime/jdk8-tmp"
    tar -xzf "$JDK_TGZ" -C "$STAGING/runtime/jdk8-tmp"
    inner="$(find "$STAGING/runtime/jdk8-tmp" -maxdepth 1 -mindepth 1 -type d | head -n1)"
    mv "$inner" "$STAGING/runtime/jdk8"
    rm -rf "$STAGING/runtime/jdk8-tmp"
  fi
else
  info "SKIP_JDK=1"
fi

# ---- 便携 MySQL 8（glibc2.17: 官方 generic；glibc2.34: 优先从 AICodeaudit el9 RPM 组装）----
if [ "$SKIP_MYSQL" != "1" ]; then
  ASM="$ROOT_DIR/scripts/offline/bin/assemble-mysql-from-rpms.sh"
  chmod +x "$ASM"
  mysql_ok=0

  if [ "$RUNTIME_TAG" = "el7" ]; then
    MYSQL_EL7_RPM_DIR="$DIST_DIR/cache/mysql-el7/runtime-rpms"
    download_mysql_el7_rpms "$MYSQL_EL7_RPM_DIR"
    info "从 MySQL EL7 RPM 组装便携 MySQL ..."
    bash "$ASM" "$MYSQL_EL7_RPM_DIR" "$STAGING/runtime/mysql"
    mysql_ok=1
  elif [ "$RUNTIME_TAG" = "el9" ] && [ -d "$AIC_MYSQL_DIR/runtime-rpms" ] \
    && ls "$AIC_MYSQL_DIR/runtime-rpms"/mysql-community-server-*.rpm >/dev/null 2>&1; then
    info "从 AICodeaudit el9 MySQL RPM 组装便携 MySQL ..."
    bash "$ASM" "$AIC_MYSQL_DIR/runtime-rpms" "$STAGING/runtime/mysql"
    mysql_ok=1
  elif [ "$RUNTIME_TAG" = "el9" ] && [ -f "$AIC_MYSQL_DIR/mysql-8.0.40-1.el9.x86_64.runtime-rpms.tar" ]; then
    info "从 runtime-rpms.tar 组装便携 MySQL ..."
    bash "$ASM" "$AIC_MYSQL_DIR/mysql-8.0.40-1.el9.x86_64.runtime-rpms.tar" "$STAGING/runtime/mysql"
    mysql_ok=1
  fi

  if [ "$mysql_ok" != "1" ] && { [ "$ARCH" = "linux-x64" ] || [ "$ARCH" = "linux-amd64" ] || [ "${ARCH#linux-x64}" != "$ARCH" ]; }; then
    MYSQL_CACHE="$DIST_DIR/cache/$MYSQL_TGZ_NAME"
    if [ ! -f "$MYSQL_CACHE" ]; then
      need_cmd curl
      info "下载便携 MySQL ${MYSQL_VER} ..."
      curl -fL --retry 5 --retry-delay 3 -A "Mozilla/5.0 (compatible; vuln-ops-pack/1.0)" \
        "$MYSQL_URL" -o "$MYSQL_CACHE" || true
    fi
    if [ -f "$MYSQL_CACHE" ]; then
      info "解压官方 MySQL tarball -> runtime/mysql ..."
      mkdir -p "$STAGING/runtime/mysql-tmp"
      tar -xJf "$MYSQL_CACHE" -C "$STAGING/runtime/mysql-tmp" 2>/dev/null \
        || tar -xzf "$MYSQL_CACHE" -C "$STAGING/runtime/mysql-tmp"
      inner="$(find "$STAGING/runtime/mysql-tmp" -maxdepth 1 -mindepth 1 -type d | head -n1)"
      mv "$inner" "$STAGING/runtime/mysql"
      rm -rf "$STAGING/runtime/mysql-tmp"
      rm -rf "$STAGING/runtime/mysql/mysql-test" "$STAGING/runtime/mysql/man" "$STAGING/runtime/mysql/docs" 2>/dev/null || true
      mysql_ok=1
    fi
  fi

  if [ "$mysql_ok" != "1" ]; then
    err "未能打包 MySQL。请确保可下载 $MYSQL_URL，或手动放入 dist/cache/$MYSQL_TGZ_NAME"
    exit 1
  fi

  # 附带 RPM 源包，便于 el9 机器改用系统安装
  if [ "$RUNTIME_TAG" = "el9" ] && [ -d "$AIC_MYSQL_DIR" ]; then
    info "附带 MySQL el9 RPM 到 third-party/mysql-el9 ..."
    mkdir -p "$STAGING/third-party/mysql-el9"
    [ -f "$AIC_MYSQL_DIR/mysql-8.0.40-1.el9.x86_64.runtime-rpms.tar" ] \
      && cp "$AIC_MYSQL_DIR/mysql-8.0.40-1.el9.x86_64.runtime-rpms.tar" "$STAGING/third-party/mysql-el9/"
  fi

  # 尝试附带 libaio（MySQL 运行时常见依赖）
  LIBAIO_CACHE="$DIST_DIR/cache/libaio-${RUNTIME_TAG}.x86_64.rpm"
if [ ! -f "$LIBAIO_CACHE" ]; then
    need_cmd curl
    info "尝试下载 libaio RPM（可选依赖）..."
    if [ "$RUNTIME_TAG" = "el7" ]; then
      curl -fL --retry 3 -A "Mozilla/5.0" \
        "https://vault.centos.org/7.9.2009/os/x86_64/Packages/libaio-0.3.109-13.el7.x86_64.rpm" \
        -o "$LIBAIO_CACHE" 2>/dev/null || rm -f "$LIBAIO_CACHE"
    else
      curl -fL --retry 3 -A "Mozilla/5.0" \
        "https://mirror.stream.centos.org/9-stream/BaseOS/x86_64/os/Packages/libaio-0.3.111-13.el9.x86_64.rpm" \
        -o "$LIBAIO_CACHE" 2>/dev/null || \
      curl -fL --retry 3 -A "Mozilla/5.0" \
        "https://mirrors.aliyun.com/centos-stream/9-stream/BaseOS/x86_64/os/Packages/libaio-0.3.111-13.el9.x86_64.rpm" \
        -o "$LIBAIO_CACHE" 2>/dev/null || \
      rm -f "$LIBAIO_CACHE"
    fi
  fi
  if [ -f "$LIBAIO_CACHE" ]; then
    mkdir -p "$STAGING/third-party/libaio"
    cp "$LIBAIO_CACHE" "$STAGING/third-party/libaio/"
    # 同时解出 .so 到 runtime/mysql/lib，免系统安装
    mkdir -p "$STAGING/third-party/libaio/extract"
    if bsdtar -xf "$LIBAIO_CACHE" -C "$STAGING/third-party/libaio/extract" 2>/dev/null; then
      find "$STAGING/third-party/libaio/extract" -name 'libaio.so*' -exec cp -a {} "$STAGING/runtime/mysql/lib/" \;
      for link in "$STAGING/runtime/mysql/lib"/libaio.so*; do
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
      rm -rf "$STAGING/third-party/libaio/extract"
      info "已将 libaio.so 放入 runtime/mysql/lib/"
    fi
  else
    info "未下载到 libaio（目标机若已有则无影响）"
  fi
else
  info "SKIP_MYSQL=1"
fi

# ---- Nginx（便携，从官方 RPM 组装）----
if [ "$SKIP_NGINX" != "1" ]; then
  ASM_NGX="$ROOT_DIR/scripts/offline/bin/assemble-nginx-from-rpm.sh"
  chmod +x "$ASM_NGX"
  NGINX_RPM="$DIST_DIR/cache/nginx-${RUNTIME_TAG}.x86_64.rpm"
  if [ ! -f "$NGINX_RPM" ]; then
    need_cmd curl
    info "下载 Nginx ${RUNTIME_TAG} RPM ..."
    NGINX_OK=0
    if [ "$RUNTIME_TAG" = "el7" ]; then
      nginx_urls="https://nginx.org/packages/centos/7/x86_64/RPMS/nginx-1.24.0-1.el7.ngx.x86_64.rpm"
    else
      nginx_urls="https://nginx.org/packages/centos/9/x86_64/RPMS/nginx-1.26.2-1.el9.ngx.x86_64.rpm
https://nginx.org/packages/centos/9/x86_64/RPMS/nginx-1.26.3-1.el9.ngx.x86_64.rpm
https://nginx.org/packages/centos/9/x86_64/RPMS/nginx-1.24.0-1.el9.ngx.x86_64.rpm"
    fi
    for url in $nginx_urls
    do
      if curl -fL --retry 10 --retry-all-errors --retry-delay 2 \
        -A "Mozilla/5.0 (compatible; vuln-ops-pack/1.0)" \
        "$url" -o "$NGINX_RPM"; then
        NGINX_OK=1
        break
      fi
      rm -f "$NGINX_RPM"
    done
    if [ "$NGINX_OK" != "1" ]; then
      err "Nginx RPM 下载失败"
      exit 1
    fi
  else
    info "复用已缓存 Nginx RPM: $NGINX_RPM"
  fi
  info "组装便携 Nginx -> runtime/nginx ..."
  bash "$ASM_NGX" "$NGINX_RPM" "$STAGING/runtime/nginx"
  # 复制 mime.types 到 config 兜底
  if [ -f "$STAGING/runtime/nginx/conf/mime.types" ]; then
    cp "$STAGING/runtime/nginx/conf/mime.types" "$STAGING/config/mime.types"
  fi
  mkdir -p "$STAGING/third-party/nginx"
  cp "$NGINX_RPM" "$STAGING/third-party/nginx/"
else
  info "SKIP_NGINX=1"
fi

# ---- 运行时共享库（OpenSSL/pcre/zlib/numa/ncurses/crypt/libgcc/libstdc++）----
if [ "${SKIP_RUNTIME_LIBS:-0}" != "1" ]; then
  ASM_LIBS="$ROOT_DIR/scripts/offline/bin/assemble-runtime-libs.sh"
  chmod +x "$ASM_LIBS"
  info "组装 ${RUNTIME_TAG} 运行时共享库 -> runtime/lib ..."
  RUNTIME_TAG="$RUNTIME_TAG" bash "$ASM_LIBS" "$DIST_DIR/cache/${RUNTIME_TAG}-libs" "$STAGING/runtime/lib"
  # 同步 libaio（若已在 mysql/lib）
  if [ -e "$STAGING/runtime/mysql/lib/libaio.so.1" ]; then
    cp -a "$STAGING/runtime/mysql/lib/libaio.so"* "$STAGING/runtime/lib/" 2>/dev/null || true
  fi
  # 备份 RPM 到 third-party
  if ls "$DIST_DIR/cache/${RUNTIME_TAG}-libs/rpms"/*.rpm >/dev/null 2>&1; then
    mkdir -p "$STAGING/third-party/${RUNTIME_TAG}-libs"
    cp -a "$DIST_DIR/cache/${RUNTIME_TAG}-libs/rpms/"*.rpm "$STAGING/third-party/${RUNTIME_TAG}-libs/" 2>/dev/null || true
  fi
else
  info "SKIP_RUNTIME_LIBS=1"
fi

cat > "$STAGING/MANIFEST.txt" <<EOF
name=vuln-ops-offline
version=${VERSION}
arch=${ARCH}
built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
jar=app/vulnerability-management-platform.jar
frontend=web/
jdk=$([ -d "$STAGING/runtime/jdk8" ] && echo runtime/jdk8 || echo none)
mysql=$([ -d "$STAGING/runtime/mysql" ] && echo runtime/mysql || echo none)
nginx=$([ -d "$STAGING/runtime/nginx" ] && echo runtime/nginx || echo none)
runtime_lib=$([ -d "$STAGING/runtime/lib" ] && echo runtime/lib || echo none)
nginx_port_default=8080
mysql_port_default=13306
backend_port_default=8881
one_click=一键安装.sh
profile=offline
runtime_tag=${RUNTIME_TAG}
target_glibc_min=${MIN_GLIBC}
target_platform=linux-x86_64-glibc-${MIN_GLIBC}
EOF

info "压缩（体积较大，请稍候）..."
mkdir -p "$DIST_DIR"
(
  cd "$DIST_DIR"
  rm -f "${PKG_NAME}.tar.gz" "${PKG_NAME}.tar.gz.sha256"
  tar -czf "${PKG_NAME}.tar.gz" "$PKG_NAME"
  if command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "${PKG_NAME}.tar.gz" \
      | awk '{print $NF "  " FILENAME}' FILENAME="${PKG_NAME}.tar.gz" \
      > "${PKG_NAME}.tar.gz.sha256"
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    LC_ALL=C LANG=C shasum -a 256 "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256"
  fi
)

info "完成: $DIST_DIR/${PKG_NAME}.tar.gz"
ls -lh "$DIST_DIR/${PKG_NAME}.tar.gz"
[ -d "$STAGING/runtime/mysql" ] && info "包内 MySQL: $(du -sh "$STAGING/runtime/mysql" | awk '{print $1}')"
[ -d "$STAGING/runtime/nginx" ] && info "包内 Nginx: $(du -sh "$STAGING/runtime/nginx" | awk '{print $1}')"
[ -d "$STAGING/runtime/lib" ] && info "包内 runtime/lib: $(du -sh "$STAGING/runtime/lib" | awk '{print $1}')"
info "目标机执行: tar -xzf ${PKG_NAME}.tar.gz && cd ${PKG_NAME} && ./一键安装.sh"
