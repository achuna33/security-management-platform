#!/usr/bin/env bash
# Spring Boot fat jar 混淆：解包 → ProGuard 重命名 BOOT-INF/classes（一方代码）→ 原样重打包。
# 依赖三方 lib（BOOT-INF/lib）与 JDK 运行库只作 -libraryjars 输入，不会被改动。
#
# 用法：
#   obfuscate-jar.sh <输入.jar> <输出.jar> <规则.pro> [运行库JAVA_HOME]
#     运行库 JAVA_HOME：目标运行时（Java17 用 jmods，Java8 用 rt.jar）；缺省取当前 JAVA_HOME
#
# 环境变量：
#   PROGUARD_HOME  ProGuard 目录（含 lib/proguard.jar）；缺省 <仓库>/tools/proguard/proguard-<ver>，
#                  不存在时自动从 GitHub 下载（CI 可用）
set -euo pipefail

if [ "$#" -lt 3 ]; then
  echo "用法: $0 <输入.jar> <输出.jar> <规则.pro> [运行库JAVA_HOME]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

IN_JAR="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
OUT_JAR="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
RULE_FILE="$(cd "$(dirname "$3")" && pwd)/$(basename "$3")"
RUNTIME_JAVA_HOME="${4:-${JAVA_HOME:-$(/usr/libexec/java_home 2>/dev/null || echo '')}}"

PROGUARD_VERSION="7.4.2"
PROGUARD_HOME="${PROGUARD_HOME:-$ROOT_DIR/tools/proguard/proguard-$PROGUARD_VERSION}"
PROGUARD_JAR="$PROGUARD_HOME/lib/proguard.jar"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; exit 1; }

command -v unzip >/dev/null 2>&1 || die "缺少 unzip"
command -v zip >/dev/null 2>&1 || die "缺少 zip"
[ -f "$IN_JAR" ] || die "输入 jar 不存在: $IN_JAR"
[ -f "$RULE_FILE" ] || die "规则文件不存在: $RULE_FILE"
[ -n "$RUNTIME_JAVA_HOME" ] || die "无法确定运行库 JAVA_HOME（缺省 JAVA_HOME 为空）"

# ProGuard 缺失则自动下载（tools/ 已 gitignore，CI 每次现取）
if [ ! -f "$PROGUARD_JAR" ]; then
  info "下载 ProGuard $PROGUARD_VERSION ..."
  mkdir -p "$ROOT_DIR/tools/proguard"
  (cd "$ROOT_DIR/tools/proguard" \
    && curl -fsSL -o pg.zip "https://github.com/Guardsquare/proguard/releases/download/v${PROGUARD_VERSION}/proguard-${PROGUARD_VERSION}.zip" \
    && unzip -oq pg.zip && rm pg.zip)
  [ -f "$PROGUARD_JAR" ] || die "ProGuard 下载失败"
fi

# 运行 ProGuard 的 JDK（本地任意 JDK17+ 均可）
PG_JAVA="${PG_JAVA:-${JAVA_HOME:-}}"
if [ -z "$PG_JAVA" ]; then
  PG_JAVA="$(dirname "$(dirname "$(command -v java)")")"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

info "解包 $IN_JAR"
mkdir -p "$WORK/src"
unzip -q "$IN_JAR" -d "$WORK/src"
[ -d "$WORK/src/BOOT-INF/classes" ] || die "非 Spring Boot fat jar（缺少 BOOT-INF/classes）: $IN_JAR"

# 运行期配置：输入输出 + 库（三方 lib + JDK 运行库），追加在静态规则之后
RUNTIME_CFG="$WORK/runtime.pro"
{
  echo "-injars $WORK/src/BOOT-INF/classes"
  echo "-outjars $WORK/obf-classes"
  for lib in "$WORK/src/BOOT-INF/lib/"*.jar; do
    [ -e "$lib" ] && echo "-libraryjars $lib"
  done
  if [ -d "$RUNTIME_JAVA_HOME/jmods" ]; then
    # Java9+：模块化运行库（排除 module-info）
    echo "-libraryjars '$RUNTIME_JAVA_HOME/jmods/'"'(!module-info.class)'
  elif [ -f "$RUNTIME_JAVA_HOME/lib/rt.jar" ]; then
    echo "-libraryjars $RUNTIME_JAVA_HOME/lib/rt.jar"
    [ -f "$RUNTIME_JAVA_HOME/lib/jce.jar" ] && echo "-libraryjars $RUNTIME_JAVA_HOME/lib/jce.jar"
  else
    die "运行库 JAVA_HOME 下既无 jmods 也无 rt.jar: $RUNTIME_JAVA_HOME"
  fi
  echo "-printmapping $OUT_JAR.mapping"
} > "$RUNTIME_CFG"

info "运行 ProGuard (规则: ${RULE_FILE})"
"$PG_JAVA/bin/java" -jar "$PROGUARD_JAR" "@$RULE_FILE" "@$RUNTIME_CFG"

[ -d "$WORK/obf-classes" ] || die "ProGuard 未产出混淆类"

info "重打包 fat jar"
rm -rf "$WORK/src/BOOT-INF/classes"
mv "$WORK/obf-classes" "$WORK/src/BOOT-INF/classes"
rm -f "$OUT_JAR"
# Spring Boot loader 要求嵌套 jar（BOOT-INF/lib/*.jar）以 STORED 方式存储，
# 否则运行期 nested: 协议解析失败（NoClassDefFoundError）。其余条目正常压缩。
( cd "$WORK/src" \
  && zip -0q "$OUT_JAR" BOOT-INF/lib/*.jar \
  && zip -9qr "$OUT_JAR" . -x 'BOOT-INF/lib/*' )

info "完成: $OUT_JAR ($(du -h "$OUT_JAR" | cut -f1)，混淆映射: $OUT_JAR.mapping)"
