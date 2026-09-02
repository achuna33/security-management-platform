#!/usr/bin/env bash
# 签发 .lic 文件。依赖 backend 已 compile（fastjson2 在 backend target）。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KEY="${1:-$ROOT/tools/license-generator/keys/private.pem}"
CUSTOMER="${2:-Demo Customer}"
EXPIRES="${3:-2027-12-31}"
OUT="${4:-$ROOT/license.lic}"

if [[ ! -f "$KEY" ]]; then
  echo "Private key not found: $KEY"
  echo "Generate: openssl genrsa -out $KEY 2048"
  exit 1
fi

FASTJSON_JAR=$(find "$HOME/.m2/repository/com/alibaba/fastjson2" -name 'fastjson2-*.jar' 2>/dev/null | head -1)
if [[ -z "$FASTJSON_JAR" ]]; then
  echo "Run: mvn -f $ROOT/backend/pom.xml dependency:resolve"
  exit 1
fi

OUT_DIR="$ROOT/tools/license-generator/build"
mkdir -p "$OUT_DIR"
javac -encoding UTF-8 -cp "$FASTJSON_JAR" -d "$OUT_DIR" "$ROOT/tools/license-generator/GenerateLicense.java"
java -cp "$OUT_DIR:$FASTJSON_JAR" GenerateLicense "$KEY" "$CUSTOMER" "$EXPIRES" "$OUT"
echo "Done: $OUT"
