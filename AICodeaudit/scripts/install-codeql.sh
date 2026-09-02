#!/usr/bin/env bash
#
# 将官方 CodeQL CLI 压缩包解压到仓库 tools/codeql/ 目录。
#
# 环境变量（优先级从高到低）:
#   CODEQL_ZIP           官方 zip 路径（绝对路径，或相对仓库根的路径）
#   CODEQL_INSTALL_ZIP   同上，当未设置 CODEQL_ZIP 时使用
#   （均未设置时）在 third-party/ 下按当前 OS/架构自动匹配候选文件名（与后端 CodeQlBundleResolver 一致），
#                 再回退到 <仓库根>/third-party/codeql-cli.zip
#
# 可选环境变量:
#   TARGET_DIR  安装目录，默认: <仓库根>/tools/codeql
#
# 用法示例:
#   ./scripts/install-codeql.sh
#   CODEQL_ZIP=/path/to/codeql-osx64.zip ./scripts/install-codeql.sh
#   CODEQL_INSTALL_ZIP=/opt/dist/codeql-linux64.zip ./scripts/install-codeql.sh
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# 相对路径按仓库根解析；绝对路径原样使用
resolve_zip_path() {
  local p="${1:-}"
  p="${p#"${p%%[![:space:]]*}"}"
  p="${p%"${p##*[![:space:]]}"}"
  if [[ -z "$p" ]]; then
    echo ""
    return
  fi
  if [[ "$p" = /* ]]; then
    printf '%s\n' "$p"
  else
    printf '%s\n' "$REPO_ROOT/${p#./}"
  fi
}

# 与 backend CodeQlBundleResolver 候选顺序对齐（third-party 下首个存在的文件）
detect_third_party_bundle() {
  local tp="$REPO_ROOT/third-party"
  local candidates=()
  case "$(uname -s 2>/dev/null)" in
    Darwin*)
      candidates=("codeql-osx64.zip" "codeql-cli.zip")
      ;;
    Linux*)
      case "$(uname -m 2>/dev/null)" in
        aarch64|arm64)
          candidates=("codeql-linux-arm64.zip" "codeql-linux64.zip" "codeql-cli.zip")
          ;;
        *)
          candidates=("codeql-linux64.zip" "codeql-cli.zip")
          ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      candidates=("codeql-win64.zip" "codeql-cli.zip")
      ;;
    *)
      candidates=("codeql-cli.zip")
      ;;
  esac
  local c
  for c in "${candidates[@]}"; do
    if [[ -f "$tp/$c" ]]; then
      printf '%s\n' "$tp/$c"
      return 0
    fi
  done
  printf '%s\n' "$tp/codeql-cli.zip"
}

if [[ -n "${CODEQL_ZIP:-}" ]]; then
  CODEQL_ZIP="$(resolve_zip_path "$CODEQL_ZIP")"
elif [[ -n "${CODEQL_INSTALL_ZIP:-}" ]]; then
  CODEQL_ZIP="$(resolve_zip_path "$CODEQL_INSTALL_ZIP")"
else
  CODEQL_ZIP="$(detect_third_party_bundle)"
fi

if [[ ! -f "$CODEQL_ZIP" ]]; then
  echo "ERROR: ZIP file not found: $CODEQL_ZIP" >&2
  echo "Hint: place the official CLI zip at third-party/codeql-cli.zip, or set CODEQL_ZIP / CODEQL_INSTALL_ZIP." >&2
  exit 1
fi

echo "Using ZIP: $CODEQL_ZIP"

TARGET_DIR="${TARGET_DIR:-$REPO_ROOT/tools/codeql}"
TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/codeql-install.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

echo "Extracting to temporary directory: $WORK"
if command -v unzip >/dev/null 2>&1; then
  unzip -q "$CODEQL_ZIP" -d "$WORK"
else
  echo "ERROR: unzip not found. Install unzip or use macOS with unzip in PATH." >&2
  exit 1
fi

# 官方包解压后顶层为 codeql/，内含可执行文件 codeql
if [[ ! -d "$WORK/codeql" ]]; then
  echo "ERROR: Unexpected ZIP layout: expected top-level directory 'codeql/' after unzip." >&2
  ls -la "$WORK" >&2 || true
  exit 1
fi

if [[ ! -f "$WORK/codeql/codeql" ]]; then
  echo "ERROR: codeql binary not found at codeql/codeql inside archive." >&2
  exit 1
fi

echo "Installing to: $TARGET_DIR"
rm -rf "$TARGET_DIR"
mkdir -p "$(dirname "$TARGET_DIR")"
mv "$WORK/codeql" "$TARGET_DIR"
# 取消 trap 对 WORK 的删除，避免 mv 后误删目标（moved 目录已不在 WORK）
trap - EXIT
rm -rf "$WORK"

chmod +x "$TARGET_DIR/codeql" || true
# 部分平台 bundle 内还有其他可执行文件
find "$TARGET_DIR" -type f -name "codeql" -exec chmod +x {} \; 2>/dev/null || true

echo "Verifying installation..."
"$TARGET_DIR/codeql" version
echo "OK: CodeQL CLI installed at $TARGET_DIR/codeql"
