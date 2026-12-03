#!/bin/sh
# 生成 GitHub Release 发布说明：资产清单（后端程序 / 引擎程序）+ CHANGELOG 对应小节。
#
# 用法：sh scripts/render-release-notes.sh <版本>   # 如 2026.11 / 2026.11-rc.1
# 输出到 stdout；release.yml 以 body_path 传给 action-gh-release。
# CHANGELOG 取「## v<年.月>」小节（补丁号、-rc.N 归入同月小节）。
set -eu

VERSION="${1:-}"
if [ -z "$VERSION" ]; then
  echo "用法: sh scripts/render-release-notes.sh <版本>" >&2
  exit 2
fi
VERSION="${VERSION#v}"
YM="$(printf '%s\n' "$VERSION" | sed -nE 's/^([0-9]{4}\.[0-9]{2}).*/\1/p')"
[ -n "$YM" ] || { echo "无法解析版本年月: $VERSION" >&2; exit 2; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ROOT_DIR/.." && pwd)"
CHANGELOG="$REPO_ROOT/CHANGELOG.md"
REPO="${GITHUB_REPOSITORY:-achuna33/security-management-platform}"
SHA="${GITHUB_SHA:-}"
[ -n "$SHA" ] || SHA="$(git -C "$ROOT_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"
PLATFORM="${IMAGE_PLATFORM:-linux-amd64}"

changelog_section() {
  [ -f "$CHANGELOG" ] || return 1
  awk -v h="## v${YM}" '
    index($0, h) == 1 { f = 1; next }
    f && /^## / { exit }
    f { print }
  ' "$CHANGELOG"
}

cat <<EOF
## AICodeaudit v${VERSION}

本次发布分两类交付物，**同一个版本号配套使用**（引擎安装时会校验与后端版本一致）。

### 后端程序

| 文件 | 说明 |
|------|------|
| \`aicodeaudit-docker-${VERSION}.tar.gz\` | Docker 后端安装包（安装脚本 + compose + 文档） |
| \`aicodeaudit-backend-images-${VERSION}-${PLATFORM}.tar.gz\` | 后端镜像包：backend、frontend、security-agent-verifier、漏洞运营、MySQL、Neo4j、MinIO、Redis |
| \`aicodeaudit-native-${VERSION}.tar.gz\` | 非 Docker 安装包（JAR + 前端静态资源） |
| \`aicodeaudit-backend-${VERSION}.jar\` | 单独后端 JAR（仅升级后端） |

### 引擎程序

| 文件 | 说明 |
|------|------|
| \`aicodeaudit-engines-docker-${VERSION}.tar.gz\` | Docker 引擎安装包（安装脚本 + 说明） |
| \`aicodeaudit-engines-images-${VERSION}-${PLATFORM}.tar.gz\` | 引擎镜像包：Java、Go、AI 技能、PHP、Node、C#、Python、C++ 八个 worker |
| \`aicodeaudit-engines-dist-${VERSION}.tar.gz\` | engine-dist 分发包（供产品内「引擎安装命令」使用） |

### 快速开始（Docker）

\`\`\`bash
sha256sum -c SHA256SUMS
tar xzf aicodeaudit-docker-${VERSION}.tar.gz
cd aicodeaudit-docker-${VERSION}
chmod +x 一键启动.sh install.sh start.sh stop.sh status.sh
./install.sh --images ../aicodeaudit-backend-images-${VERSION}-${PLATFORM}.tar.gz
# 需要扫描引擎时（同版本）：
tar xzf aicodeaudit-engines-docker-${VERSION}.tar.gz && cd aicodeaudit-engines-docker-${VERSION}
./install.sh --images ../aicodeaudit-engines-images-${VERSION}-${PLATFORM}.tar.gz
\`\`\`

前置：Docker 20.10+、Docker Compose >= 2.24.0（镜像版使用 \`!reset\` / \`!override\`）。安装过程只 \`docker load\`，不访问外网。
非 Docker 安装见包内 \`INSTALL.md\`。

Commit: \`${SHA}\`

### 更新内容
EOF

if body="$(changelog_section)" && [ -n "$(printf '%s' "$body" | tr -d '[:space:]')" ]; then
  printf '%s\n' "$body"
else
  echo
  echo "_CHANGELOG.md 中未找到 \`## v${YM}\` 小节，请补充后重新生成。_"
fi
