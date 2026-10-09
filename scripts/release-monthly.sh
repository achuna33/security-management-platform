#!/usr/bin/env bash
# 月度版本发布脚本（规范见 CONTRIBUTING.md「月度版本迭代」）
#
# 用法：
#   scripts/release-monthly.sh            # 发布当前月版本 vYYYY.MM（tag+推送），并开启下月开发基线
#   scripts/release-monthly.sh --bump-only # 只开启下月开发基线，不发布（月初补开新版用）
#   scripts/release-monthly.sh --dry-run  # 只打印将执行的动作，不改动
#
# 版本模型：日历版本 vYYYY.MM（月内补丁 vYYYY.MM.N）；
# Maven 基线 YYYY.MM-SNAPSHOT，前端 YYYY.MM.0；
# 载体为月度集成分支 monthly/YYYY.MM——月末在其顶端打 tag 定稿，并滚动创建下月分支。
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

DRY_RUN=0
BUMP_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --bump-only) BUMP_ONLY=1 ;;
    *) echo "未知参数：$arg（支持 --dry-run / --bump-only）" >&2; exit 2 ;;
  esac
done

run() {
  if [ "$DRY_RUN" = "1" ]; then echo "[dry-run] $*"; else "$@"; fi
}

# ── 前置检查 ──────────────────────────────────────────────────────────────
if [ -n "$(git status --porcelain)" ]; then
  echo "✗ 工作区有未提交改动，请先提交或暂存后再发布" >&2
  git status --porcelain | head -5 >&2
  exit 1
fi

BRANCH=$(git branch --show-current)
PUSH_REMOTE="${PUSH_REMOTE:-origin}"
# 允许用环境变量覆盖推送目标（如走 ssh.github.com:443 备用通道的完整 URL）
PUSH_BRANCH_TARGET="$BRANCH"

# ── 当前版本与目标版本 ────────────────────────────────────────────────────
CUR_MAVEN=$(grep -m1 -oE '<version>[0-9]{4}\.[0-9]{2}-SNAPSHOT' AICodeaudit/pom.xml | sed 's/<version>//')
if [ -z "$CUR_MAVEN" ]; then
  echo "✗ 未能从 AICodeaudit/pom.xml 解析出 YYYY.MM-SNAPSHOT 版本号" >&2
  exit 1
fi
CUR_MONTH=${CUR_MAVEN%-SNAPSHOT}          # 如 2026.10
Y=${CUR_MONTH%.*}; M=${CUR_MONTH#*.}

# 下月（跨年：12 → 次年 1）
if [ "$M" = "12" ]; then NY=$((Y + 1)); NM=1; else NY=$Y; NM=$((M + 1)); fi
NEXT_MONTH=$(printf '%d.%02d' "$NY" "$NM")
NEXT_MAVEN="${NEXT_MONTH}-SNAPSHOT"
NEXT_FRONTEND="${NEXT_MONTH}.0"

echo "当前基线：${CUR_MAVEN}（前端 ${CUR_MONTH}.0）"
echo "本次发布：v${CUR_MONTH}（--bump-only 时跳过）；下月基线：$NEXT_MAVEN"

TODAY=$(date +%F)

# ── 动作一：发布当月版本 ──────────────────────────────────────────────────
if [ "$BUMP_ONLY" = "0" ]; then
  if ! grep -q "^## v${CUR_MONTH}" CHANGELOG.md 2>/dev/null; then
    echo "✗ CHANGELOG.md 缺少「## v${CUR_MONTH}」小节，请先编写当月更新内容" >&2
    exit 1
  fi
  # 「（进行中）」标记定稿为发布日期
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] sed -i '' \"s|## v${CUR_MONTH}（首个月度版本，进行中）|## v${CUR_MONTH}（${TODAY} 发布）|; s|## v${CUR_MONTH}（进行中）|## v${CUR_MONTH}（${TODAY} 发布）|\" CHANGELOG.md"
  else
    sed -i '' \
      "s|## v${CUR_MONTH}（首个月度版本，进行中）|## v${CUR_MONTH}（首个月度版本，${TODAY} 发布）|; s|## v${CUR_MONTH}（进行中）|## v${CUR_MONTH}（${TODAY} 发布）|" \
      CHANGELOG.md
  fi
  run git add CHANGELOG.md
  run git commit -m "chore(release): 月度版本 v${CUR_MONTH} 定稿（CHANGELOG）"
  run git tag "v${CUR_MONTH}"
  echo "→ 推送 tag v${CUR_MONTH} 至 ${PUSH_REMOTE}"
  run git push "$PUSH_REMOTE" "v${CUR_MONTH}"
  echo "✓ v${CUR_MONTH} 已发布（tag）。GitHub Release 可基于该 tag 创建，发布说明直接引用 CHANGELOG 对应小节。"
fi

# ── 动作二：开启下月开发基线 ──────────────────────────────────────────────
# 1) 版本号全仓替换（精确匹配完整旧版本串，不触碰依赖版本号）
FILES_WITH_VERSION=(
  AICodeaudit/pom.xml
  AICodeaudit/backend-common/pom.xml
  AICodeaudit/backend-scan-orch/pom.xml
  AICodeaudit/backend-scan-orch-app/pom.xml
  AICodeaudit/backend/pom.xml
  AICodeaudit/Dockerfile.local-test
  AICodeaudit/scripts/remote-redeploy.sh
)
for f in "${FILES_WITH_VERSION[@]}"; do
  [ -f "$f" ] || continue
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] sed -i '' 's|${CUR_MAVEN}|${NEXT_MAVEN}|g' $f"
  else
    sed -i '' "s|${CUR_MAVEN}|${NEXT_MAVEN}|g" "$f"
    git add "$f"
  fi
done
if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] sed -i '' 's|\"version\": \"${CUR_MONTH}.0\"|\"version\": \"${NEXT_FRONTEND}\"|' AICodeaudit/frontend/package.json"
else
  sed -i '' "s|\"version\": \"${CUR_MONTH}.0\"|\"version\": \"${NEXT_FRONTEND}\"|" AICodeaudit/frontend/package.json
  git add AICodeaudit/frontend/package.json
fi

# 2) CHANGELOG 插入下月骨架
if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] 在 CHANGELOG.md 头部插入「## v${NEXT_MONTH}（进行中）」骨架"
else
  python3 - "$NEXT_MONTH" <<'PY'
import sys
month = sys.argv[1]
text = open('CHANGELOG.md').read()
marker = '\n## v'
idx = text.index(marker) + 1
skeleton = (
    f"## v{month}（进行中）\n\n"
    "### 待整理\n\n"
    "- （月末发布前整理为本月用户可感知的变化）\n\n"
)
open('CHANGELOG.md', 'w').write(text[:idx] + skeleton + text[idx:])
PY
  git add CHANGELOG.md
fi

run git commit -m "chore(release): 开启 ${NEXT_MONTH} 开发基线（版本号 ${NEXT_MAVEN} / 前端 ${NEXT_FRONTEND}）"

# 3) 月度分支滚动（TODO-104）：当月分支定稿推送 → 创建并切换下月分支
if printf '%s' "$BRANCH" | grep -qE '^monthly/[0-9]{4}\.[0-9]{2}$'; then
  echo "→ 推送 ${BRANCH}（定稿）至 ${PUSH_REMOTE}"
  run git push "$PUSH_REMOTE" "$BRANCH"
  echo "→ 滚动创建下月分支 monthly/${NEXT_MONTH} 并切换"
  run git branch "monthly/${NEXT_MONTH}"
  run git switch "monthly/${NEXT_MONTH}"
  run git push "$PUSH_REMOTE" "monthly/${NEXT_MONTH}"
else
  echo "⚠ 当前分支 '$BRANCH' 不是月度分支，跳过滚动建支" >&2
  echo "  请手动：git switch -c monthly/${NEXT_MONTH} && git push ${PUSH_REMOTE} monthly/${NEXT_MONTH}" >&2
  echo "→ 推送分支 $PUSH_BRANCH_TARGET 至 ${PUSH_REMOTE}"
  run git push "$PUSH_REMOTE" "$PUSH_BRANCH_TARGET"
fi

echo "✓ 完成：v${CUR_MONTH} 发布 + ${NEXT_MAVEN} 基线就绪（monthly/${NEXT_MONTH}）"
echo "  提示：月内补丁版（v${CUR_MONTH}.N）可手动 git tag v${CUR_MONTH}.N && git push $PUSH_REMOTE v${CUR_MONTH}.N"
