#!/usr/bin/env bash
# 月度版本发布脚本（规范见 CONTRIBUTING.md「月度版本迭代」）
#
# 用法：
#   scripts/release-monthly.sh                  # 发布当前月版本 vYYYY.MM（tag+推送），并开启下月开发基线
#   scripts/release-monthly.sh --bump-only      # 只开启下月开发基线，不发布（月初补开新版用）
#   scripts/release-monthly.sh --dry-run        # 只打印将执行的动作，不改动
#   scripts/release-monthly.sh --skip-ci-check  # 跳过「HEAD 的 CI 必须已通过」门禁（应急用）
#
# 版本模型：日历版本 vYYYY.MM（月内补丁 vYYYY.MM.N）；
# Maven 基线 YYYY.MM-SNAPSHOT，前端 YYYY.MM.0；
# 载体为月度集成分支 monthly/YYYY.MM——月末在其顶端打 tag 定稿，并滚动创建下月分支。
#
# 推送 tag 会触发 .github/workflows/release.yml：构建「后端程序 + 引擎程序」安装包并创建
# GitHub Release（标签含 -rc 时落草稿）。tag 一旦推送即触发对外发布，因此打 tag 前校验
# HEAD 已推送且 CI 已通过。
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

DRY_RUN=0
BUMP_ONLY=0
SKIP_CI_CHECK=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --bump-only) BUMP_ONLY=1 ;;
    --skip-ci-check) SKIP_CI_CHECK=1 ;;
    *) echo "未知参数：${arg}（支持 --dry-run / --bump-only / --skip-ci-check）" >&2; exit 2 ;;
  esac
done

run() {
  if [ "$DRY_RUN" = "1" ]; then echo "[dry-run] $*"; else "$@"; fi
}

die() { echo "✗ $*" >&2; exit 1; }
warn() { echo "⚠ $*" >&2; }

# BSD sed（macOS）与 GNU sed 的原地写法不同
sed_inplace() {
  expr="$1"
  file="$2"
  if sed --version >/dev/null 2>&1; then
    sed -i "$expr" "$file"
  else
    sed -i '' "$expr" "$file"
  fi
}

# ── 前置检查 ──────────────────────────────────────────────────────────────
if [ -n "$(git status --porcelain)" ]; then
  echo "✗ 工作区有未提交改动，请先提交或暂存后再发布" >&2
  git status --porcelain | head -5 >&2
  exit 1
fi

BRANCH=$(git branch --show-current)
[ -n "$BRANCH" ] || die "当前处于 detached HEAD，无法发布；请先切到月度分支"
PUSH_REMOTE="${PUSH_REMOTE:-origin}"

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
NEXT_BRANCH="monthly/${NEXT_MONTH}"

# 分支月份：monthly/YYYY.MM 才有；其他分支（try/、任务分支）为空
BRANCH_MONTH=""
if printf '%s' "$BRANCH" | grep -qE '^monthly/[0-9]{4}\.[0-9]{2}$'; then
  BRANCH_MONTH="${BRANCH#monthly/}"
fi

# 分支月份须与基线月份一致。唯一例外：月初已切到下月分支、基线还没升位，用 --bump-only 就地补开。
ALREADY_ON_NEXT_BRANCH=0
if [ -n "$BRANCH_MONTH" ] && [ "$BRANCH_MONTH" != "$CUR_MONTH" ]; then
  if [ "$BUMP_ONLY" = "1" ] && [ "$BRANCH_MONTH" = "$NEXT_MONTH" ]; then
    ALREADY_ON_NEXT_BRANCH=1
    echo "当前已在下月分支 ${BRANCH}：就地开启 ${NEXT_MAVEN} 基线，不再滚动建支"
  else
    die "分支 ${BRANCH} 与基线 ${CUR_MAVEN} 月份不一致：发布须在基线所在月的分支上执行；月初补开基线请用 --bump-only"
  fi
fi

echo "当前基线：${CUR_MAVEN}（前端 ${CUR_MONTH}.0）"
echo "本次发布：v${CUR_MONTH}（--bump-only 时跳过）；下月基线：$NEXT_MAVEN"

TODAY=$(date +%F)

# 版本号全仓替换清单（精确匹配完整旧版本串，不触碰依赖版本号）。
# jar 名硬编码的文件都要列入；漏列时脚本会被下方的残留守卫拦下。
FILES_WITH_VERSION=(
  AICodeaudit/pom.xml
  AICodeaudit/backend-common/pom.xml
  AICodeaudit/backend-scan-orch/pom.xml
  AICodeaudit/backend-scan-orch-app/pom.xml
  AICodeaudit/backend/pom.xml
  AICodeaudit/Dockerfile.local-test
  AICodeaudit/backend/Dockerfile.verify
  AICodeaudit/docker-compose.chain-evidence.yml
  AICodeaudit/docker-compose.workers-dev.yml
  AICodeaudit/scripts/remote-redeploy.sh
  AICodeaudit/scripts/deploy-backend-jar.sh
)

# 残留守卫：非文档文件里不允许还有旧基线（新增的硬编码 jar 名漏列在这里会被拦下）。
# 放在打 tag 之前执行——升位失败不应发生在 tag 已经推出去之后。
leftover="$(git grep -l -I -F "$CUR_MAVEN" -- . ':!*.md' 2>/dev/null \
  | grep -vxF -f <(printf '%s\n' "${FILES_WITH_VERSION[@]}") || true)"
if [ -n "$leftover" ]; then
  die "以下文件仍含旧基线 ${CUR_MAVEN}，请加入脚本的 FILES_WITH_VERSION 后重试：
$leftover"
fi

# ── 动作一：发布当月版本 ──────────────────────────────────────────────────
if [ "$BUMP_ONLY" = "0" ]; then
  if ! grep -q "^## v${CUR_MONTH}" CHANGELOG.md 2>/dev/null; then
    echo "✗ CHANGELOG.md 缺少「## v${CUR_MONTH}」小节，请先编写当月更新内容" >&2
    exit 1
  fi
  if git rev-parse -q --verify "refs/tags/v${CUR_MONTH}" >/dev/null; then
    die "tag v${CUR_MONTH} 已存在；月内补丁请手动打 v${CUR_MONTH}.N（见脚本末尾提示）"
  fi

  # CI 门禁：tag 推送即触发对外发布，HEAD 必须已推送且 CI 通过
  HEAD_SHA=$(git rev-parse HEAD)
  if [ "$SKIP_CI_CHECK" = "1" ]; then
    warn "已跳过 CI 门禁（--skip-ci-check）：请自行确认 HEAD 的 CI 结果"
  else
    command -v gh >/dev/null 2>&1 || die "未找到 gh CLI，无法校验 CI；确认无误后可用 --skip-ci-check 跳过"
    remote_sha="$(git ls-remote "$PUSH_REMOTE" "refs/heads/${BRANCH}" 2>/dev/null | awk '{print $1}')"
    [ "$remote_sha" = "$HEAD_SHA" ] || die "HEAD 尚未推送到 ${PUSH_REMOTE}/${BRANCH}（远端为 ${remote_sha:-空}），CI 无法覆盖；请先 git push"
    ci_ok="$(gh run list --workflow CI --commit "$HEAD_SHA" --json conclusion \
      --jq 'map(select(.conclusion == "success")) | length' 2>/dev/null || echo 0)"
    if [ "${ci_ok:-0}" -eq 0 ]; then
      if [ "$DRY_RUN" = "1" ]; then
        warn "HEAD 的 CI 未通过或尚未完成（正式执行时将中止）；查看: gh run list --commit ${HEAD_SHA}"
      else
        die "HEAD 的 CI 未通过或尚未完成，不发布。查看: gh run list --commit ${HEAD_SHA}；修复后重试，或确认风险后 --skip-ci-check"
      fi
    else
      echo "CI 门禁通过（${HEAD_SHA:0:8}）"
    fi
  fi

  # 「（进行中）」标记定稿为发布日期
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] 定稿 CHANGELOG「## v${CUR_MONTH}」小节标题"
  else
    sed_inplace \
      "s|## v${CUR_MONTH}（首个月度版本，进行中）|## v${CUR_MONTH}（首个月度版本，${TODAY} 发布）|; s|## v${CUR_MONTH}（进行中）|## v${CUR_MONTH}（${TODAY} 发布）|" \
      CHANGELOG.md
  fi
  run git add CHANGELOG.md
  run git commit -m "chore(release): 月度版本 v${CUR_MONTH} 定稿（CHANGELOG）"
  run git tag "v${CUR_MONTH}"
  echo "→ 推送 tag v${CUR_MONTH} 至 ${PUSH_REMOTE}（触发 release.yml）"
  run git push "$PUSH_REMOTE" "v${CUR_MONTH}"
  echo "✓ v${CUR_MONTH} 已发布（tag）。release.yml 将构建后端程序与引擎程序安装包并创建 GitHub Release。"
fi

# ── 动作二：开启下月开发基线 ──────────────────────────────────────────────
# 1) 版本号全仓替换
for f in "${FILES_WITH_VERSION[@]}"; do
  [ -f "$f" ] || continue
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] sed -i 's|${CUR_MAVEN}|${NEXT_MAVEN}|g' $f"
  else
    sed_inplace "s|${CUR_MAVEN}|${NEXT_MAVEN}|g" "$f"
    git add "$f"
  fi
done
if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] sed -i 's|\"version\": \"${CUR_MONTH}.0\"|\"version\": \"${NEXT_FRONTEND}\"|' AICodeaudit/frontend/package.json"
else
  sed_inplace "s|\"version\": \"${CUR_MONTH}.0\"|\"version\": \"${NEXT_FRONTEND}\"|" AICodeaudit/frontend/package.json
  git add AICodeaudit/frontend/package.json
fi

# 2) CHANGELOG：插入下月骨架；若上月版本从未发布（无 tag）且已身处下月分支，
#    则把未发布的「进行中」小节直接改名为下月版本，避免内容与版本号错位
insert_changelog_skeleton() {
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
}
rename_unreleased_section() {
  python3 - "$CUR_MONTH" "$NEXT_MONTH" <<'PY'
import re, sys
cur, nxt = sys.argv[1], sys.argv[2]
text = open('CHANGELOG.md').read()
pattern = re.compile(r'^## v' + re.escape(cur) + r'（[^）]*进行中）', re.M)
new, n = pattern.subn('## v' + nxt + '（进行中）', text, count=1)
if n != 1:
    sys.exit('未找到「## v%s（…进行中）」小节标题' % cur)
open('CHANGELOG.md', 'w').write(new)
PY
}
if [ "$ALREADY_ON_NEXT_BRANCH" = "1" ] && ! git rev-parse -q --verify "refs/tags/v${CUR_MONTH}" >/dev/null; then
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] CHANGELOG：把未发布的「## v${CUR_MONTH}（…进行中）」改名为「## v${NEXT_MONTH}（进行中）」"
  else
    rename_unreleased_section
  fi
else
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] 在 CHANGELOG.md 头部插入「## v${NEXT_MONTH}（进行中）」骨架"
  else
    insert_changelog_skeleton
  fi
fi
run git add CHANGELOG.md

run git commit -m "chore(release): 开启 ${NEXT_MONTH} 开发基线（版本号 ${NEXT_MAVEN} / 前端 ${NEXT_FRONTEND}）"

# 3) 月度分支滚动（TODO-104）：当月分支定稿推送 → 切换到下月分支（已存在则直接切换）
if [ "$ALREADY_ON_NEXT_BRANCH" = "1" ]; then
  echo "→ 推送 ${BRANCH}（下月基线）至 ${PUSH_REMOTE}"
  run git push "$PUSH_REMOTE" "$BRANCH"
elif [ -n "$BRANCH_MONTH" ]; then
  echo "→ 推送 ${BRANCH}（定稿）至 ${PUSH_REMOTE}"
  run git push "$PUSH_REMOTE" "$BRANCH"
  if git show-ref --verify --quiet "refs/heads/${NEXT_BRANCH}"; then
    echo "→ 下月分支 ${NEXT_BRANCH} 已存在，直接切换"
  else
    echo "→ 滚动创建下月分支 ${NEXT_BRANCH} 并切换"
    run git branch "$NEXT_BRANCH"
  fi
  run git switch "$NEXT_BRANCH"
  run git push "$PUSH_REMOTE" "$NEXT_BRANCH"
else
  warn "当前分支 '$BRANCH' 不是月度分支，跳过滚动建支"
  warn "请手动：git switch -c ${NEXT_BRANCH} && git push ${PUSH_REMOTE} ${NEXT_BRANCH}"
  echo "→ 推送分支 $BRANCH 至 ${PUSH_REMOTE}"
  run git push "$PUSH_REMOTE" "$BRANCH"
fi

if [ "$BUMP_ONLY" = "1" ]; then
  echo "✓ 完成：${NEXT_MAVEN} 基线就绪（${BRANCH}；--bump-only 未发布，未打 tag）"
else
  echo "✓ 完成：v${CUR_MONTH} 发布 + ${NEXT_MAVEN} 基线就绪（${NEXT_BRANCH}）"
  echo "  提示：月内补丁版（v${CUR_MONTH}.N）可手动 git tag v${CUR_MONTH}.N && git push $PUSH_REMOTE v${CUR_MONTH}.N"
fi
echo "  提示：预演可用 -rc 标签，release.yml 会落为草稿 Release，不会对外发布"
