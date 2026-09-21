#!/usr/bin/env bash
# 启用/停用项目级 Git hooks（CONTRIBUTING.md「本地强制约束」）
# 用法：scripts/setup-git-hooks.sh [--uninstall]
set -e
cd "$(git rev-parse --show-toplevel)"
HOOKS=.githooks

if [ "${1:-}" = "--uninstall" ]; then
  git config --unset core.hooksPath 2>/dev/null || true
  git config --unset commit.template 2>/dev/null || true
  echo "已停用项目 hooks（core.hooksPath / commit.template 已清除，文件保留在 $HOOKS/）"
  exit 0
fi

current=$(git config core.hooksPath 2>/dev/null || true)
if [ -n "$current" ] && [ "$current" != "$HOOKS" ]; then
  echo "注意：已存在 core.hooksPath=$current，将覆盖为 $HOOKS（--uninstall 可回退）" >&2
fi

git config core.hooksPath "$HOOKS"
git config commit.template .gitmessage
echo "已启用项目级约束："
echo "  commit-msg   提交信息 Conventional Commits 校验"
echo "  pre-push     分支命名规范校验"
echo "  pre-commit   敏感/超大新增文件拦截"
echo "  .gitmessage  git commit 编辑器模板已挂载"
echo "应急跳过校验：git commit --no-verify / git push --no-verify"
