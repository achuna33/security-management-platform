---
name: github-todo-collaboration
description: Establish and maintain a conflict-resistant GitHub collaboration workflow centered on a repository TODO.md task ledger. Use when setting up team Git conventions, creating or updating TODO.md, preparing feature branches or pull requests, recording commit progress, resolving task status, or organizing completed and blocked work.
---

# GitHub Todo Collaboration

## Overview

Use a protected `main` branch, one short-lived branch per task, and a Pull Request for every change. Keep the repository's `TODO.md` as the shared source of truth for ownership, status, acceptance criteria, verification results, and commit history.

## Workflow

### 1. Inspect Before Editing

1. Identify the repository root, remotes, current branch, upstream branch, and working-tree status.
2. Read an existing `TODO.md`, `CONTRIBUTING.md`, and relevant project README files before proposing conventions.
3. Preserve all user changes. Never reset, checkout, clean, or overwrite unrelated uncommitted files.
4. Check for credentials or private deployment details in tracked documentation before recommending publication.

### 2. Create or Normalize TODO.md

Create `TODO.md` at the repository root unless the repository already has an established task ledger location. Keep it concise and task-oriented. Use this structure:

```markdown
# 项目待办清单

## 使用规则
1. 开始任务前认领任务并填写负责人、分支和验收标准。
2. 每项任务使用唯一编号，例如 `TODO-001`。
3. 每次提交前更新状态、完成内容、验证结果和下一步。**待办完成即更新台账（强制）**：验收通过后必须在同一次提交中回写 `TODO.md`；只合代码不回写视为未完成。
4. 代码、测试和文档达到验收标准后再标记完成。

## 进行中
## 待办
## 已完成
## 提交记录
```

Use the status markers `[ ]`待办, `[~]`进行中, `[x]`已完成, and `[!]`阻塞. Each task should include an ID, owner, branch, goal, affected area, acceptance criteria, latest progress, and next step. Keep completed items with their final commit or PR identifier.

### 3. Start a Task

Before creating a branch, update `main` from its remote using fast-forward-only pulls:

```bash
git fetch origin --prune
git switch main
git pull --ff-only origin main
git switch -c feature/<task-name>
```

If the working tree contains uncommitted changes, inspect and preserve them first. Put related changes on a task branch or use a clearly named WIP stash; do not create a branch from an accidentally modified main without recording what is being preserved.

### 4. Maintain the Task During Development

Keep one task per branch and avoid unrelated formatting or file moves. Update only the task section you own to reduce TODO conflicts. Use focused commits with one task ID where practical:

```text
feat: 增加漏洞导出接口（TODO-012）
fix: 修复扫描任务制品串用（TODO-013）
test: 增加 Dify 同步异常测试（TODO-014）
docs: 更新部署说明（TODO-015）
```

Before each commit, update `TODO.md` with the current status and append a row to `提交记录`:

```markdown
| 日期 | 提交号 | 任务编号 | 本次完成内容 | 验证结果 | 下一步 |
| ---- | ------ | -------- | ------------ | -------- | ------ |
| YYYY-MM-DD | 待提交 | TODO-012 | 简述修改 | 命令及结果 | 后续工作 |
```

Do not mark a task `[x]` merely because its code is committed. Record tests, docs, migration status, and known limitations first. Mark `[!]` when progress is blocked and state the exact external dependency or decision needed. Shipping code without updating `TODO.md` means the task is not done.

### 5. Synchronize and Open a PR

Before opening or updating a PR:

```bash
git fetch origin
git rebase origin/main
git diff --check
# run project-specific tests and builds
git push -u origin feature/<task-name>
```

Resolve rebase conflicts by understanding both sides, then `git add` the resolved files and run `git rebase --continue`. Use `git rebase --abort` when the operation cannot be safely completed. After a rebase, push only with `git push --force-with-lease`; never force-push `main`.

Require a PR into `main`. Recommend branch protection with no direct pushes, required review, required CI, resolved conversations, disabled force-push, and automatic deletion of merged branches. Prefer squash merge when the team wants one logical commit per task.

### 6. Close the Task

After the PR is merged, update `TODO.md` in a follow-up commit or the merge PR as appropriate:

1. Move the task to `已完成` and set it to `[x]`.
2. Record the final commit SHA and PR number.
3. Preserve the acceptance result and any follow-up task.
4. Remove stale branches locally and remotely only after confirming they are merged.

## Guardrails

- Never commit `.env`, API keys, database passwords, Dify keys, License private keys, logs, uploads, databases, build output, or offline packages.
- Replace real server addresses and default credentials in public documentation with placeholders; rotate credentials that were exposed.
- Do not use `git reset --hard`, `git checkout --`, or broad cleanup commands to resolve collaboration problems unless the user explicitly requests it.
- Do not claim a task is complete without running the repository's relevant checks.
- Keep long design documents under the repository's documentation directory and link them from `TODO.md`; do not turn the task ledger into a design dump.
