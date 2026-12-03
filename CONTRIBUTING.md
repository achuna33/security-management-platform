# 开发规范

本仓库（安全综合管理平台）以根目录 `TODO.md` 为任务台账。

## 待办完成即更新台账（强制）

任务达到验收标准后，必须在同一次提交（或紧随其后的提交）中更新根目录 `TODO.md`：

1. 把状态改为 `[x]`（进行中 `[~]`、阻塞 `[!]` 同样当场改）。
2. 写明完成内容、验证命令与结果。
3. 在「提交记录」追加一行。
4. 未做完的部分写入「残留」，需要跟进的另立新编号，不要把已完成项长期留在「进行中」。

只合代码、不回写台账，视为该任务未完成。

认领、分支、提交说明等其余约定见 `TODO.md`「使用规则」。

## 分支命名

1. **唯一主干**：`main`。一切变更走 PR，PR base 一律 `main`；不直接 push、不 force-push（分支保护受套餐限制期间以纪律约束）。
2. **任务分支**：`<type>/<todo 编号>-<英文短横线 slug>`，type 与提交信息前缀一致（feat/fix/docs/chore/test/refactor），例如 `feat/todo-054-java-inspect-worker`、`fix/todo-055-task-list-oom`。slug 全小写英文、短横线分隔、不超过 5 个词，不用中文、下划线或空格。
3. **临时实验分支**：`try/<slug>`，不进台账、不入主干，用完即删。
4. **月度集成分支**：`monthly/YYYY.MM`（如 `monthly/2026.10`），当月迭代主线与推送载体，由月末发布脚本滚动创建下月分支；是唯一允许的长命分支与唯一允许含点号的分支形态（TODO-104 起，取代旧的里程碑 tag-only 口径）。
5. **禁止**：工具/人名前缀分支（如 `codex/`、人名拼音）；备份或快照类分支（改用 `archive/<名称>-<日期>` tag）；除 `monthly/` 外的里程碑/集成长命分支；直接在 `main` 上开发。
6. **合并与删除**：默认 squash merge（仓库已设 squash-only），合并后远端自动删分支（`delete_branch_on_merge` 已开启）；本地定期 `git fetch --prune`。
7. **生命周期**：任务分支存活以天计；超过一周未合的分支在台账标 `[!]` 并写明阻塞原因。月度分支存活以月计，月末 tag 定稿后由下月分支接续。

整改背景与执行记录见 `docs/分支命名整改方案-2026-09-21.md`（TODO-053）。

## 月度版本迭代

自 2026-10（TODO-103）起按**月度版本**迭代，版本号采用日历版本（CalVer）：

1. **版本号**：`vYYYY.MM`，如 `v2026.10`；月内补丁递增 `vYYYY.MM.N`。
2. **版本载体**：**月度集成分支 `monthly/YYYY.MM`** 滚动承载当月全部工作
   （TODO-104 起），月末在其顶端打 tag `vYYYY.MM` 并创建下月分支接续；
   GitHub Release 基于 tag 创建。短命任务分支照旧按任务开合。
3. **工程版本基线**：Maven `YYYY.MM-SNAPSHOT`（当前 `2026.11-SNAPSHOT`，
   涉及全部模块 pom、`AICodeaudit/Dockerfile.local-test`、
   `AICodeaudit/scripts/remote-redeploy.sh` 中的 jar 名）；前端
   `package.json` 为 `YYYY.MM.0`。随月度切换统一升位，禁止散点手改。
4. **发布操作**（月末执行，一条命令）：
   ```bash
   scripts/release-monthly.sh            # 定稿 CHANGELOG → 打 tag vYYYY.MM 并推送 → 升下月基线 → 推送
   scripts/release-monthly.sh --dry-run  # 预演
   scripts/release-monthly.sh --bump-only # 仅开启下月基线（月初补开新版用）
   ```
   脚本要求工作区干净；网络走备用通道时可 `PUSH_REMOTE=<完整 ssh URL>` 覆盖。
   打 tag 前校验 HEAD 已推送且 CI 已通过（`--skip-ci-check` 可跳过）。推送 tag 会触发
   `release.yml`：构建「后端程序」与「引擎程序」两组安装包并创建 GitHub Release，两组
   **同版本号配套**。首次验证或重大变更后先用预发布标签干跑（如 `v2026.11-rc.1`），
   工作流只生成草稿 Release，核对无误后再打正式标签。
   设计与流水线详见 `AICodeaudit/docs/github-releases-design.md`。
5. **CHANGELOG**：根目录 `CHANGELOG.md` 按版本倒序维护，条目写「用户可感知
   的变化」，开发细节留在 `TODO.md` 台账；当月小节平时随手补充，发布时由
   脚本把「（进行中）」定稿为发布日期。
6. **tag 推送不受 pre-push 分支名校验约束**（hook 对 `refs/tags/*` 直接放行），
   版本 tag 命名只需满足 `vYYYY.MM[.N]` 格式，由发布脚本统一生成。

## 本地强制约束（hooks）

规范不只是文档，仓库内置 `.githooks/` 在本地强制执行：

| Hook | 校验内容 |
| ---- | -------- |
| `commit-msg` | 提交表头必须符合 Conventional Commits（`<type>[(<scope>)]: <描述>`，type 小写、冒号后有空格）；git 自动生成的 Merge/Revert/fixup 消息豁免；功能性提交缺 `TODO-0xx` 编号时提醒 |
| `pre-push` | 推送分支名必须为 `main`、`<type>/todo-<编号>-<slug>` 或 `try/<slug>`；`feature/` 前缀与小写英文短横线之外的形式（codex/ 前缀、人名、中文、下划线等）直接拒绝 |
| `pre-commit` | 拦截新增的敏感文件（`.env`、`*.pem`、`*.key`、`id_rsa*`、`*.p12`、`secrets.*` 等）与提醒超 20MB 新增文件 |

启用（每个克隆执行一次）：

```bash
scripts/setup-git-hooks.sh            # 启用（设置 core.hooksPath 与 commit.template）
scripts/setup-git-hooks.sh --uninstall  # 停用
```

- `git commit` 编辑器会自动载入 `.gitmessage` 模板（类型、示例、台账回写提醒）。
- 应急跳过：`git commit --no-verify` / `git push --no-verify`（仅限紧急情况，事后补台账）。
- PR 规范由 `.github/PULL_REQUEST_TEMPLATE.md` 引导（标题格式、台账回写自查）。
- 服务端强制（PR 标题校验、分支保护）受当前 GitHub 免费版私有仓库限制未开启；本地 hooks 是当前主要执行层。
