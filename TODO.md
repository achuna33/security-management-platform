# 项目待办清单

## 使用规则
1. 开始任务前认领任务并填写负责人、分支和验收标准。
2. 每项任务使用唯一编号，例如 `TODO-001`。
3. 每次提交前更新状态、完成内容、验证结果和下一步。
4. 代码、测试和文档达到验收标准后再标记完成。

## 进行中

- [~] **TODO-001** 将本地 AI 技能引擎改动合并到 GitHub `main`
  - 负责人: 1
  - 分支: `feature/ai-skill-engine-glm`
  - 目标: 把本地 Pi Agent / 技能引擎扫描进度与模型报错展示合入 `achuna33/security-management-platform`
  - 影响范围: AICodeaudit 后端扫描流水线、前端代码审计页、AI 日志、技能目录
  - 验收标准:
    - 不提交 `.env`、License、Dify volumes
    - 功能分支已推送到 origin
    - 对 `main` 开出 Pull Request
    - 报错文案不绑定单一供应商（GLM 仅为当前基础模型）
  - 最新进度: 已推送 origin/feature/ai-skill-engine-glm（51e557e）
  - 下一步: 开 PR 合入 main

## 待办

- [ ] **TODO-002** 智谱 GLM 余额恢复后复测完整 AI 技能审计
  - 负责人: 未认领
  - 目标: 充值后跑通 Pi Agent 全流程，确认进度条与发现落库
  - 验收标准: 扫描可完成且 AI 日志有成功轮次

## 已完成

## 提交记录

| 日期 | 提交号 | 任务编号 | 本次完成内容 | 验证结果 | 下一步 |
| ---- | ------ | -------- | ------------ | -------- | ------ |
| 2026-09-08 | 3bde19f | TODO-001 | 导入本地 AI 技能引擎、扫描进度与模型报错展示 | 已推送 feature 分支；未提交 .env / License / Dify volumes | 开 PR 合入 main |
| 2026-09-08 | 51e557e | TODO-001 | 报错文案改为技能引擎通用，不绑定 GLM | 已推送同分支 | 开 PR 合入 main |
