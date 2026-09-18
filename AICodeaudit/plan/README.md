# 开发计划目录

本目录存放 AICodeaudit **分主题、可执行的开发计划**，与 `docs/` 下的流程说明、现状分析文档互补。

| 文档 | 说明 | 状态 |
|------|------|------|
| [CI 集成开发计划](ci-integration-plan.md) | DevSecOps 嵌入：触发、异步扫描、质量门禁、Webhook、PR 反馈 | 规划中 |

**模板**

| 文件 | 说明 |
|------|------|
| [templates/github-actions-sast.yml](templates/github-actions-sast.yml) | GitHub Actions 参考流水线（Phase 1，对应 CI-2） |

**相关文档（docs/）**

- [后续开发目标](../docs/development-goals.md) — 总览优先级（含 GOV-5 / GOV-6）
- [开发计划（能力差距）](../docs/development-plan.md) — P1 CI/CD 集成路线
- [代码审计全流程](../docs/code-audit-full-flow.md)

**维护约定**：功能落地后在对应计划文档中更新任务状态；大项完成后同步修订 `docs/development-goals.md`。
