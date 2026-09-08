# ai-audit-v1 — 智能审计服务对外契约（微服务改造 M2 第一步，契约先行）

> 状态：骨架（依据现有 Java 实现逆向固化；Go 版实现按此对拍，字段漂移在 CI 拦截）
> 来源：总体设计方案 §7 M2「ai 域 REST/SSE/事件契约固化(contracts/ai-audit-v1)，Java 实现先对拍通过」
> 原则：**前端与 Dify 零改动**——路径、SSE 事件格式、回调机制与现状完全一致。

## 1. REST/SSE API 面（现有实现：`/api/ai-audit/**`）

| 方法 | 路径 | 类型 | 说明 |
|---|---|---|---|
| GET | `/api/ai-audit/hit-defects` | SSE | 批量审计进度流（事件名/字段见 §2） |
| POST | `/api/ai-audit/hit-defects/jobs` | JSON | 创建异步审计任务 → jobId |
| GET | `/api/ai-audit/hit-defects/jobs/{id}` | JSON | 任务状态查询 |
| POST | `/api/ai-audit/hit-defects/jobs/{id}/cancel` | JSON | 取消任务 |
| GET | `/api/ai-audit/workflow/readiness` | JSON | Dify 工作流就绪检查（hasApiKey/hasAuditModel/hasDataset/dslFlavor） |
| POST | `/api/ai-audit/workflow/ensure` | JSON | 确保/重建工作流并回写 API Key |
| GET | `/api/ai-audit/stream-chat` | SSE | 会话式审计聊天（流式） |
| POST | `/api/ai-audit/chat` | JSON | 会话消息（非流式） |
| POST | `/api/ai-audit/supplement-methods` | JSON | **Dify HTTP 节点补码回调**（Security permitAll + 短 TTL audit_token） |
| POST | `/api/ai-audit/test-dify` | JSON | Dify 连通性测试 |

鉴权：JWT（supplement-methods 除外，见其请求体 audit_token 机制）。

## 2. SSE 事件约定（stream-chat / hit-defects）

| event | 载荷要点 |
|---|---|
| `answer` | 增量文本片段（text_chunk / workflow_finished.outputs / 多路径 answer 归一） |
| `thinking` | agent_thought 推理片段 |
| `progress` | 工作流节点进度行（`▸ 节点 …` / `✓ 节点` 归一格式） |
| `done` | 终态汇总（16 字段审计结论 JSON 或会话摘要） |
| `error` | 人性化错误文案（no provider / invalid_api_key / 余额不足 / 限流 429 / 瞬态流错误；不绑定单一供应商） |

错误文案与供应商解耦约定沿用 TODO-009（51e557e）。

## 3. 事件契约（消费/生产，见 ../events/）

- 消费：`evt.candidates.ready`（taskId/candidateIds/confidenceScores/aiAuditEligible）
- 生产：`evt.audit.completed`（findingId/isVulnerable/verdict/auditRef/confidence）

## 4. 编排灰度开关

`ai.audit.orchestrator = JAVA | GO`（按项目，默认 JAVA；与既有 DIFY|SKILL 模式正交）。
切换只影响编排进程归属，本契约面不变。

## 5. 待补（Go 实现前须固化为 JSON Schema + fixtures）

- [ ] hit-defects job 状态对象 schema（jobs/{id} 响应）
- [ ] readiness 响应 schema
- [ ] supplement-methods 请求/响应 schema（含 audit_token 字段约束）
- [ ] SSE 事件 fixtures（answer/thinking/progress/done/error 各至少 1 条 golden）
