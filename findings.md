# Findings & Decisions

## Requirements
- 单个漏洞检查后没有同步检查结果

## Research Findings
- 后端曾在 cleanAnswer 为空时跳过落库仍返回 ok
- 前端 onComplete 用 total>0 误报成功
- 完成后只做全量 load，可能竞态；抽屉依赖 selectedDefect 本地态

## Fixes
- persistAuditAnswer：有原文必落库，回读结论后 onSaved
- 列表完成后 refreshDefectById
- SSE 增加 aiAuditConclusion 字段

## Resources
- HitDefectAuditOrchestrator.java
- ProjectVulnerabilityList.tsx
- useHitDefectsAudit.ts / SseHitDefectAuditProgressReporter.java
