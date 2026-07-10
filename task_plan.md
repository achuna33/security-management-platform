# Task Plan: 单漏洞审计结果未同步

## Goal
单漏洞 AI 审计完成后，列表/抽屉能可靠展示落库后的结论与建议状态。

## Current Phase
Phase 3

## Phases
### Phase 1: Discovery
- [x] 核对 onSaved / load 链路
- [x] 确认未落库 vs 未刷新：两者都有
- **Status:** complete

### Phase 2: Fix
- [x] 有原文必落库；落库失败记 failed
- [x] SSE 回传结论；完成后按 ID 回读
- **Status:** complete

### Phase 3: Deliver
- [x] compile
- **Status:** complete

## Decisions Made
| Decision | Rationale |
|----------|-----------|
| persistAuditAnswer 统一落库 | 避免「ok 但未保存」 |
| 完成后 refreshDefectById | 比全量 load 更准、更快 |
| 成功判定用 processed>0 | 避免 total>0 误报成功 |
