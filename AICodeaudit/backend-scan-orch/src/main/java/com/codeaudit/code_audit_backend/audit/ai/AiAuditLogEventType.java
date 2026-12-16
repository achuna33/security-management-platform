package com.codeaudit.code_audit_backend.audit.ai;

/**
 * AI 审计日志事件类型与状态常量。
 */
public final class AiAuditLogEventType {

    private AiAuditLogEventType() {
    }

    public static final String BATCH_START = "BATCH_START";
    public static final String BATCH_COMPLETE = "BATCH_COMPLETE";
    public static final String BATCH_JOB_CREATED = "BATCH_JOB_CREATED";
    public static final String BATCH_JOB_CANCELLED = "BATCH_JOB_CANCELLED";

    /** 启动恢复：后端重启遗留的 pending/running 批次被标记为 failed（details.originalStatus 记恢复前状态） */
    public static final String BATCH_JOB_INTERRUPTED = "BATCH_JOB_INTERRUPTED";

    /** TODO-121 S5a：单缺陷补码命中分类统计（details.supplementStats：requested/methodHit/classHit/fuzzyHit/candidates/miss） */
    public static final String SUPPLEMENT_STATS = "SUPPLEMENT_STATS";

    public static final String DEFECT_AUDIT_START = "DEFECT_AUDIT_START";
    public static final String DEFECT_AUDIT_COMPLETE = "DEFECT_AUDIT_COMPLETE";
    public static final String DEFECT_AUDIT_FAILED = "DEFECT_AUDIT_FAILED";
    public static final String DEFECT_AUDIT_SKIPPED = "DEFECT_AUDIT_SKIPPED";

    /** TODO-163/A5 方向一：LLM 源发现互证复核（evidence-only，不伪造链）——
     *  details 记 mode/sampled/conclusion/priorConclusion，与 DEFECT_AUDIT_* 正交（互证语义留痕）。 */
    public static final String RECHECK_OF_LLM_FINDING = "RECHECK_OF_LLM_FINDING";

    public static final String CHAT_REQUEST = "CHAT_REQUEST";
    public static final String STREAM_CHAT = "STREAM_CHAT";
    public static final String HIT_DEFECTS_SSE = "HIT_DEFECTS_SSE";

    /** 审计技能解析命中（details.skillIds 记录命中技能；details.skills 记逐技能明细、language/defectType 记触发上下文） */
    public static final String SKILL_RESOLVED = "SKILL_RESOLVED";

    /** 技能 pre_audit 钩子脚本执行（details 记 skillId/script/durationMs/hintsCount/dataChars；失败记 stderr 摘要） */
    public static final String SKILL_HOOK_EXECUTED = "SKILL_HOOK_EXECUTED";

    /** 技能脚本试运行（管理界面手动触发，details 记 skillId/script/durationMs/hintsCount） */
    public static final String SKILL_SCRIPT_RUN = "SKILL_SCRIPT_RUN";

    /** 技能包导入（details 记 id/version/zipSha256；导入后待人工确认方可生效） */
    public static final String SKILL_IMPORTED = "SKILL_IMPORTED";

    /** 技能包人工确认放行（details 记 id/version/zipSha256；确认即启用） */
    public static final String SKILL_REVIEWED = "SKILL_REVIEWED";

    /** 技能包卸载（details 记 skillId） */
    public static final String SKILL_UNINSTALLED = "SKILL_UNINSTALLED";

    /** 技能平台级开关变更（details 记 skillId+enabled；批量开关记一行汇总 skillIds/count/enabled） */
    public static final String SKILL_TOGGLED = "SKILL_TOGGLED";

    /** SKILL 引擎模型解析（details.engine/modelSource，modelName 记录实际模型） */
    public static final String MODEL_RESOLVED = "MODEL_RESOLVED";

    public static final String WORKFLOW_ENSURE = "WORKFLOW_ENSURE";
    /** 自建 Agent 连通性测试（历史连通性测试事件的继任者） */
    public static final String TEST_AGENT = "TEST_AGENT";

    /** 补码内容库手动导入(docs/supplement-code-store-design.md §5.4;旁路触发仅日志) */
    public static final String CODE_STORE_IMPORT = "CODE_STORE_IMPORT";

    public static final String RAG_BUILD_START = "RAG_BUILD_START";
    public static final String RAG_BUILD_COMPLETE = "RAG_BUILD_COMPLETE";
    public static final String RAG_BUILD_FAILED = "RAG_BUILD_FAILED";

    public static final String CHAT_HISTORY_CLEAR = "CHAT_HISTORY_CLEAR";

    /** 主聊天多会话管理：会话重命名（details 记 sessionId/titleChars） */
    public static final String CHAT_SESSION_RENAME = "CHAT_SESSION_RENAME";

    /** 主聊天多会话管理：删除单个会话及其消息（details 记 sessionId/scene） */
    public static final String CHAT_SESSION_DELETE = "CHAT_SESSION_DELETE";

    /** Pi Agent / GLM 一轮模型调用（失败必记，便于排查余额与协议错误） */
    public static final String PI_AGENT_TURN = "PI_AGENT_TURN";
    /** Pi Agent 整次技能引擎扫描 */
    public static final String PI_AGENT_SCAN = "PI_AGENT_SCAN";

    /** S2/TODO-070 链级输出契约：校验通过（details 记 expected/disposed） */
    public static final String CHAIN_CONTRACT_PASSED = "CHAIN_CONTRACT_PASSED";
    /** S2 链级输出契约：违规经 repair 轮补齐（details 记 repairRounds） */
    public static final String CHAIN_CONTRACT_REPAIRED = "CHAIN_CONTRACT_REPAIRED";
    /** S2 链级输出契约：repair 后仍违规，落 CHAIN_SUPERSET_VIOLATION 标记（details 记违规明细） */
    public static final String CHAIN_CONTRACT_VIOLATION = "CHAIN_CONTRACT_VIOLATION";

    /** TODO-153/PR-B：枚举自证审计发现存量 SAST 链未被枚举包含（details 记 checked/missing/byReason） */
    public static final String CHAIN_ENUM_MISSING_SAST = "CHAIN_ENUM_MISSING_SAST";
    /** TODO-153/PR-B：链融合降级（reason=no-adjacency|empty-enumeration，期望集回退 INJECT） */
    public static final String CHAIN_FUSION_DEGRADED = "CHAIN_FUSION_DEGRADED";
    /** TODO-153/PR-B：图邻接缺席（GRAPH 请求但设施不可用；DC5 自动降级 INJECT） */
    public static final String CHAIN_FUSION_UNAVAILABLE = "CHAIN_FUSION_UNAVAILABLE";
    /** TODO-153/PR-C：注入/校验同源 cap 截断（details 记 total/cap/dropped/droppedChainIds） */
    public static final String CHAIN_CONTRACT_TRUNCATED = "CHAIN_CONTRACT_TRUNCATED";
    /** TODO-153/PR-C：sink 候选超护栏截断（details 记 requested/cap/dropped） */
    public static final String CHAIN_SINK_TRUNCATED = "CHAIN_SINK_TRUNCATED";
    /** TODO-153/PR-D：SHADOW 观察结果（details 记 stored/expected/missing/bounded/elapsedMs；零结论影响） */
    public static final String CHAIN_FUSION_SHADOW_OBSERVED = "CHAIN_FUSION_SHADOW_OBSERVED";

    /** TODO-250：链闭环门——继承写落发生（details 记 eqInherited 与前后 undisposed；PR-1 Tier B） */
    public static final String CHAIN_CLOSURE_INHERITED = "CHAIN_CLOSURE_INHERITED";
    /** TODO-250：链闭环门——定向补码轮执行（details 记 rounds/frames/llmCalls；PR-3 Tier C） */
    public static final String CHAIN_CLOSURE_SUPPLEMENTED = "CHAIN_CLOSURE_SUPPLEMENTED";
    /** TODO-250：链闭环门——补齐后仍存缺口，显式降级（details 记 blocker 与残留 chainIds；PR-3 起用） */
    public static final String CHAIN_CLOSURE_DEGRADED = "CHAIN_CLOSURE_DEGRADED";

    /** S4/TODO-072 边提议守门结果（details 记 proposed/injected/corroborated/rejected 计数） */
    public static final String EDGE_INTAKE = "EDGE_INTAKE";
    /** TODO-172：断点前沿调用点预扫描（details 记 zeroHit/命中分布/耗时/覆盖文件数；只标注计数不注入明细） */
    public static final String FRONTIER_PRESCAN = "FRONTIER_PRESCAN";
    /** S6/TODO-074 INV-1 批末守门通过（mandatory 单元全部处置） */
    public static final String PLAN_GATE_PASSED = "PLAN_GATE_PASSED";
    /** S6 INV-1 批末守门未过（mandatory 单元缺处置，批不置完成；details 记 missing 计数） */
    public static final String PLAN_GATE_FAILED = "PLAN_GATE_FAILED";
    /** 审计结果双写发布（主平台台账 + 扫描编排；details 记发布路径） */
    public static final String AUDIT_PUBLISHED = "AUDIT_PUBLISHED";

    /** 11-跨缺陷复盘 Agent 完成（details 记 defectCount/patternCount；失败必记） */
    public static final String DEBRIEF_COMPLETED = "DEBRIEF_COMPLETED";

    /** 工作流 D：批末知识蒸馏完成（details 记 factCount/accepted/filtered/tokensIn/tokensOut；失败必记） */
    public static final String KNOWLEDGE_DISTILL_COMPLETED = "KNOWLEDGE_DISTILL_COMPLETED";

    /** 工作流 D：本次触发未执行蒸馏（details 记 reason：RUNNING / NO_NEW_CORPUS / DISABLED / SHUTDOWN / QUEUE_FULL / PROJECT_DELETED）。 */
    public static final String KNOWLEDGE_DISTILL_SKIPPED = "KNOWLEDGE_DISTILL_SKIPPED";

    /** 项目知识指纹失效检查（制品 SHA-256 变化后逐行重定位；details 记 trigger / checked / staleCount）。 */
    public static final String KNOWLEDGE_STALE_MARKED = "KNOWLEDGE_STALE_MARKED";

    /** 守门规则收紧后的存量回扫（details 记 scanned / staleCount；失败必记）。 */
    public static final String KNOWLEDGE_GUARD_RESCAN = "KNOWLEDGE_GUARD_RESCAN";

    /** 环境自适应并发调整（details 记 from/to/reason/cpuLoad/heapUsedRatio/rateLimitSignals） */
    public static final String CONCURRENCY_ADJUSTED = "CONCURRENCY_ADJUSTED";

    /** TODO-116 批末 429 限流补审轮（details 记 round/targetCount/cooldownSeconds；轮末记 dispatched/recovered/stillRateLimited） */
    public static final String RATE_LIMIT_REAUDIT_ROUND = "RATE_LIMIT_REAUDIT_ROUND";

    /** 对话项目数据上下文注入（details 记 requestedKeys/builtKeys/chars；scene=audit_chat） */
    public static final String CHAT_PROJECT_CONTEXT = "CHAT_PROJECT_CONTEXT";
    /** 对话技能扫描快照落库（data.ingest → 组件风险） */
    public static final String CHAT_SKILL_SCAN_INGESTED = "CHAT_SKILL_SCAN_INGESTED";

    /** 交互 chat 模型调用排队（details 记 waitMs/purpose；排队超时即快失败走落库错误路径） */
    public static final String CHAT_CALL_QUEUED = "CHAT_CALL_QUEUED";

    public static final String STATUS_SUCCESS = "success";
    public static final String STATUS_FAILED = "failed";
    public static final String STATUS_SKIPPED = "skipped";
    public static final String STATUS_CANCELLED = "cancelled";
    public static final String STATUS_RUNNING = "running";
    /** 2026-12 暂停续跑：批次 token 预算熔断挂起收批（BATCH_COMPLETE 附此状态，可续跑）。 */
    public static final String STATUS_PAUSED = "paused";
}
