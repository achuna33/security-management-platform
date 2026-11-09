package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentGraphRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.ArchiveSearchTools;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiScenePolicy;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.SkillEngineStreamingTurnRunner;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 入口巡检编排器（TODO-191 PR-B/PR-C）——双轨道架构第二轨：以入口清单条目为审计单元，
 * 访问控制领域智能体（控制存在性论证范式）逐入口自主发现缺失型控制漏洞。
 *
 * <p>与 {@code HitDefectAuditOrchestrator}（轨道①命中缺陷审计）的骨架对应与差异：
 * 镜像——有界并发、批次进度、取消、动态会话记录、证据护栏；差异——审计单元是
 * {@link EntryRecord}（自带源码定位，无 AUDIT_NO_CALL_GRAPH 门，结构性覆盖无调用链发现）、
 * 走 {@code AgentGraphRunner} 公共循环 + 巡检场景策略（{@link PiScenePolicy#forInspection}）、
 * 产物为新建漏洞行（engine={@code AI_PATROL} → discovery_source=LLM，
 * {@code FindingEvidencePersistenceService} 白名单反转）。守门语义比轨道①更保守：
 * 轨道①证据不足强制复核（有 SAST 命中需保留）；轨道②纯 LLM 发现，证据不足
 * （PATROL_EVIDENCE_GAP）仅计数不落库——防 LLM 误报洪水进台账。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class EntryPatrolOrchestrator {

    private final EntryInventoryService entryInventoryService;
    private final ProjectConfigService projectConfigService;
    private final FindingEvidencePersistenceService findingPersistenceService;
    private final SkillEngineInvoker skillEngineInvoker;
    private final EntryPatrolResultRepository patrolResultRepository;
    private final VulnerabilityRepository vulnerabilityRepository;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    @Value("${ai.audit.entry-patrol.enabled:false}")
    private boolean enabled;

    @Value("${ai.audit.entry-patrol.max-turns:8}")
    private int maxTurns;

    @Value("${ai.audit.entry-patrol.max-entries-per-batch:200}")
    private int maxEntriesPerBatch;

    @Value("${ai.audit.entry-patrol.priority-floor:3}")
    private int defaultPriorityFloor;

    @Value("${ai.audit.entry-patrol.default-concurrency:3}")
    private int defaultConcurrency;

    /** 失败入口批次级补跑轮数（LLM 级 3 次尝试只覆盖抛异常，不覆盖无答案/解析失败——2026-11 深审基准补齐）。 */
    @Value("${ai.audit.entry-patrol.failed-entry-retry:1}")
    private int failedEntryRetry;

    /** TODO-191 PR-G：方法论技能热绑定（P1 消费点）——config/skills/{id}/SKILL.md 正文
     *  覆盖内置 system prompt；为空回落内置（不依赖技能可运行）。完整 audit-skill
     *  manifest 契约（工具白名单/schema 声明）见方案 OQ-5。 */
    @Value("${ai.audit.entry-patrol.skill-id:}")
    private String skillId;

    /**
     * TODO-212/PR-B（TODO-214）：模式库项目级增量开关——开启后从技能绑定目录加载
     * patterns/security-config.txt 并入内置层（自研鉴权形态热扩展，零 Java 改动）。
     * 默认 false=纯内置层（行为基线）。
     */
    @Value("${ai.audit.security-config-patterns.project-overrides-enabled:false}")
    private boolean patternOverridesEnabled;

    /**
     * TODO-212/PR-C（TODO-215）：鉴权控制覆盖事实注入开关——开启后批次级提取控制注册表
     * （AuthzControlRegistry）并对每入口注入确定性覆盖判定（COVERED/EXCLUDED/UNKNOWN）。
     * 默认 false=不注入（现行为）。
     */
    @Value("${ai.audit.interceptor-coverage.facts-injection-enabled:false}")
    private boolean coverageFactsInjectionEnabled;

    /** TODO-212/PR-E（TODO-217）：对抗复核——confirmed 结论的独立反驳者会话（默认关）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private AdversarialRecheckService adversarialRecheckService;

    /** TODO-212/PR-I（TODO-221）：已验证防护论证记忆（默认关——PatrolMemoryService 持开关）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService patrolMemoryService;

    /**
     * TODO-212/PR-D（TODO-216）：同控制器鉴权标注对照注入开关——开启后批次级提取注解矩阵
     * 并对「口径不一致组」成员注入对照段（contrast_ref 结构化供给）。默认 false=不注入。
     */
    @Value("${ai.audit.entry-patrol.contrast-injection-enabled:false}")
    private boolean contrastInjectionEnabled;

    /**
     * TODO-212/PR-G（TODO-219）：业务流（FLOW）审计单元开关——开启后批次尾部对同资源写操作组
     * 做流程粒度巡检（跳步/非原子/客户端信任）。默认 false=现行为。
     */
    @Value("${ai.audit.entry-flow-inventory.enabled:false}")
    private boolean flowInventoryEnabled;

    /** TODO-212/PR-G：单批业务流单元上限（成本闸）。 */
    @Value("${ai.audit.entry-flow-inventory.max-flows-per-batch:10}")
    private int maxFlowsPerBatch;

    private static final int MAX_ENTRY_SOURCE_CHARS = 24 * 1024;

    /**
     * 熔断跳过原因（2026-11-07 设计 §1）：token 预算耗尽后剩余入口的 skipped 行
     * detail 前缀——覆盖视图「熔断 W」计数与排查锚点。
     */
    static final String TOKEN_BUDGET_CIRCUIT_BREAK = "TOKEN_BUDGET_CIRCUIT_BREAK";

    @Getter
    @Builder
    public static class EntryPatrolOptions {
        private final Long projectId;
        private final Long jobId;
        private final Long chatSessionId;
        private final Integer concurrency;
        private final Integer priorityFloor;
        private final Integer maxEntries;
        /**
         * 每任务 token 预算快照（创建 job 时读系统设置注入，设计 §1/§2.2）：
         * null/0 = 不限量（永不熔断）；正数 = 累计 token（in+out）达 N 即熔断收尾。
         */
        private final Long tokenBudget;
        @Builder.Default
        private final AtomicBoolean cancelFlag = new AtomicBoolean(false);
    }

    /**
     * 预算判定（设计 §2.3 三态）：null/0（不限量）恒 false；正数 = 达限熔断。
     */
    static boolean tokenBudgetExceeded(Long tokenBudget, long tokensUsed) {
        return tokenBudget != null && tokenBudget > 0 && tokensUsed >= tokenBudget;
    }

    /** 批次进度回调（jobService 的落库实现 + 会话记录桥消费）。 */
    public interface ProgressReporter {
        void onStart(int total);

        void onEntryDone(String logicalId, String verdict, String detail);

        void onProgress(int processed, int total);

        void onError(String message);

        void onComplete(String summaryJson);
    }

    /** 逐入口巡检结果。 */
    public static class PatrolEntryResult {
        public final String logicalId;
        public final String verdict;
        public final String detail;
        public final long tokens;
        public final long durationMs;
        /** PR-H1：结构化论证随行携带（rejected/review/confirmed 有值；skipped/failed 为空）。 */
        public final EntryPatrolAnswerParser.Parsed parsed;
        /** confirmed 行回链 vulnerabilities。 */
        public final Long vulnerabilityId;

        PatrolEntryResult(String logicalId, String verdict, String detail, long tokens) {
            this(logicalId, verdict, detail, tokens, 0L, null, null);
        }

        PatrolEntryResult(String logicalId, String verdict, String detail, long tokens,
                          long durationMs, EntryPatrolAnswerParser.Parsed parsed, Long vulnerabilityId) {
            this.logicalId = logicalId;
            this.verdict = verdict;
            this.detail = detail;
            this.tokens = tokens;
            this.durationMs = durationMs;
            this.parsed = parsed;
            this.vulnerabilityId = vulnerabilityId;
        }
    }

    public void patrolBatch(EntryPatrolOptions options, ProgressReporter reporter) {
        Long projectId = options.getProjectId();
        if (!enabled) {
            reporter.onError("入口巡检开关未开启（ai.audit.entry-patrol.enabled）");
            return;
        }
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        if (config == null || config.getFileUuid() == null || config.getFileUuid().trim().isEmpty()) {
            reporter.onError("项目未配置制品（fileUuid 为空），无法巡检——请先完成上传扫描");
            return;
        }
        int floor = options.getPriorityFloor() != null ? options.getPriorityFloor() : defaultPriorityFloor;
        int cap = options.getMaxEntries() != null ? options.getMaxEntries() : maxEntriesPerBatch;
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        for (EntryRecord record : entryInventoryService.loadEntries(projectId)) {
            if (record.getPriorityScore() < floor) {
                continue;
            }
            if (entries.size() >= cap) {
                break;
            }
            entries.add(record);
        }
        reporter.onStart(entries.size());
        if (entries.isEmpty()) {
            reporter.onComplete(summary(0, 0, 0, 0, 0, 0, "无满足优先级的入口（floor=" + floor + "）",
                    0, options.getTokenBudget()));
            return;
        }

        String systemPrompt = resolveSystemPrompt();
        // TODO-212/PR-C/PR-D（TODO-215/216）：批次级辅助事实预计算（单次会话产出覆盖矩阵 +
        // 注解对照两张表，全批次共享；失败=空表——不注入，走现行为）
        BatchAuxFacts auxFacts = computeAuxFacts(projectId, config, entries);
        java.util.Map<String, String> coverageFacts = auxFacts.coverage;
        java.util.Map<String, String> contrastFacts = auxFacts.contrast;
        int concurrency = Math.max(1, Math.min(
                options.getConcurrency() != null ? options.getConcurrency() : defaultConcurrency,
                entries.size()));
        AtomicLong tokensUsed = new AtomicLong(0);
        AtomicInteger processed = new AtomicInteger(0);
        AtomicInteger confirmed = new AtomicInteger(0);
        AtomicInteger rejected = new AtomicInteger(0);
        AtomicInteger review = new AtomicInteger(0);
        AtomicInteger skipped = new AtomicInteger(0);
        AtomicInteger failed = new AtomicInteger(0);
        java.util.concurrent.ConcurrentHashMap<String, EntryRecord> failedEntries =
                new java.util.concurrent.ConcurrentHashMap<String, EntryRecord>();
        CodeParser parser = new DefaultCodeParser();

        List<Future<?>> futures = new ArrayList<Future<?>>();
        ExecutorService executor = Executors.newFixedThreadPool(concurrency);
        try {
            int submitted = 0;
            for (EntryRecord entry : entries) {
                if (options.getCancelFlag().get()
                        || tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get())) {
                    break;
                }
                submitted++;
                futures.add(executor.submit(() -> {
                    if (options.getCancelFlag().get()) {
                        skipped.incrementAndGet();
                        int done = processed.incrementAndGet();
                        reporter.onEntryDone(entry.getLogicalId(), "skipped", "已取消");
                        reporter.onProgress(done, entries.size());
                        return;
                    }
                    if (tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get())) {
                        markSkipped(options, entry, TOKEN_BUDGET_CIRCUIT_BREAK + ": 累计 token 达预算上限",
                                skipped, processed, reporter, entries.size());
                        return;
                    }
                    PatrolEntryResult result;
                    try {
                        result = patrolOne(parser, config, projectId, entry, systemPrompt, coverageFacts, contrastFacts);
                    } catch (Exception e) {
                        log.warn("[EntryPatrol] 单入口巡检异常 projectId={} entry={} reason={}",
                                projectId, entry.getLogicalId(), e.getMessage());
                        result = new PatrolEntryResult(entry.getLogicalId(), "failed", e.getMessage(), 0);
                    }
                    tokensUsed.addAndGet(result.tokens);
                    if ("failed".equals(result.verdict)) {
                        failedEntries.put(entry.getLogicalId(), entry);
                    }
                    // TODO-212/PR-I（TODO-221）：已验证防护论证记忆——rejected（safe）或
                    // sustain（对抗通过）且控制存在且有效时，为覆盖该入口的控制条目记录论证
                    if (patrolMemoryService != null && patrolMemoryService.isEnabled()
                            && result.parsed != null && auxFacts.controlsByEntry.containsKey(entry.getLogicalId())
                            && "是".equals(result.parsed.getAuthzPresent())
                            && "是".equals(result.parsed.getControlEffective())
                            && ("rejected".equals(result.verdict)
                                    || ("confirmed".equals(result.verdict)
                                            && result.detail != null && result.detail.contains("对抗复核通过")))) {
                        String summary = result.parsed.getAuthzDetail() != null
                                ? result.parsed.getAuthzDetail() : result.parsed.getRiskEvidence();
                        for (AuxControl control : auxFacts.controlsByEntry.get(entry.getLogicalId())) {
                            patrolMemoryService.record(projectId, control.controlKey, control.sourceRef,
                                    control.fileHash, summary, entry.getLogicalId());
                        }
                    }
                    // PR-H1：每入口一行结果（全 verdict，含 safe/skipped/failed）——覆盖漏斗与
                    // safe 对照组的数据源；写失败只告警不阻断批次
                    persistResult(options.getJobId(), projectId, entry, result);
                    int done = processed.incrementAndGet();
                    if ("confirmed".equals(result.verdict)) {
                        confirmed.incrementAndGet();
                    } else if ("rejected".equals(result.verdict)) {
                        rejected.incrementAndGet();
                    } else if ("review".equals(result.verdict)) {
                        review.incrementAndGet();
                    } else if ("skipped".equals(result.verdict)) {
                        skipped.incrementAndGet();
                    } else {
                        failed.incrementAndGet();
                    }
                    reporter.onEntryDone(result.logicalId, result.verdict, result.detail);
                    reporter.onProgress(done, entries.size());
                }));
            }
            // 提交循环熔断/取消中断后：未提交的剩余入口补 skipped 结果行（设计 §1——
            // 熔断时剩余入口标 skipped，原因 TOKEN_BUDGET_CIRCUIT_BREAK，覆盖漏斗可解释）
            for (int i = submitted; i < entries.size(); i++) {
                EntryRecord entry = entries.get(i);
                String reason = options.getCancelFlag().get()
                        ? "已取消" : TOKEN_BUDGET_CIRCUIT_BREAK + ": 累计 token 达预算上限";
                markSkipped(options, entry, reason, skipped, processed, reporter, entries.size());
            }
            for (Future<?> future : futures) {
                try {
                    future.get();
                } catch (Exception ignored) {
                    // 单任务异常已在任务内计数
                }
            }
            // 批次级失败补跑：LLM 级 3 次尝试只覆盖抛异常；「无答案/解析失败」类 failed
            // （瞬时网络/答案形态问题）在此整入口重派——补跑成功才落新行并回调计数
            for (int round = 0; round < failedEntryRetry && !failedEntries.isEmpty()
                    && !options.getCancelFlag().get()
                    && !tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get()); round++) {
                List<EntryRecord> retryList = new ArrayList<EntryRecord>(failedEntries.values());
                List<Future<?>> retryFutures = new ArrayList<Future<?>>();
                for (EntryRecord entry : retryList) {
                    if (options.getCancelFlag().get()
                            || tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get())) {
                        break;
                    }
                    retryFutures.add(executor.submit(() -> {
                        if (options.getCancelFlag().get()
                                || tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get())) {
                            return;
                        }
                        PatrolEntryResult result;
                        try {
                            result = patrolOne(parser, config, projectId, entry, systemPrompt, coverageFacts, contrastFacts);
                        } catch (Exception e) {
                            log.warn("[EntryPatrol] 补跑仍异常 entry={} reason={}",
                                    entry.getLogicalId(), e.getMessage());
                            return;
                        }
                        tokensUsed.addAndGet(result.tokens);
                        if ("failed".equals(result.verdict)) {
                            return;
                        }
                        failedEntries.remove(entry.getLogicalId());
                        failed.decrementAndGet();
                        if ("confirmed".equals(result.verdict)) {
                            confirmed.incrementAndGet();
                        } else if ("rejected".equals(result.verdict)) {
                            rejected.incrementAndGet();
                        } else if ("review".equals(result.verdict)) {
                            review.incrementAndGet();
                        } else {
                            skipped.incrementAndGet();
                        }
                        // 补跑成功：落新行成功后顺手清掉首轮 failed 旧行（写端自清理）
                        if (persistResult(options.getJobId(), projectId, entry, result)) {
                            cleanupSupersededRows(options.getJobId(), entry);
                        }
                        reporter.onEntryDone(result.logicalId, result.verdict, "补跑: " + result.detail);
                    }));
                }
                for (Future<?> f : retryFutures) {
                    try {
                        f.get();
                    } catch (Exception ignored) {
                        // 补跑异常已在任务内处理
                    }
                }
                if (!failedEntries.isEmpty()) {
                    log.info("[EntryPatrol] 第 {} 轮补跑后仍失败 {} 个入口 jobId={}",
                            round + 1, failedEntries.size(), options.getJobId());
                }
            }
        } finally {
            executor.shutdown();
        }

        // TODO-212/PR-G（TODO-219）：业务流（FLOW）审计单元——批次尾部串行派发（成本闸：
        // max-flows-per-batch + token 预算复用；结论走同一 conclude 链：证据护栏+persistFinding）
        if (flowInventoryEnabled && !options.getCancelFlag().get()) {
            int dispatched = 0;
            try (ProjectArchiveSession flowSession = ProjectArchiveSession.open(
                    uploadFilePath, config.getFileUuid(), parser)) {
                List<com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor.FlowUnit> flows =
                        com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor
                                .extract(flowSession, entries);
                for (com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor.FlowUnit flow : flows) {
                    if (dispatched++ >= maxFlowsPerBatch
                            || tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get())) {
                        break;
                    }
                    PatrolEntryResult result = patrolFlow(config, projectId, flow);
                    tokensUsed.addAndGet(result.tokens);
                    persistResult(options.getJobId(), projectId, syntheticFlowEntry(flow), result);
                    int done = processed.incrementAndGet();
                    if ("confirmed".equals(result.verdict)) {
                        confirmed.incrementAndGet();
                    } else if ("rejected".equals(result.verdict)) {
                        rejected.incrementAndGet();
                    } else if ("review".equals(result.verdict)) {
                        review.incrementAndGet();
                    } else {
                        skipped.incrementAndGet();
                    }
                    reporter.onEntryDone(flow.logicalId, result.verdict, "FLOW: " + result.detail);
                    reporter.onProgress(done, entries.size() + dispatched);
                }
                log.info("[EntryPatrol] FLOW 单元派发 {} / 提取 {} jobId={}",
                        dispatched, flows.size(), options.getJobId());
            } catch (Exception e) {
                log.warn("[EntryPatrol] FLOW 单元批次异常（跳过流程巡检）: {}", e.getMessage());
            }
        }

        String summary = summary(entries.size(), confirmed.get(), rejected.get(),
                review.get(), skipped.get(), failed.get(),
                options.getCancelFlag().get() ? "已取消"
                        : (tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get())
                                ? "token 预算熔断收尾" : "完成"),
                tokensUsed.get(), options.getTokenBudget());
        reporter.onComplete(summary);
    }

    /**
     * 标记单入口 skipped（取消/熔断共用）：落 skipped 结果行 + 计数 + 进度回调——
     * 熔断剩余入口的可解释性（设计 §1：原因 TOKEN_BUDGET_CIRCUIT_BREAK）依赖此行。
     */
    private void markSkipped(EntryPatrolOptions options, EntryRecord entry, String reason,
                             AtomicInteger skipped, AtomicInteger processed,
                             ProgressReporter reporter, int total) {
        PatrolEntryResult result = new PatrolEntryResult(entry.getLogicalId(), "skipped", reason, 0);
        persistResult(options.getJobId(), options.getProjectId(), entry, result);
        skipped.incrementAndGet();
        int done = processed.incrementAndGet();
        reporter.onEntryDone(entry.getLogicalId(), "skipped", reason);
        reporter.onProgress(done, total);
    }

    /**
     * TODO-212/PR-G（TODO-219）：业务流单元巡检——步骤源码预注入 + 流程粒度 prompt；
     * 结论走同一 conclude 链（EntryPatrolAnswerParser + evidenceGuard + persistFinding）。
     */
    private PatrolEntryResult patrolFlow(ProjectConfigDTO config, Long projectId,
                                         com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor.FlowUnit flow) {
        long startedAt = System.currentTimeMillis();
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                uploadFilePath, config.getFileUuid(), new DefaultCodeParser())) {
            StringBuilder sources = new StringBuilder();
            for (com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor.FlowStep step
                    : flow.steps) {
                String src = session.readEntryText(step.entry.getFilePath(), MAX_SERVICE_SOURCE_CHARS);
                if (src != null) {
                    sources.append("// ── ").append(step.entry.getClassName()).append('#')
                            .append(step.entry.getMethodName()).append(" ──\n").append(src).append("\n\n");
                }
                if (sources.length() > 16 * 1024) {
                    sources.append("// …（步骤源码达预注入上限，其余用 read_source_file）\n");
                    break;
                }
            }
            AgentToolbox toolbox = new AgentToolbox()
                    .register(ArchiveSearchTools.searchSecurityConfig(session))
                    .register(ArchiveSearchTools.readSourceFile(session));
            AgentGraphRunner runner = new AgentGraphRunner(
                    new SkillEngineStreamingTurnRunner(skillEngineInvoker), toolbox);
            runner.setMaxToolOutputChars(PiScenePolicy.INSPECTION_TOOL_OUTPUT_MAX_CHARS);
            NativeAgentOutcome outcome = null;
            for (int attempt = 0; attempt < 2 && outcome == null; attempt++) {
                try {
                    outcome = runner.run(EntryFlowPrompts.SYSTEM_PROMPT,
                            EntryFlowPrompts.buildFlowUserPrompt(flow, sources.toString()),
                            PiScenePolicy.forInspection(Math.max(maxTurns, 12)), null, null, null);
                } catch (Exception llmEx) {
                    log.warn("[EntryPatrol] FLOW LLM 调用失败（第 {} 次）flow={} reason={}",
                            attempt + 1, flow.logicalId, llmEx.getMessage());
                }
            }
            return conclude(projectId, syntheticFlowEntry(flow), outcome,
                    System.currentTimeMillis() - startedAt, config,
                    java.util.Collections.<String, String>emptyMap());
        } catch (Exception e) {
            return new PatrolEntryResult(flow.logicalId, "failed", e.getMessage(), 0);
        }
    }

    /** FLOW 合成入口记录（结果落库行形态：logicalId=flow:资源，类/方法标注多步语义）。 */
    private static EntryRecord syntheticFlowEntry(
            com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor.FlowUnit flow) {
        EntryRecord record = new EntryRecord();
        record.setLogicalId(flow.logicalId);
        record.setRoute("/" + flow.resource);
        record.setClassName("(flow:" + flow.resource + ")");
        record.setMethodName("(" + flow.steps.size() + " steps)");
        com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor.FlowStep first =
                flow.steps.isEmpty() ? null : flow.steps.get(0);
        if (first != null) {
            record.setFilePath(first.entry.getFilePath());
            record.setLine(first.entry.getLine());
        }
        record.setFramework("flow");
        record.setPriorityScore(9);
        return record;
    }

    /** TODO-212/PR-C/PR-D：批次级辅助事实（覆盖矩阵 + 注解对照），两张表共享一次会话。
     *  PR-I 扩展：controlsByEntry 供已验证防护论证记忆的记录侧消费。 */
    static final class BatchAuxFacts {
        final java.util.Map<String, String> coverage;
        final java.util.Map<String, String> contrast;
        /** logicalId → 覆盖该入口的控制条目（key/sourceRef/fileHash）——记忆记录侧。 */
        final java.util.Map<String, java.util.List<AuxControl>> controlsByEntry;

        BatchAuxFacts(java.util.Map<String, String> coverage, java.util.Map<String, String> contrast,
                      java.util.Map<String, java.util.List<AuxControl>> controlsByEntry) {
            this.coverage = coverage != null ? coverage : java.util.Collections.<String, String>emptyMap();
            this.contrast = contrast != null ? contrast : java.util.Collections.<String, String>emptyMap();
            this.controlsByEntry = controlsByEntry != null
                    ? controlsByEntry : java.util.Collections.<String, java.util.List<AuxControl>>emptyMap();
        }
    }

    /** 记忆记录侧的控制条目轻量载体。 */
    static final class AuxControl {
        final String controlKey;
        final String sourceRef;
        final String fileHash;

        AuxControl(String controlKey, String sourceRef, String fileHash) {
            this.controlKey = controlKey;
            this.sourceRef = sourceRef;
            this.fileHash = fileHash;
        }
    }

    /**
     * TODO-212/PR-C/PR-D（TODO-215/216）+ PR-I（TODO-221）：批次级辅助事实——单次会话产出
     * 覆盖矩阵事实（AuthzCoverageFacts）与同控制器标注对照（AuthzAnnotationMatrix）；
     * 记忆开启时：① 覆盖事实内折叠「已验证防护论证」提示（差量论证纪律随提示注入）；
     * ② controlsByEntry 供记录侧消费。各开关独立门控；失败=对应空表（不注入，现行为）。
     */
    private BatchAuxFacts computeAuxFacts(Long projectId, ProjectConfigDTO config, List<EntryRecord> entries) {
        if (entries == null || entries.isEmpty()) {
            return new BatchAuxFacts(null, null, null);
        }
        boolean memoryEnabled = patrolMemoryService != null && patrolMemoryService.isEnabled();
        if (!coverageFactsInjectionEnabled && !contrastInjectionEnabled && !memoryEnabled) {
            return new BatchAuxFacts(null, null, null);
        }
        java.util.Map<String, String> coverage = java.util.Collections.emptyMap();
        java.util.Map<String, String> contrast = java.util.Collections.emptyMap();
        java.util.Map<String, java.util.List<AuxControl>> controlsByEntry =
                new java.util.LinkedHashMap<String, java.util.List<AuxControl>>();
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                uploadFilePath, config.getFileUuid(), new DefaultCodeParser())) {
            com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry registry =
                    coverageFactsInjectionEnabled || memoryEnabled
                            ? com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry.extract(session)
                            : com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry.empty();
            if (coverageFactsInjectionEnabled && !registry.isEmpty()) {
                coverage = com.codeaudit.code_audit_backend.audit.patrol.coverage.AuthzCoverageFacts
                        .batchFacts(entries, registry);
                log.info("[EntryPatrol] 覆盖事实：注册 {} 条，可判定入口 {} / {}",
                        registry.registrations().size(), coverage.size(), entries.size());
            }
            if (memoryEnabled && !registry.isEmpty()) {
                coverage = foldMemoryHints(projectId, session, registry, entries, coverage, controlsByEntry);
            }
            if (contrastInjectionEnabled) {
                contrast = com.codeaudit.code_audit_backend.audit.patrol.coverage.AuthzAnnotationMatrix
                        .extractContrastFacts(session, entries);
                log.info("[EntryPatrol] 标注对照：不一致组入口 {} / {}", contrast.size(), entries.size());
            }
        } catch (Exception e) {
            log.warn("[EntryPatrol] 批次辅助事实计算失败（跳过注入，走现行为）: {}", e.getMessage());
        }
        return new BatchAuxFacts(coverage, contrast, controlsByEntry);
    }

    /** PR-I：记忆提示折叠进覆盖事实（无覆盖事实时提示独立成段），并产出记录侧控制映射。 */
    private java.util.Map<String, String> foldMemoryHints(
            Long projectId, ProjectArchiveSession session,
            com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry registry,
            List<EntryRecord> entries, java.util.Map<String, String> coverage,
            java.util.Map<String, java.util.List<AuxControl>> controlsByEntry) {
        // 注册条目源文件指纹（失效锚）：文件不可读=无指纹（记忆恒不失效也不命中——保守）
        java.util.Map<String, String> hashByControl = new java.util.LinkedHashMap<String, String>();
        java.util.Map<String, String> hashByFile = new java.util.LinkedHashMap<String, String>();
        for (com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry.Registration reg
                : registry.registrations()) {
            String key = com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService
                    .controlKey(reg);
            String file = reg.sourceRef() != null && reg.sourceRef().contains(":L")
                    ? reg.sourceRef().substring(0, reg.sourceRef().lastIndexOf(":L")) : reg.sourceRef();
            String hash = hashByFile.get(file);
            if (hash == null && file != null) {
                String text = session.readEntryText(file, 64 * 1024);
                hash = text != null ? Integer.toHexString(text.hashCode()) : null;
                hashByFile.put(file, hash);
            }
            hashByControl.put(key, hash);
        }
        java.util.Map<String, String> merged = new java.util.LinkedHashMap<String, String>(coverage);
        for (EntryRecord entry : entries) {
            com.codeaudit.code_audit_backend.scan.inventory.AuthzCoverageComputer.Verdict verdict =
                    com.codeaudit.code_audit_backend.scan.inventory.AuthzCoverageComputer
                            .coverageOf(entry.getRoute(), registry);
            if (verdict.coverage()
                    != com.codeaudit.code_audit_backend.scan.inventory.AuthzCoverageComputer.Coverage.COVERED) {
                continue;
            }
            java.util.List<AuxControl> controls = new java.util.ArrayList<AuxControl>();
            String hint = null;
            for (com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry.Registration reg
                    : verdict.matched()) {
                String key = com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService
                        .controlKey(reg);
                controls.add(new AuxControl(key, reg.sourceRef(), hashByControl.get(key)));
                if (hint == null) {
                    com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService.MemoryEntry hit =
                            patrolMemoryService.validHit(projectId, key, hashByControl.get(key));
                    if (hit != null) {
                        hint = com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService
                                .hintText(hit);
                    }
                }
            }
            controlsByEntry.put(entry.getLogicalId(), controls);
            if (hint != null) {
                String base = merged.get(entry.getLogicalId());
                merged.put(entry.getLogicalId(), base != null ? base + "\n" + hint : hint);
            }
        }
        log.info("[EntryPatrol] 防护记忆：命中提示入口 {}，可记录控制映射入口 {}",
                merged.size() - coverage.size(), controlsByEntry.size());
        return merged;
    }

    /** 方法论来源：技能绑定优先（SKILL.md 正文），回落内置 prompt。 */
    String resolveSystemPrompt() {
        if (skillId == null || skillId.trim().isEmpty()) {
            return EntryPatrolPrompts.SYSTEM_PROMPT;
        }
        if (!skillId.trim().matches("[A-Za-z0-9][A-Za-z0-9._-]{0,63}")) {
            log.warn("[EntryPatrol] skill-id 非法（路径段语法），回落内置 prompt: {}", skillId);
            return EntryPatrolPrompts.SYSTEM_PROMPT;
        }
        try {
            java.nio.file.Path skillMd = com.codeaudit.code_audit_backend.utils.SkillPackagePaths
                    .resolveRuntimeDir().resolve(skillId.trim())
                    .resolve(com.codeaudit.code_audit_backend.utils.SkillPackagePaths.SKILL_MD_FILE_NAME);
            if (!java.nio.file.Files.isRegularFile(skillMd)) {
                log.warn("[EntryPatrol] 技能未找到 SKILL.md，回落内置 prompt: {}", skillId);
                return EntryPatrolPrompts.SYSTEM_PROMPT;
            }
            String content = new String(java.nio.file.Files.readAllBytes(skillMd),
                    java.nio.charset.StandardCharsets.UTF_8);
            String body = stripFrontmatter(content).trim();
            if (body.length() < 100) {
                log.warn("[EntryPatrol] 技能正文过短（{} 字符），回落内置 prompt: {}", body.length(), skillId);
                return EntryPatrolPrompts.SYSTEM_PROMPT;
            }
            return body;
        } catch (Exception e) {
            log.warn("[EntryPatrol] 技能加载失败，回落内置 prompt skill={} reason={}", skillId, e.getMessage());
            return EntryPatrolPrompts.SYSTEM_PROMPT;
        }
    }

    private static String stripFrontmatter(String content) {
        if (content.startsWith("---")) {
            int end = content.indexOf("\n---", 3);
            if (end > 0) {
                return content.substring(end + 4);
            }
        }
        return content;
    }

    /** 单入口巡检：独立归档会话（ZipFile 读取串行化）→ Agent 循环 → 守门 → 落库。 */
    private PatrolEntryResult patrolOne(CodeParser parser, ProjectConfigDTO config,
                                        Long projectId, EntryRecord entry, String systemPrompt,
                                        java.util.Map<String, String> coverageFacts,
                                        java.util.Map<String, String> contrastFacts) {
        long startedAt = System.currentTimeMillis();
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                uploadFilePath, config.getFileUuid(), parser)) {
            String source = session.readEntryText(entry.getFilePath(), MAX_ENTRY_SOURCE_CHARS);
            if (source == null) {
                return new PatrolEntryResult(entry.getLogicalId(), "skipped",
                        "入口源码不可得: " + entry.getFilePath(), 0);
            }
            // 预加载关联 Service 源码（在 runner.run 之前——Agent 首轮即可看到 Service 层）；
            // 同时收集单元文件域（入口 + 已解析 Service 文件）供 A5 SAST 只读传感器作用域守门
            java.util.Set<String> unitScopeFiles = new java.util.LinkedHashSet<String>();
            unitScopeFiles.add(entry.getFilePath());
            String serviceText = preloadCalledServices(session, source, unitScopeFiles);
            // 外部 ID / 角色参数入口需要更多追链轮次——动态提升 maxTurns（8→14）
            int effectiveMaxTurns = maxTurns;
            if (entry.getParamProfile() != null
                    && (entry.getParamProfile().isTakesExternalId()
                        || entry.getParamProfile().isTakesRoleParam())) {
                effectiveMaxTurns = Math.max(maxTurns, 14);
            }
            // A5/TODO-163 方向二+四：SAST 只读传感器——查既有 finding 库（不重扫），
            // 作用域=当前巡检单元文件域，越界 SCOPE_DENIED 留痕（UnitScopedTools 同语义）；
            // 成本闸=单元级预算（调用上限 + 同参缓存，缓存命中不计次）
            SastSensorTools.SensorBudget sensorBudget = SastSensorTools.newBudget();
            com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternLibrary patternLibrary =
                    com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternResolver
                            .resolveForSkill(skillId, patternOverridesEnabled);
            AgentToolbox toolbox = new AgentToolbox()
                    .register(ArchiveSearchTools.searchSecurityConfig(session, patternLibrary))
                    .register(ArchiveSearchTools.readSourceFile(session))
                    .register(SastSensorTools.runSastRules(vulnerabilityRepository, projectId,
                            unitScopeFiles, sensorBudget))
                    .register(SastSensorTools.getFinding(vulnerabilityRepository, projectId,
                            unitScopeFiles, sensorBudget));
            AgentGraphRunner runner = new AgentGraphRunner(
                    new SkillEngineStreamingTurnRunner(skillEngineInvoker), toolbox);
            runner.setMaxToolOutputChars(PiScenePolicy.INSPECTION_TOOL_OUTPUT_MAX_CHARS);
            NativeAgentOutcome outcome = null;
            for (int attempt = 0; attempt < 3 && outcome == null; attempt++) {
                try {
                    outcome = runner.run(systemPrompt,
                            EntryPatrolPrompts.buildUserPrompt(entry, source, serviceText,
                                    coverageFacts != null ? coverageFacts.get(entry.getLogicalId()) : null,
                                    contrastFacts != null ? contrastFacts.get(entry.getLogicalId()) : null),
                            PiScenePolicy.forInspection(effectiveMaxTurns), null, null, null);
                } catch (Exception llmEx) {
                    if (attempt == 0) {
                        log.warn("[EntryPatrol] LLM 调用失败将重试一次 entry={} reason={}",
                                entry.getLogicalId(), llmEx.getMessage());
                        try {
                            Thread.sleep(5000L);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    } else {
                        log.warn("[EntryPatrol] LLM 调用重试仍失败 entry={} reason={}",
                                entry.getLogicalId(), llmEx.getMessage());
                    }
                }
            }
            return conclude(projectId, entry, outcome, System.currentTimeMillis() - startedAt,
                    config, coverageFacts);
        } catch (Exception e) {
            return new PatrolEntryResult(entry.getLogicalId(), "failed", e.getMessage(), 0);
        }
    }

    /**
     * 预加载入口调用的 Service/DAO 源码（基准评测 v2 差距修复，2026-10-31）。
     * 从入口源码中提取被调用的类名（xxxService.loadDetail() → XxxService），
     * 在归档中查找对应文件并返回源码——借鉴 deepseek-harness 的 agent-injections
     * 预注入模式：Agent 不必消耗工具轮次去发现/读取 Service 层。
     */
    private String preloadCalledServices(ProjectArchiveSession session, String entrySource,
            java.util.Set<String> resolvedServiceFiles) {
        try {
            java.util.Set<String> calledClasses = new java.util.HashSet<String>();
            java.util.regex.Matcher m = SERVICE_CALL_PATTERN.matcher(entrySource);
            while (m.find() && calledClasses.size() < 3) { // 最多预加载 3 个 Service
                calledClasses.add(m.group(1));
            }
            if (calledClasses.isEmpty()) {
                return null;
            }
            StringBuilder sb = new StringBuilder();
            for (String className : calledClasses) {
                String implName = className.replace("Service", "ServiceImpl");
                // 先找 Impl 再找接口同名的实现类
                String serviceFile = findServiceFile(session, implName, className);
                String source = session.readEntryText(serviceFile, MAX_SERVICE_SOURCE_CHARS);
                if (source != null) {
                    if (resolvedServiceFiles != null && serviceFile != null) {
                        resolvedServiceFiles.add(serviceFile);
                    }
                    sb.append("// ── ").append(className).append(" 实现 ──\n")
                      .append(source).append("\n\n");
                }
            }
            return sb.length() > 0 ? sb.toString() : null;
        } catch (Exception e) {
            log.debug("[EntryPatrol] Service 预加载失败（不影响巡检）: {}", e.getMessage());
            return null;
        }
    }

    /** 从入口源码中提取被调用的 Service 类名（如 xxxService.method() → XxxService）。 */
    private static final java.util.regex.Pattern SERVICE_CALL_PATTERN =
            java.util.regex.Pattern.compile("\\b(\\w+Service)\\.(\\w+)\\(");

    private static final int MAX_SERVICE_SOURCE_CHARS = 8 * 1024;

    /** 在归档中查找 Service 实现文件（先找 Impl 再找同名）——用 fuzzyFindClassSourceEntries。 */
    private String findServiceFile(ProjectArchiveSession session, String implName, String interfaceName) {
        // 遍历 zip 条目匹配文件名
        try {
            java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = session.zipEntries();
            for (String candidate : new String[]{implName, interfaceName}) {
                entries = session.zipEntries(); // 重置枚举
                while (entries.hasMoreElements()) {
                    java.util.zip.ZipEntry e = entries.nextElement();
                    String name = e.getName();
                    if (name.endsWith("/" + candidate + ".java") || name.equals(candidate + ".java")) {
                        return name;
                    }
                }
            }
        } catch (Exception ex) {
            log.debug("[EntryPatrol] Service 文件查找失败: {}", ex.getMessage());
        }
        return null;
    }

    private PatrolEntryResult conclude(Long projectId, EntryRecord entry, NativeAgentOutcome outcome,
                                       long durationMs, ProjectConfigDTO config,
                                       java.util.Map<String, String> coverageFacts) {
        long tokens = outcome != null ? Math.max(0, outcome.getTokensIn()) + Math.max(0, outcome.getTokensOut()) : 0;
        if (outcome == null || !outcome.hasAnswer() || outcome.getFullAnswer() == null) {
            return new PatrolEntryResult(entry.getLogicalId(), "failed",
                    outcome != null ? outcome.getError() : "无返回", tokens, durationMs, null, null);
        }
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(outcome.getFullAnswer());
        if (parsed.isParseFailed()) {
            return new PatrolEntryResult(entry.getLogicalId(), "failed", "CONCLUSION_UNPARSEABLE",
                    tokens, durationMs, null, null);
        }
        String verdict = parsed.getVerdict();
        if (EntryPatrolAnswerParser.VERDICT_NOT_VULNERABLE.equals(verdict)) {
            // rejected = safe：控制完备的对照入口，覆盖漏斗与 safe 对照组的数据来源
            return new PatrolEntryResult(entry.getLogicalId(), "rejected", "不是漏洞",
                    tokens, durationMs, parsed, null);
        }
        if (EntryPatrolAnswerParser.VERDICT_NEEDS_REVIEW.equals(verdict)) {
            return new PatrolEntryResult(entry.getLogicalId(), "review", "智能体请求人工复核",
                    tokens, durationMs, parsed, null);
        }
        // 存在漏洞 → 证据护栏（PATROL_EVIDENCE_GAP：论证不足不落库，防 LLM 误报洪水）
        String guardReason = evidenceGuard(parsed);
        if (guardReason != null) {
            return new PatrolEntryResult(entry.getLogicalId(), "review",
                    "PATROL_EVIDENCE_GAP: " + guardReason, tokens, durationMs, parsed, null);
        }
        // TODO-212/PR-E（TODO-217）：对抗复核——独立反驳者会话核结论正确性（与 PoC 门正交）。
        // overturn 只降级复核（ADVERSARIAL_OVERTURN，不删 finding）；sustain 打标；uncertain 不动作。
        String adversarialNote = null;
        if (adversarialRecheckService != null && adversarialRecheckService.isEnabled()) {
            AdversarialRecheckService.RecheckResult recheck = adversarialRecheckService.recheck(
                    config, entry, conclusionSummary(parsed),
                    parsed.getEvidenceRefs().isEmpty() ? null : JSON.toJSONString(parsed.getEvidenceRefs()),
                    coverageFacts != null ? coverageFacts.get(entry.getLogicalId()) : null);
            tokens += recheck.tokens;
            if (recheck.isOverturn()) {
                log.info("[EntryPatrol] 对抗复核推翻一审（降级复核不落库）entry={} missedControl={}",
                        entry.getLogicalId(), recheck.missedControlRef);
                return new PatrolEntryResult(entry.getLogicalId(), "review",
                        "ADVERSARIAL_OVERTURN: " + firstLine(recheck.refutationEvidence),
                        tokens, durationMs, parsed, null);
            }
            if (recheck.isSustain()) {
                adversarialNote = "[对抗复核通过] ";
            }
        }
        Long vulnerabilityId = persistFinding(projectId, entry, parsed);
        return new PatrolEntryResult(entry.getLogicalId(), "confirmed",
                adversarialNote != null ? adversarialNote + parsed.getCategory()
                        + " " + firstLine(parsed.getRiskEvidence())
                        : parsed.getCategory() + " " + firstLine(parsed.getRiskEvidence()),
                tokens, durationMs, parsed, vulnerabilityId);
    }

    /** 对抗复核喂给反驳者的一审结论摘要（不含思考过程——防锚定）。 */
    private static String conclusionSummary(EntryPatrolAnswerParser.Parsed parsed) {
        com.alibaba.fastjson2.JSONObject obj = new com.alibaba.fastjson2.JSONObject();
        obj.put("verdict", parsed.getVerdict());
        obj.put("category", parsed.getCategory());
        obj.put("authz_present", parsed.getAuthzPresent());
        obj.put("authz_layers", parsed.getLayers());
        obj.put("ownership_binding", parsed.getOwnershipBinding());
        obj.put("client_trust_violation", parsed.getClientTrustViolation());
        obj.put("control_effective", parsed.getControlEffective());
        obj.put("risk_evidence", parsed.getRiskEvidence());
        return obj.toJSONString();
    }

    /**
     * PR-H1：逐入口结果行落库（entry_patrol_results）。全 verdict 都写——safe/review
     * 不是 finding（防误报洪泛不落漏洞表）但覆盖漏斗必须可查。结构化论证字段随行存储。
     */
    private boolean persistResult(Long jobId, Long projectId, EntryRecord entry, PatrolEntryResult result) {
        if (jobId == null) {
            return false;
        }
        try {
            EntryPatrolResult row = new EntryPatrolResult();
            row.setJobId(jobId);
            row.setProjectId(projectId);
            row.setLogicalId(entry.getLogicalId());
            row.setFilePath(entry.getFilePath());
            row.setClassName(entry.getClassName());
            row.setMethodName(entry.getMethodName());
            row.setLineNumber(entry.getLine());
            row.setRoute(entry.getRoute());
            row.setHttpMethod(entry.getHttpMethod());
            row.setFramework(entry.getFramework());
            row.setEntryKind(entry.getEntryKind() != null ? entry.getEntryKind().name() : null);
            EntryRecord.ParamProfile profile = entry.getParamProfile();
            if (profile != null) {
                row.setTakesExternalId(profile.isTakesExternalId());
                row.setTakesRoleParam(profile.isTakesRoleParam());
                row.setWriteOperation(profile.isWriteOperation());
                row.setAdminFlavored(profile.isAdminFlavored());
            }
            row.setPriorityScore(entry.getPriorityScore());
            row.setVerdict(result.verdict);
            row.setDetail(truncate(result.detail, 4000));
            EntryPatrolAnswerParser.Parsed parsed = result.parsed;
            if (parsed != null) {
                row.setCategory(emptyToNull(parsed.getCategory()));
                row.setRuleCode(emptyToNull(patrolRuleCode(parsed.getCategory())));
                row.setSeverity(emptyToNull(severityOf(parsed.getCategory())));
                row.setAuthzPresent(emptyToNull(parsed.getAuthzPresent()));
                row.setLayersJson(parsed.getLayers().isEmpty() ? null : JSON.toJSONString(parsed.getLayers()));
                row.setAuthzDetail(truncate(parsed.getAuthzDetail(), 4000));
                row.setOwnershipBinding(emptyToNull(parsed.getOwnershipBinding()));
                row.setClientTrust(emptyToNull(parsed.getClientTrustViolation()));
                row.setControlEffective(emptyToNull(parsed.getControlEffective()));
                row.setRiskEvidence(truncate(parsed.getRiskEvidence(), 60000));
                row.setFixSuggestions(truncate(parsed.getFixSuggestions(), 60000));
                if (!parsed.getComponents().isEmpty()) {
                    row.setComponentsJson(JSON.toJSONString(parsed.getComponents()));
                }
                if (!parsed.getEvidenceRefs().isEmpty()) {
                    row.setEvidenceRefsJson(JSON.toJSONString(parsed.getEvidenceRefs()));
                }
            }
            row.setVulnerabilityId(result.vulnerabilityId);
            row.setTokens(result.tokens);
            row.setDurationMs(result.durationMs);
            patrolResultRepository.save(row);
            return true;
        } catch (Exception e) {
            log.warn("[EntryPatrol] 结果行落库失败 jobId={} entry={} reason={}",
                    jobId, entry.getLogicalId(), e.getMessage());
            return false;
        }
    }

    /**
     * 补跑成功后清理同批次同入口的首轮 failed 旧行（写端自清理）——
     * 仅在新结论行落库成功后调用（否则入口一行不剩，丢覆盖漏斗记录）；
     * 清理失败只告警不阻断，读端 findLatestRowsByJobId 去重兜底。
     */
    private void cleanupSupersededRows(Long jobId, EntryRecord entry) {
        if (jobId == null) {
            return;
        }
        try {
            int removed = patrolResultRepository.deleteSupersededFailedRows(jobId, entry.getLogicalId());
            if (removed > 0) {
                log.info("[EntryPatrol] 补跑成功清理首轮 failed 旧行 jobId={} entry={} removed={}",
                        jobId, entry.getLogicalId(), removed);
            }
        } catch (Exception e) {
            log.warn("[EntryPatrol] failed 旧行清理失败（读端去重兜底）jobId={} entry={} reason={}",
                    jobId, entry.getLogicalId(), e.getMessage());
        }
    }

    private static String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max) + "…(truncated)";
    }

    private static String emptyToNull(String value) {
        return value == null || value.trim().isEmpty() ? null : value;
    }

    /** 巡检合成规则码（漏洞表 slink 与结果行 rule_code 共用同一锚点）。 */
    static String patrolRuleCode(String category) {
        return "entry-patrol-" + category.toLowerCase(Locale.ROOT);
    }

    /**
     * 鉴权族（AUTH_BYPASS/JWT）要求「鉴权不存在 + 层级证据」；
     * IDOR 要求「属主绑定缺失」——鉴权可以存在（用户已登录），但资源属主校验缺失即可确认为漏洞
     * （基准评测 v2 五轮驱动：Agent 有完整证据链但被 authz_present=否 错误拦截）。
     */
    static String evidenceGuard(EntryPatrolAnswerParser.Parsed parsed) {
        if (parsed.getRiskEvidence() == null || parsed.getRiskEvidence().trim().length() < 30) {
            return "risk_evidence 缺失或过短";
        }
        boolean isIdor = "IDOR".equals(parsed.getCategory());
        boolean isAuthzBypass = Arrays.asList("AUTH_BYPASS", "JWT_AUTH_BYPASS")
                .contains(parsed.getCategory());
        if (isIdor) {
            // IDOR：鉴权可能存在（用户已登录），关键是属主绑定缺失
            if (!"否".equals(parsed.getOwnershipBinding())) {
                return "IDOR 要求 ownership_binding=否（属主绑定缺失，实际: "
                        + parsed.getOwnershipBinding() + "）";
            }
            // 需有实质证据（risk_evidence 已由上方 ≥30 字检查覆盖）
        } else if (isAuthzBypass) {
            // 三条通过路径：① 鉴权不存在（authz_present=否）② 鉴权存在但信任客户端输入
            //（client_trust_violation=是，如角色从请求头取——控制存在但可被伪造=绕过）
            // ③ 控制本体无效（control_effective=否）——控制存在但其实现可被伪造/空转：
            //    硬编码随制品公开的签名密钥、可选校验钩子未注入时恒放行（SPI fail-open）、
            //    配置读取为死代码。控制面组件（拦截器/过滤器本体）的缺陷论证走此通道
            //    （2026-11-03 复核行归因：该形态曾无确认通道被误降 review）
            boolean authzAbsent = "否".equals(parsed.getAuthzPresent());
            boolean trustViolation = "是".equals(parsed.getClientTrustViolation());
            boolean controlInvalid = "否".equals(parsed.getControlEffective());
            if (!authzAbsent && !trustViolation && !controlInvalid) {
                return "鉴权绕过要求 authz_present=否 / client_trust=是 / control_effective=否（实际: authz="
                        + parsed.getAuthzPresent() + ", trust=" + parsed.getClientTrustViolation()
                        + ", control=" + parsed.getControlEffective() + "）";
            }
            // 层级证据仅在 authzAbsent 路径要求（trustViolation 路径的控制存在、
            // 问题在信任面——如角色从请求头取——不需要 SecurityConfig 检索证据；
            // controlInvalid 路径的控制实现在入口/组件源码内，risk_evidence 已覆盖论证）
            if (authzAbsent) {
                if (parsed.getLayers().isEmpty()) {
                    return "鉴权绕过类目要求 authz_evidence.layers 非空";
                }
                if (parsed.getLayers().size() == 1 && parsed.getLayers().contains("NOT_FOUND")
                        && parsed.getAuthzDetail().trim().isEmpty()) {
                    return "仅 NOT_FOUND 层且无检索明细（未证明已检索）";
                }
            }
        } else {
            // 非鉴权族（WEAK_PASSWORD/BUSINESS_LOGIC/SESSION_FIXATION/INFORMATION_LEAK）：
            // 三元组信号面（ownership/client_trust/authz）设计时只覆盖鉴权族语义——
            // 口令比较缺陷/竞态条件/金额篡改等逻辑漏洞的信号不在其中。
            // 修正（第9轮）：risk_evidence 已由上方 ≥30 字检查确保实质论证，
            // 非鉴权族不再额外要求三元组信号（Agent 的语义判定即足够）
            boolean hasSignal = "是".equals(parsed.getOwnershipBinding())
                    || "是".equals(parsed.getClientTrustViolation())
                    || "是".equals(parsed.getAuthzPresent());
            if (!hasSignal && parsed.getRiskEvidence().trim().length() < 80) {
                return "非鉴权族且信号不足且论证过短（<80字）——需更强的语义证据";
            }
        }
        return null;
    }

    /** 落库并回传 vulnerabilityId；结构化论证写入 finding.patrolEvidence（随 evidence envelope 持久化）。 */
    private Long persistFinding(Long projectId, EntryRecord entry, EntryPatrolAnswerParser.Parsed parsed) {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setFindingKey("ai-patrol|" + entry.getLogicalId() + "|" + parsed.getCategory());
        finding.setProjectId(projectId);
        finding.setEngine(AnalysisEngineCodes.AI_PATROL);
        finding.setAlgorithmVersion("entry-patrol/1");
        finding.setRuleCode(patrolRuleCode(parsed.getCategory()));
        finding.setType(parsed.getCategory());
        finding.setSeverity(severityOf(parsed.getCategory()));
        finding.setTitle("入口巡检: " + parsed.getCategory() + " @ " + entry.getMethodName());
        finding.setDescription(parsed.getRiskEvidence());
        finding.setRecommendation(parsed.getFixSuggestions());
        finding.setFile(entry.getFilePath());
        finding.setLine(entry.getLine());
        finding.setMethodName(entry.getMethodName());
        finding.setProofStatus(FindingVerdict.CANDIDATE);
        finding.setConfidenceScore(0.6d);
        finding.setPatrolEvidence(patrolEvidenceOf(entry, parsed));
        try {
            Long vulnerabilityId = findingPersistenceService.persist("entry-patrol", finding, null, true);
            writeBackConclusion(vulnerabilityId);
            return vulnerabilityId;
        } catch (Exception e) {
            log.warn("[EntryPatrol] 巡检发现落库失败 entry={} reason={}", entry.getLogicalId(), e.getMessage());
            return null;
        }
    }

    /**
     * PR-H3 列映射前置：巡检行落库即回写 ai_audit_conclusion（扫描漏洞页 AI 结论列
     * 对 LLM 行显示「Agent 确认」而非恒「未审查」——该行本身是 AI 发现，空结论语义不成立）。
     */
    private void writeBackConclusion(Long vulnerabilityId) {
        if (vulnerabilityId == null) {
            return;
        }
        try {
            vulnerabilityRepository.findById(vulnerabilityId).ifPresent(v -> {
                v.setAiAuditConclusion("存在漏洞（入口巡检 Agent 确认）");
                vulnerabilityRepository.save(v);
            });
        } catch (Exception e) {
            log.warn("[EntryPatrol] 结论回写失败 vulnerabilityId={} reason={}", vulnerabilityId, e.getMessage());
        }
    }

    /** §三/§9.2：结构化论证（三元组+层级+缺陷构成+证据引用）——不再折叠进 description。 */
    private static java.util.Map<String, Object> patrolEvidenceOf(EntryRecord entry,
                                                                  EntryPatrolAnswerParser.Parsed parsed) {
        java.util.Map<String, Object> ev = new java.util.LinkedHashMap<String, Object>();
        ev.put("logicalId", entry.getLogicalId());
        ev.put("route", entry.getRoute());
        ev.put("framework", entry.getFramework());
        ev.put("authzPresent", parsed.getAuthzPresent());
        ev.put("layers", parsed.getLayers());
        ev.put("authzDetail", parsed.getAuthzDetail());
        ev.put("ownershipBinding", parsed.getOwnershipBinding());
        ev.put("clientTrustViolation", parsed.getClientTrustViolation());
        if (!parsed.getComponents().isEmpty()) {
            java.util.List<java.util.Map<String, String>> comps =
                    new ArrayList<java.util.Map<String, String>>();
            for (EntryPatrolAnswerParser.DefectComponent c : parsed.getComponents()) {
                java.util.Map<String, String> m = new java.util.LinkedHashMap<String, String>();
                m.put("title", c.getTitle());
                m.put("codeRef", c.getCodeRef());
                m.put("why", c.getWhy());
                comps.add(m);
            }
            ev.put("defectComponents", comps);
        }
        if (!parsed.getEvidenceRefs().isEmpty()) {
            java.util.List<java.util.Map<String, String>> refs =
                    new ArrayList<java.util.Map<String, String>>();
            for (EntryPatrolAnswerParser.EvidenceRef r : parsed.getEvidenceRefs()) {
                java.util.Map<String, String> m = new java.util.LinkedHashMap<String, String>();
                m.put("kind", r.getKind());
                m.put("ref", r.getRef());
                m.put("quote", r.getQuote());
                m.put("note", r.getNote());
                refs.add(m);
            }
            ev.put("evidenceRefs", refs);
        }
        return ev;
    }

    private static String severityOf(String category) {
        if ("AUTH_BYPASS".equals(category) || "JWT_AUTH_BYPASS".equals(category) || "IDOR".equals(category)) {
            return "HIGH";
        }
        if ("INFORMATION_LEAK".equals(category)) {
            return "LOW";
        }
        return "MEDIUM";
    }

    private static String firstLine(String text) {
        if (text == null) {
            return "";
        }
        String trimmed = text.trim();
        int nl = trimmed.indexOf('\n');
        int end = nl > 0 ? Math.min(nl, 80) : Math.min(trimmed.length(), 80);
        return trimmed.substring(0, end);
    }

    static String summary(int total, int confirmed, int rejected, int review,
                          int skipped, int failed, String state,
                          long budgetUsed, Long budgetLimit) {
        JSONObject json = new JSONObject();
        json.put("total", total);
        json.put("confirmed", confirmed);
        json.put("rejected", rejected);
        json.put("review", review);
        json.put("skipped", skipped);
        json.put("failed", failed);
        json.put("state", state);
        // 预算可解释性（设计 §2.3）：budgetUsed = 实际累计；budgetLimit = 快照阈值（null=不限量）
        json.put("budgetUsed", budgetUsed);
        json.put("budgetLimit", budgetLimit);
        return json.toJSONString();
    }
}
