package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentGraphRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.ArchiveSearchTools;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.VulnIntelSearchTools;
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
import com.codeaudit.code_audit_backend.audit.patrol.coverage.LegacyEntryIdentity;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.LinkedHashMap;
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
    private final VulnIntelQueryService vulnIntelQueryService;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    /**
     * 全局旁路默认 true（无提示独立发现的产品语义：巡检是轨道②自主选题的载体，
     * 与轨道①命中复核平行）。项目级闸门（aiAuditEntryPatrolEnabled，NULL 时继承
     * aiAuditEnabled）由 {@link EntryPatrolAutoListener} 判定——手动触发不受限。
     */
    @Value("${ai.audit.entry-patrol.enabled:true}")
    private boolean enabled;

    /**
     * 项目级「已知漏洞指纹定位」pass（无提示独立发现）：批次头部单 Agent 单次执行——
     * 项目名+版本 → search_vuln_intel 情报指纹 → grep_source/read_source_file 源码定位
     * → 直接新建漏洞（engine=AI_PATROL，findingKey 含 CVE 号）。默认开；失败不阻断批次。
     */
    @Value("${ai.audit.entry-patrol.intel-pass-enabled:true}")
    private boolean intelPassEnabled;

    /** 情报 pass 的单 Agent 轮次帽（指纹定位需多轮检索，高于逐入口默认）。 */
    @Value("${ai.audit.entry-patrol.intel-pass-max-turns:14}")
    private int intelPassMaxTurns;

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

    /**
     * 单入口墙钟帽（平台缺陷 #8 修复，gold-diff 实测 2026-11-12）：turn 帽（300s）× maxTurns
     * × 补跑轮在合法路径上叠加，job92 曾跑数小时堵死唯一执行器线程。批次 deadline =
     * 本帽 × ceil(入口数/并发)，join 点有界等待、超时 cancel(true) 中断入口任务
     * （巡检线程在 turn 帽/future.get 处响应中断自然收尾落 failed/review 行）。
     * ≤0 = 禁用（无界 join 旧行为）。
     */
    @Value("${ai.audit.entry-patrol.entry-timeout-seconds:1800}")
    private int entryWallClockSeconds;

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

    /**
     * TODO-227 / W2（INV-P7）：配置文件可发现——归档检索面纳入 yml / yaml / properties / xml，
     * 巡检用户提示词附制品配置清单段（清单为空给「制品内无配置文件」的排除性证据）。
     * 默认 false=检索只扫源码、提示词不变。
     */
    @Value("${ai.audit.entry-patrol.config-discovery-enabled:false}")
    private boolean configDiscoveryEnabled;

    /**
     * TODO-228 / W4-1（INV-P8）：结论校验式收割——巡检 runner 接入末轮收割（末轮保留工具）
     * 与答案格式校验器（终局为叙述体 / 截断 JSON / 工具标签时追加一次有界无工具收割），
     * system prompt 附输出长度预算。默认 false=现状。
     */
    @Value("${ai.audit.entry-patrol.harvest-enabled:false}")
    private boolean harvestEnabled;

    /**
     * TODO-228 / W4-2（INV-P9）：配额熔断——供应商配额耗尽（「已达到 N 小时的使用上限」等）时批次暂停：
     * 命中后未启动的入口不再调用模型、不落 failed 行而记缓审，摘要带 deferred / pauseReason / resumeAt，
     * 作业终态 paused 可续跑。默认 false=现状（逐个记 failed、作业仍记 success）。
     */
    @Value("${ai.audit.entry-patrol.quota-pause-enabled:false}")
    private boolean quotaPauseEnabled;

    /** 缓审结果行的明细前缀（skipped 行；覆盖摘要归入 PROVIDER_QUOTA）。 */
    static final String QUOTA_PAUSE_PREFIX = "QUOTA_PAUSE: ";
    /** 批次摘要里的「配额暂停」标志位（1=暂停；整型而非布尔，原因见 withCoverage）。 */
    static final Integer PAUSED_FLAG = Integer.valueOf(1);

    /**
     * TODO-230 / W6：控制面根因归并——全部缺陷组件都标注为控制面（{@code defect_components[].layer=control}）
     * 的入口，不单独落入口行，挂到一条锚在控制面文件的「根因发现」并累积受影响入口。
     * 默认 false=每个入口各落一行（现状）。
     */
    @Value("${ai.audit.entry-patrol.root-cause-merge-enabled:false}")
    private boolean rootCauseMergeEnabled;

    /**
     * TODO-230 / W7：方法论增量——约束完备性、声明式控制的实际执行路径（并入 system prompt）。
     * 改变全部巡检的提示词，须与基线对拍（基线未识别根因改善且 safe 误报不升）后固化。默认 false=现状。
     */
    @Value("${ai.audit.entry-patrol.methodology-v2-enabled:false}")
    private boolean methodologyV2Enabled;

    /** 批次内的根因发现缓存（rootKey → 根因 finding）：同一根因的后续入口并集受影响入口后幂等刷新。 */
    private final java.util.concurrent.ConcurrentHashMap<String, UnifiedFinding> rootCauseFindings =
            new java.util.concurrent.ConcurrentHashMap<String, UnifiedFinding>();

    /** 巡检结论的格式校验：能解析出结论 schema 即通过（解析失败触发一次格式收割）。 */
    static final java.util.function.Predicate<String> PATROL_ANSWER_VALIDATOR =
            answer -> answer != null && !answer.trim().isEmpty() && isWellFormedPatrolAnswer(answer);

    /** 结论答案是否完整：能解析出结论 schema，且不是靠截断修复才解析成功的。 */
    static boolean isWellFormedPatrolAnswer(String answer) {
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(answer);
        return !parsed.isParseFailed() && !parsed.isTruncated();
    }

    /** 情报 pass 的格式校验：能解析出 findings 数组即通过。 */
    static final java.util.function.Predicate<String> INTEL_ANSWER_VALIDATOR =
            answer -> answer != null && extractIntelFindings(answer) != null;

    /** 输出长度预算（纯程序性——只约束输出形态；与深审提示词同口径）。 */
    static final String OUTPUT_BUDGET_SUFFIX = "\n输出长度预算：最终 JSON 总长 ≤1500 字符"
            + "（risk_evidence ≤300 字，evidence_refs 的 quote 只留关键行，defect_components 只列必要组件），"
            + "确保输出完整闭合不被截断。";

    /** 开关开启时给 runner 装配收割配置；关闭时不碰 runner（现状）。 */
    private void configureHarvest(AgentGraphRunner runner,
                                  java.util.function.Predicate<String> validator) {
        if (harvestEnabled) {
            runner.setFinalTurnHarvest(true);
            runner.setAnswerValidator(validator);
        }
    }

    /** system prompt 的输出长度预算（仅开关开启时追加；技能绑定提示词同样追加）。 */
    private String withOutputBudget(String systemPrompt) {
        return harvestEnabled ? systemPrompt + OUTPUT_BUDGET_SUFFIX : systemPrompt;
    }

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

    /** 项目级情报 pass 的合成条目 logicalId（entry_patrol_results 行锚点）。 */
    static final String INTEL_LOGICAL_ID = "project-intel";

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
        /**
         * TODO-228 / W4-2：配额熔断标志——任一入口返回配额耗尽类错误后置位，后续入口不再调用模型
         * （与 cancelFlag 同位检查；缓审入口记 skipped 行并带 QUOTA_PAUSE 前缀）。
         */
        @Builder.Default
        private final AtomicBoolean quotaPause = new AtomicBoolean(false);
        /**
         * round2 修复（2026-11-17，miss-analysis 杠杆 7）：断点续跑——null/空=全量；
         * 非空=跳过集合内的入口不审（已有语义终态行 confirmed/rejected 的入口，
         * failed/skipped 不入集合可重试）。批次中断后重发只补审未审入口。
         * 字段名沿用，集合里是入口身份键（{@link PatrolEntryKey}：逻辑键 + 文件路径），
         * {@link PatrolCoverage#select} 按同一身份键比对——PHP 的逻辑键只有「类名@方法」，
         * 只按逻辑键会把另一个文件里的同名入口一起跳掉。
         */
        private final java.util.Set<String> skipLogicalIds;
    }

    /**
     * 预算判定（设计 §2.3 三态）：null/0（不限量）恒 false；正数 = 达限熔断。
     */
    static boolean tokenBudgetExceeded(Long tokenBudget, long tokensUsed) {
        return tokenBudget != null && tokenBudget > 0 && tokensUsed >= tokenBudget;
    }

    /**
     * 批次 deadline（#8）：单入口帽 × 并发扇出轮数（ceil(入口数/并发)）——所有轮
     * （主轮+补跑轮）共享同一 deadline。entryWallClockSeconds ≤0 返回 0（禁用=无界）。
     */
    static long batchDeadlineMs(int entryCount, int concurrency, int entryWallClockSeconds) {
        if (entryWallClockSeconds <= 0 || entryCount <= 0) {
            return 0L;
        }
        int waves = (int) Math.ceil(entryCount / (double) Math.max(1, concurrency));
        return System.currentTimeMillis() + entryWallClockSeconds * 1000L * waves;
    }

    /**
     * 有界 join（#8）：逐 future 以「剩余 deadline」等待，超时/过期即 cancel(true) 中断
     * ——入口任务在 turn 帽/future.get/latch 等待处响应中断，经既有异常通道落 failed 行后
     * 线程自然收尾（计数可能在批次 summary 之后异步落账，数据不丢）。deadlineMs ≤0 = 无界
     * 直通（旧行为）。返回被超时取消的任务数。
     */
    static int joinWithDeadline(java.util.List<Future<?>> futures, long deadlineMs, Long jobId) {
        int cancelled = 0;
        for (Future<?> f : futures) {
            if (deadlineMs <= 0) {
                try {
                    f.get();
                } catch (Exception ignored) {
                    // 单任务异常已在任务内计数
                }
                continue;
            }
            long remaining = deadlineMs - System.currentTimeMillis();
            if (remaining <= 0) {
                if (f.cancel(true)) {
                    cancelled++;
                }
                continue;
            }
            try {
                f.get(remaining, java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch (java.util.concurrent.TimeoutException te) {
                if (f.cancel(true)) {
                    cancelled++;
                }
                log.warn("[EntryPatrol] 批次墙钟超时：cancel 入口任务 jobId={}（剩余 {}ms 耗尽）",
                        jobId, remaining);
            } catch (Exception ignored) {
                // 单任务异常已在任务内计数
            }
        }
        return cancelled;
    }

    /** 批次进度回调（jobService 的落库实现 + 会话记录桥消费）。 */
    public interface ProgressReporter {
        void onStart(int total);

        void onEntryDone(String logicalId, String verdict, String detail);

        /**
         * 失败补跑成功——同一入口的结论替换上一次的 failed。计数方必须同时撤回上一次的，否则任务行的
         * 「失败」会比摘要多出补跑成功的条数（作业 184：摘要 failed=0，任务行 failedCount=2）。
         * 默认仍按一次新的完成事件处理。
         */
        default void onEntryRedone(String logicalId, String supersededVerdict, String verdict, String detail) {
            onEntryDone(logicalId, verdict, detail);
        }

        /**
         * 入口清单以外的辅助单元（项目级情报、业务流）有了结论。它们不是入口，不能计入入口的五类计数——
         * 否则五类之和比入口总数多出单元数（作业 184：140 个入口，五类之和 141）。
         * 默认仍走 {@link #onEntryDone}。
         */
        default void onAuxiliaryUnitDone(String logicalId, String verdict, String detail) {
            onEntryDone(logicalId, verdict, detail);
        }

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
        // TODO-227 / W1（INV-P5）：选入走覆盖口径——清单里每个入口必有归宿（已审 / 复用 / 未纳入+原因），
        // 选入清单与原循环同序同成员（门槛 → 复用集合 → 单批上限）
        PatrolCoverage.Selection selection = PatrolCoverage.select(
                entryInventoryService.loadEntries(projectId), floor, cap, options.getSkipLogicalIds());
        // 根因发现缓存按批次作用域（上一批次的受影响入口不带入本批次——本批次是对制品的重新判定）
        rootCauseFindings.clear();
        List<EntryRecord> entries = new ArrayList<EntryRecord>(selection.getSelected());
        reporter.onStart(entries.size());

        String systemPrompt = withOutputBudget(resolveSystemPrompt());
        // TODO-212/PR-C/PR-D（TODO-215/216）：批次级辅助事实预计算（单次会话产出覆盖矩阵 +
        // 注解对照两张表，全批次共享；失败=空表——不注入，走现行为）
        BatchAuxFacts auxFacts = computeAuxFacts(projectId, config, entries);
        // 同一入口（逻辑键 + 文件路径，PatrolEntryKey）在本批出现几次：只出现一次时，补跑成功后才清理它的首轮
        // failed 旧行；同一文件下同逻辑键还有别的变体（路由不同）时不清，清了会连带删掉别的变体的失败行。
        // 按文件区分后，PHP 里同名不同文件的两个入口（逻辑键只有「类名@方法」）各清各的。
        java.util.Map<String, Integer> entryMultiplicity = new java.util.HashMap<String, Integer>();
        for (EntryRecord entry : entries) entryMultiplicity.merge(PatrolEntryKey.of(entry), 1, Integer::sum);
        int concurrency = Math.max(1, Math.min(
                options.getConcurrency() != null ? options.getConcurrency() : defaultConcurrency,
                entries.size()));
        // #8 批次级墙钟：deadline 按 并发扇出 放大单入口帽（≤0 禁用=0 传 joinWithDeadline 走无界旧路径）
        final long batchDeadlineMs = batchDeadlineMs(entries.size(), concurrency, entryWallClockSeconds);
        AtomicLong tokensUsed = new AtomicLong(0);
        AtomicInteger processed = new AtomicInteger(0);
        AtomicInteger confirmed = new AtomicInteger(0);
        AtomicInteger rejected = new AtomicInteger(0);
        AtomicInteger review = new AtomicInteger(0);
        AtomicInteger skipped = new AtomicInteger(0);
        AtomicInteger failed = new AtomicInteger(0);
        // 入口清单以外的辅助单元（项目情报 / 业务流）的结论单独记账，不进入口的五类计数
        AuxiliaryTally auxiliary = new AuxiliaryTally();
        // 已选入但本批未得到判定的入口（入口身份键 PatrolEntryKey → 原因码）：摘要里从 selected 移入未纳入分组。
        // 键带文件路径：PHP 的逻辑键只有「类名@方法」，同名的两个入口一个审了一个没审时只移出没审的那个
        java.util.concurrent.ConcurrentHashMap<String, String> notAudited =
                new java.util.concurrent.ConcurrentHashMap<String, String>();
        // TODO-228 / W4-2：配额熔断——缓审入口数、暂停原因、供应商给出的重置时刻（未知为 null）
        AtomicInteger deferred = new AtomicInteger(0);
        java.util.concurrent.atomic.AtomicReference<String> pauseReason =
                new java.util.concurrent.atomic.AtomicReference<String>(null);
        java.util.concurrent.atomic.AtomicReference<Long> resumeAt =
                new java.util.concurrent.atomic.AtomicReference<Long>(null);
        java.util.concurrent.ConcurrentHashMap<String, EntryRecord> failedEntries =
                new java.util.concurrent.ConcurrentHashMap<String, EntryRecord>();
        CodeParser parser = new DefaultCodeParser();

        // 项目级「已知漏洞指纹定位」先行单元——不依赖入口清单（入口为空也可执行）：
        // 失败/关闭只计数不阻断逐入口巡检；结论走 intelGuard（复用 evidenceGuard +
        // code_ref 硬要求）+ persistIntelFinding（直接新建漏洞行）。
        if (intelPassEnabled && !options.getCancelFlag().get()) {
            PatrolEntryResult intelResult;
            try {
                intelResult = patrolProjectIntel(config, projectId, entries);
            } catch (Exception e) {
                log.warn("[EntryPatrol] INTEL 单元异常（不阻断批次）projectId={}: {}", projectId, e.getMessage());
                intelResult = new PatrolEntryResult(INTEL_LOGICAL_ID, "failed", e.getMessage(), 0);
            }
            tokensUsed.addAndGet(intelResult.tokens);
            persistResult(options.getJobId(), projectId, syntheticIntelEntry(), intelResult);
            auxiliary.intelVerdict = intelResult.verdict;
            reporter.onAuxiliaryUnitDone(INTEL_LOGICAL_ID, intelResult.verdict, "INTEL: " + intelResult.detail);
            reporter.onProgress(processed.incrementAndGet(), entries.size() + 1);
        }

        if (entries.isEmpty()) {
            reporter.onComplete(withAuxiliary(withCoverage(JSONObject.parseObject(summary(0, confirmed.get(),
                    rejected.get(), review.get(), skipped.get(), failed.get(),
                    "无满足优先级的入口（floor=" + floor + "）", tokensUsed.get(), options.getTokenBudget())),
                    selection, notAudited, failed.get(), deferred.get(), pauseReason.get(), resumeAt.get()),
                    auxiliary));
            return;
        }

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
                        notAudited.put(PatrolEntryKey.of(entry), PatrolCoverage.REASON_CANCELLED);
                        int done = processed.incrementAndGet();
                        reporter.onEntryDone(entry.getLogicalId(), "skipped", "已取消");
                        reporter.onProgress(done, entries.size());
                        return;
                    }
                    if (tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get())) {
                        markSkipped(options, entry, TOKEN_BUDGET_CIRCUIT_BREAK + ": 累计 token 达预算上限",
                                skipped, processed, reporter, entries.size(), notAudited);
                        return;
                    }
                    // TODO-228 / W4-2：配额已耗尽（其他入口已命中）——本入口不再调用模型，记缓审
                    if (options.getQuotaPause().get()) {
                        markDeferred(options, entry, pauseReason.get(), skipped, deferred, processed,
                                reporter, entries.size(), notAudited);
                        return;
                    }
                    PatrolEntryResult result;
                    try {
                        result = patrolOne(parser, config, projectId, entry, systemPrompt, auxFacts);
                    } catch (Exception e) {
                        log.warn("[EntryPatrol] 单入口巡检异常 projectId={} entry={} reason={}",
                                projectId, entry.getLogicalId(), e.getMessage());
                        result = new PatrolEntryResult(entry.getLogicalId(), "failed", e.getMessage(), 0);
                    }
                    tokensUsed.addAndGet(result.tokens);
                    if ("failed".equals(result.verdict) && quotaPauseEnabled
                            && com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier
                                    .isQuotaExhausted(result.detail)) {
                        // 配额耗尽：退避重试无效——熔断批次，本入口与后续入口都记缓审而非 failed
                        if (options.getQuotaPause().compareAndSet(false, true)) {
                            pauseReason.compareAndSet(null, briefOf(result.detail));
                            resumeAt.compareAndSet(null,
                                    com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier
                                            .quotaResetAtMillis(result.detail));
                            log.warn("[EntryPatrol] 供应商配额耗尽，批次暂停 jobId={} entry={} reason={}",
                                    options.getJobId(), entry.getLogicalId(), briefOf(result.detail));
                        }
                        markDeferred(options, entry, pauseReason.get(), skipped, deferred, processed,
                                reporter, entries.size(), notAudited);
                        return;
                    }
                    if ("failed".equals(result.verdict)) {
                        failedEntries.put(LegacyEntryIdentity.key(entry), entry);
                    }
                    // TODO-212/PR-I（TODO-221）：已验证防护论证记忆——rejected（safe）或
                    // sustain（对抗通过）且控制存在且有效时，为覆盖该入口的控制条目记录论证
                    if (patrolMemoryService != null && patrolMemoryService.isEnabled()
                            && result.parsed != null && auxFacts.controlsByEntry.containsKey(LegacyEntryIdentity.key(entry))
                            && "是".equals(result.parsed.getAuthzPresent())
                            && "是".equals(result.parsed.getControlEffective())
                            && ("rejected".equals(result.verdict)
                                    || ("confirmed".equals(result.verdict)
                                            && result.detail != null && result.detail.contains("对抗复核通过")))) {
                        String summary = result.parsed.getAuthzDetail() != null
                                ? result.parsed.getAuthzDetail() : result.parsed.getRiskEvidence();
                        for (AuxControl control : auxFacts.controlsByEntry.get(LegacyEntryIdentity.key(entry))) {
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
                markSkipped(options, entry, reason, skipped, processed, reporter, entries.size(), notAudited);
            }
            int mainTimedOut = joinWithDeadline(futures, batchDeadlineMs, options.getJobId());
            if (mainTimedOut > 0) {
                log.warn("[EntryPatrol] 批次墙钟超时：主轮 {} 个入口任务被 cancel（各自中断收尾落行）jobId={}",
                        mainTimedOut, options.getJobId());
            }
            // 批次级失败补跑：LLM 级 3 次尝试只覆盖抛异常；「无答案/解析失败」类 failed
            // （瞬时网络/答案形态问题）在此整入口重派——补跑成功才落新行并回调计数
            for (int round = 0; round < failedEntryRetry && !failedEntries.isEmpty()
                    && !options.getCancelFlag().get()
                    && !options.getQuotaPause().get()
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
                            result = patrolOne(parser, config, projectId, entry, systemPrompt, auxFacts);
                        } catch (Exception e) {
                            log.warn("[EntryPatrol] 补跑仍异常 entry={} reason={}",
                                    entry.getLogicalId(), e.getMessage());
                            return;
                        }
                        tokensUsed.addAndGet(result.tokens);
                        if ("failed".equals(result.verdict)) {
                            return;
                        }
                        failedEntries.remove(LegacyEntryIdentity.key(entry));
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
                        if (persistResult(options.getJobId(), projectId, entry, result)
                                && entryMultiplicity.get(PatrolEntryKey.of(entry)) == 1) {
                            cleanupSupersededRows(options.getJobId(), entry);
                        }
                        reporter.onEntryRedone(result.logicalId, "failed", result.verdict, "补跑: " + result.detail);
                    }));
                }
                int retryTimedOut = joinWithDeadline(retryFutures, batchDeadlineMs, options.getJobId());
                if (retryTimedOut > 0) {
                    log.warn("[EntryPatrol] 批次墙钟超时：补跑轮 {} 个任务被 cancel jobId={}",
                            retryTimedOut, options.getJobId());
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
        List<String> flowDebts = new ArrayList<String>();
        if (flowInventoryEnabled && !options.getCancelFlag().get()
                && !options.getQuotaPause().get()) {
            int dispatched = 0;
            try (ProjectArchiveSession flowSession = ProjectArchiveSession.open(
                    uploadFilePath, config.getFileUuid(), parser)) {
                com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor.Extraction flowExtraction =
                        com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor
                                .extractWithDebts(flowSession, entries);
                flowDebts.addAll(flowExtraction.debts);
                List<com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor.FlowUnit> flows = flowExtraction.flows;
                for (com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor.FlowUnit flow : flows) {
                    if (dispatched >= maxFlowsPerBatch || options.getCancelFlag().get()
                            || tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get())) {
                        String reason = options.getCancelFlag().get() ? "FLOW_CANCELLED"
                                : tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get())
                                        ? TOKEN_BUDGET_CIRCUIT_BREAK : "FLOW_DISPATCH_LIMIT";
                        flowDebts.add(reason + ":" + flow.logicalId);
                        markAuxiliarySkipped(options, syntheticFlowEntry(flow), reason, auxiliary, processed,
                                reporter, entries.size() + flows.size());
                        continue;
                    }
                    dispatched++;
                    PatrolEntryResult result = patrolFlow(config, projectId, flow);
                    tokensUsed.addAndGet(result.tokens);
                    persistResult(options.getJobId(), projectId, syntheticFlowEntry(flow), result);
                    // 业务流单元不是入口：结论单独记账
                    auxiliary.countFlow(result.verdict);
                    int done = processed.incrementAndGet();
                    reporter.onAuxiliaryUnitDone(flow.logicalId, result.verdict, "FLOW: " + result.detail);
                    reporter.onProgress(done, entries.size() + dispatched);
                }
                log.info("[EntryPatrol] FLOW 单元派发 {} / 提取 {} jobId={}",
                        dispatched, flows.size(), options.getJobId());
            } catch (Exception e) {
                flowDebts.add("FLOW_EXTRACTION_OR_EXECUTION_ERROR");
                log.warn("[EntryPatrol] FLOW 单元批次异常（跳过流程巡检）: {}", e.getMessage());
            }
        }

        String summary = summary(entries.size(), confirmed.get(), rejected.get(),
                review.get(), skipped.get(), failed.get(),
                options.getCancelFlag().get() ? "已取消"
                        : (options.getQuotaPause().get() ? "配额耗尽暂停"
                        : (tokenBudgetExceeded(options.getTokenBudget(), tokensUsed.get())
                                ? "token 预算熔断收尾" : "完成")),
                tokensUsed.get(), options.getTokenBudget());
        JSONObject summaryView = JSONObject.parseObject(summary);
        summaryView.put("flowDebts", flowDebts);
        summaryView.put("flowSemanticCoverage", "NOT_MEASURED");
        reporter.onComplete(withAuxiliary(withCoverage(summaryView, selection, notAudited, failed.get(),
                deferred.get(), pauseReason.get(), resumeAt.get()), auxiliary));
    }

    /**
     * 摘要补覆盖口径（{@link PatrolCoverage}）：清单总数 = 本批已审 + 复用 + 未纳入（带原因与清单）；
     * 配额熔断（TODO-228 / W4-2）时附 deferred / paused / pauseReason / resumeAt。
     */
    private static JSONObject withCoverage(JSONObject summaryView, PatrolCoverage.Selection selection,
                                           java.util.Map<String, String> notAudited, int failedCount,
                                           int deferredCount, String pauseReason, Long resumeAt) {
        summaryView.put("deferred", deferredCount);
        if (pauseReason != null) {
            // paused 写整型标志位而非布尔值：fastjson2 2.0.41 对 Map 内 Boolean 值的并发写出不安全
            // （多线程同时 toJSONString 时 true 会写成乱码；2.0.53 起修复）——批末写摘要时其他线程
            // 也在用 fastjson。读侧 getBoolean("paused") 对 1 同样为真。
            summaryView.put("paused", PAUSED_FLAG);
            summaryView.put("pauseReason", pauseReason);
            if (resumeAt != null) {
                summaryView.put("resumeAt", resumeAt);
            }
        }
        summaryView.put("coverage", PatrolCoverage.toJson(selection, notAudited, failedCount, deferredCount));
        return summaryView;
    }

    private static String withCoverage(String summaryJson, PatrolCoverage.Selection selection,
                                       java.util.Map<String, String> notAudited, int failedCount,
                                       int deferredCount, String pauseReason, Long resumeAt) {
        return withCoverage(JSONObject.parseObject(summaryJson), selection, notAudited, failedCount,
                deferredCount, pauseReason, resumeAt).toJSONString();
    }

    /**
     * 标记单入口缓审（TODO-228 / W4-2 配额熔断）：落 skipped 结果行（QUOTA_PAUSE 前缀）+ 缓审计数 +
     * 进度回调。不计 failed——该入口没有得到判定，续跑时重审。
     */
    private void markDeferred(EntryPatrolOptions options, EntryRecord entry, String pauseReason,
                              AtomicInteger skipped, AtomicInteger deferred, AtomicInteger processed,
                              ProgressReporter reporter, int total,
                              java.util.Map<String, String> notAudited) {
        markSkipped(options, entry, QUOTA_PAUSE_PREFIX + (pauseReason != null ? pauseReason : "供应商配额耗尽"),
                skipped, processed, reporter, total, notAudited);
        deferred.incrementAndGet();
    }

    private static String briefOf(String text) {
        if (text == null) {
            return "";
        }
        String flat = text.replace('\n', ' ').replace('\r', ' ');
        return flat.length() <= 160 ? flat : flat.substring(0, 160);
    }

    /** skipped 明细文案 → 覆盖摘要原因码（未知文案归入取消类，保持可见）。 */
    static String skipReasonCode(String reason) {
        if (reason == null) {
            return PatrolCoverage.REASON_CANCELLED;
        }
        if (reason.startsWith(TOKEN_BUDGET_CIRCUIT_BREAK)) {
            return PatrolCoverage.REASON_BUDGET_TOKENS;
        }
        if (reason.startsWith("QUOTA")) {
            return PatrolCoverage.REASON_PROVIDER_QUOTA;
        }
        if (reason.startsWith("DEADLINE") || reason.startsWith("TIME")) {
            return PatrolCoverage.REASON_BUDGET_TIME;
        }
        return PatrolCoverage.REASON_CANCELLED;
    }

    /**
     * 标记单入口 skipped（取消/熔断共用）：落 skipped 结果行 + 计数 + 进度回调——
     * 熔断剩余入口的可解释性（设计 §1：原因 TOKEN_BUDGET_CIRCUIT_BREAK）依赖此行。
     */
    private void markSkipped(EntryPatrolOptions options, EntryRecord entry, String reason,
                             AtomicInteger skipped, AtomicInteger processed,
                             ProgressReporter reporter, int total, java.util.Map<String, String> notAudited) {
        // 已选入却未得到判定：按原因码进覆盖摘要的未纳入分组（业务流合成单元不在清单内，写入无副作用）；
        // 键是入口身份键（逻辑键 + 文件路径），和 PatrolCoverage#toJson 的查法一致
        notAudited.put(PatrolEntryKey.of(entry), skipReasonCode(reason));
        PatrolEntryResult result = new PatrolEntryResult(entry.getLogicalId(), "skipped", reason, 0);
        persistResult(options.getJobId(), options.getProjectId(), entry, result);
        skipped.incrementAndGet();
        int done = processed.incrementAndGet();
        reporter.onEntryDone(entry.getLogicalId(), "skipped", reason);
        reporter.onProgress(done, total);
    }

    /**
     * 业务流单元未派发（单批上限 / 取消 / token 预算）：落 skipped 结果行，结论记入辅助单元账——
     * 与入口的 {@link #markSkipped} 分开，业务流不在入口清单里，不计入口的跳过数，也不进未纳入分组。
     */
    private void markAuxiliarySkipped(EntryPatrolOptions options, EntryRecord unit, String reason,
                                      AuxiliaryTally auxiliary, AtomicInteger processed,
                                      ProgressReporter reporter, int total) {
        PatrolEntryResult result = new PatrolEntryResult(unit.getLogicalId(), "skipped", reason, 0);
        persistResult(options.getJobId(), options.getProjectId(), unit, result);
        auxiliary.countFlow(result.verdict);
        int done = processed.incrementAndGet();
        reporter.onAuxiliaryUnitDone(unit.getLogicalId(), "skipped", reason);
        reporter.onProgress(done, total);
    }

    /**
     * 摘要附上辅助单元的结论（{@code auxiliary.intel} 为情报单元的结论；{@code auxiliary.flows} 为业务流
     * 各结论的条数）。两者都没跑过时不写这个键，摘要与改动前同形。
     */
    private static String withAuxiliary(JSONObject summaryView, AuxiliaryTally auxiliary) {
        JSONObject auxiliaryJson = auxiliary.toJson();
        if (auxiliaryJson != null) {
            summaryView.put("auxiliary", auxiliaryJson);
        }
        return summaryView.toJSONString();
    }

    /**
     * 入口清单以外辅助单元的结论账：项目级情报单元（至多 1 个）与业务流单元（0..N 个）。
     * 摘要顶层的 confirmed / rejected / review / skipped / failed 只数入口，五类之和才等于入口总数。
     */
    static final class AuxiliaryTally {
        private static final String[] FLOW_VERDICTS = {"confirmed", "rejected", "review", "skipped", "failed"};
        private final int[] flows = new int[FLOW_VERDICTS.length];
        private volatile String intelVerdict;

        /** 业务流单元的结论计数（批次尾部串行派发，无需并发容器）。 */
        void countFlow(String verdict) {
            for (int i = 0; i < FLOW_VERDICTS.length; i++) {
                if (FLOW_VERDICTS[i].equals(verdict)) {
                    flows[i]++;
                    return;
                }
            }
            flows[FLOW_VERDICTS.length - 1]++;
        }

        /** 没有任何辅助单元跑过时返回 null。 */
        JSONObject toJson() {
            int flowTotal = 0;
            for (int n : flows) {
                flowTotal += n;
            }
            if (intelVerdict == null && flowTotal == 0) {
                return null;
            }
            JSONObject json = new JSONObject();
            if (intelVerdict != null) {
                json.put("intel", intelVerdict);
            }
            if (flowTotal > 0) {
                JSONObject flowJson = new JSONObject();
                for (int i = 0; i < FLOW_VERDICTS.length; i++) {
                    flowJson.put(FLOW_VERDICTS[i], flows[i]);
                }
                json.put("flows", flowJson);
            }
            return json;
        }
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
                    .register(ArchiveSearchTools.grepSource(session))
                    .register(ArchiveSearchTools.discoverSource(session))
                    .register(ArchiveSearchTools.readSourceFile(session));
            AgentGraphRunner runner = new AgentGraphRunner(
                    new SkillEngineStreamingTurnRunner(skillEngineInvoker), toolbox);
            runner.setMaxToolOutputChars(PiScenePolicy.INSPECTION_TOOL_OUTPUT_MAX_CHARS);
            configureHarvest(runner, PATROL_ANSWER_VALIDATOR);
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
                    null, null);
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
        final String sourceFingerprint;
        final String failureReason;

        BatchAuxFacts(java.util.Map<String, String> coverage, java.util.Map<String, String> contrast,
                      java.util.Map<String, java.util.List<AuxControl>> controlsByEntry) {
            this(coverage, contrast, controlsByEntry, null, null);
        }

        BatchAuxFacts(java.util.Map<String, String> coverage, java.util.Map<String, String> contrast,
                      java.util.Map<String, java.util.List<AuxControl>> controlsByEntry,
                      String sourceFingerprint, String failureReason) {
            this.coverage = coverage != null ? coverage : java.util.Collections.<String, String>emptyMap();
            this.contrast = contrast != null ? contrast : java.util.Collections.<String, String>emptyMap();
            this.controlsByEntry = controlsByEntry != null
                    ? controlsByEntry : java.util.Collections.<String, java.util.List<AuxControl>>emptyMap();
            this.sourceFingerprint = sourceFingerprint;
            this.failureReason = failureReason;
        }

        void requireSource(ProjectArchiveSession session) throws java.io.IOException {
            if (failureReason != null) throw new java.io.IOException(failureReason);
            if (sourceFingerprint != null && !sourceFingerprint.equals(session.verifySourceIdentity().fingerprint()))
                throw new java.io.IOException("LEGACY_AUX_SOURCE_CHANGED");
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
        java.util.Map<String, String> coverage = new java.util.LinkedHashMap<String, String>();
        java.util.Map<String, String> contrast = java.util.Collections.emptyMap();
        java.util.Map<String, java.util.List<AuxControl>> controlsByEntry =
                new java.util.LinkedHashMap<String, java.util.List<AuxControl>>();
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                uploadFilePath, config.getFileUuid(), new DefaultCodeParser())) {
            String fingerprint = session.verifySourceIdentity().fingerprint();
            com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry registry =
                    coverageFactsInjectionEnabled || memoryEnabled
                            ? com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry.extract(session)
                            : com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry.empty();
            if (coverageFactsInjectionEnabled) {
                for (EntryRecord entry : entries) coverage.put(LegacyEntryIdentity.key(entry),
                        "sourceBinding=SOURCE_ONLY sourceFingerprint=" + fingerprint + "\n"
                                + com.codeaudit.code_audit_backend.audit.patrol.coverage.AuthzCoverageFacts.entryFact(entry, registry));
                log.info("[EntryPatrol] 注册路径观察：注册 {} 条，已呈现观察入口 {} / {}",
                        registry.registrations().size(), coverage.size(), entries.size());
            }
            if (memoryEnabled && !registry.isEmpty()) {
                coverage = foldMemoryHints(projectId, session, registry, entries, coverage, controlsByEntry, fingerprint);
            }
            if (contrastInjectionEnabled) {
                contrast = com.codeaudit.code_audit_backend.audit.patrol.coverage.AuthzAnnotationMatrix
                        .variantContrastFacts(com.codeaudit.code_audit_backend.audit.patrol.coverage.AuthzAnnotationMatrix.extract(session, entries));
                log.info("[EntryPatrol] 标注对照：不一致组入口 {} / {}", contrast.size(), entries.size());
            }
            if (!fingerprint.equals(session.verifySourceIdentity().fingerprint()))
                throw new java.io.IOException("LEGACY_AUX_SOURCE_CHANGED");
            return new BatchAuxFacts(coverage, contrast, controlsByEntry, fingerprint, null);
        } catch (Exception e) {
            log.warn("[EntryPatrol] 批次辅助事实来源不可验证（保留失败，不沿用旧材料）: {}", e.getMessage());
            return new BatchAuxFacts(null, null, null, null, "LEGACY_AUX_SOURCE_UNAVAILABLE");
        }
    }

    /** PR-I：记忆提示折叠进覆盖事实（无覆盖事实时提示独立成段），并产出记录侧控制映射。 */
    private java.util.Map<String, String> foldMemoryHints(
            Long projectId, ProjectArchiveSession session,
            com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry registry,
            List<EntryRecord> entries, java.util.Map<String, String> coverage,
            java.util.Map<String, java.util.List<AuxControl>> controlsByEntry, String sourceFingerprint) {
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
                String text = session.readEntryText(file, 512 * 1024);
                hash = text != null ? com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.sha256(
                        text.getBytes(java.nio.charset.StandardCharsets.UTF_8)) : null;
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
                String legacyKey = com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService.controlKey(reg);
                String key = com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService
                        .scopedControlKey(sourceFingerprint, LegacyEntryIdentity.key(entry), reg);
                String hash = hashByControl.get(legacyKey);
                if (hash == null) continue;
                controls.add(new AuxControl(key, reg.sourceRef(), hash));
                if (hint == null) {
                    com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService.MemoryEntry hit =
                            patrolMemoryService.validHit(projectId, key, hash);
                    if (hit != null) {
                        hint = com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService
                                .hintText(hit);
                    }
                }
            }
            controlsByEntry.put(LegacyEntryIdentity.key(entry), controls);
            if (hint != null) {
                String base = merged.get(LegacyEntryIdentity.key(entry));
                merged.put(LegacyEntryIdentity.key(entry), base != null ? base + "\n" + hint : hint);
            }
        }
        log.info("[EntryPatrol] 防护记忆：命中提示入口 {}，可记录控制映射入口 {}",
                merged.size() - coverage.size(), controlsByEntry.size());
        return merged;
    }

    /** 方法论来源：技能绑定优先（SKILL.md 正文），回落内置 prompt。 */
    /** 系统提示词：技能绑定正文或内置基线，开关开启时并入方法论增量（TODO-230 / W7）。 */
    String resolveSystemPrompt() {
        String base = resolveBaseSystemPrompt();
        return methodologyV2Enabled ? EntryPatrolPrompts.applyMethodologyV2(base) : base;
    }

    private String resolveBaseSystemPrompt() {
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
                                        BatchAuxFacts auxFacts) {
        long startedAt = System.currentTimeMillis();
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                uploadFilePath, config.getFileUuid(), parser)) {
            auxFacts.requireSource(session);
            String coverageFact = auxFacts.coverage.get(LegacyEntryIdentity.key(entry));
            String source = session.readEntryText(entry.getFilePath(), MAX_ENTRY_SOURCE_CHARS);
            if (source == null) {
                // round2 修复（miss-analysis 杠杆 3）：大文件超限→按入口锚点行窗口化读取，
                // 不再整条 skipped（实测 Umbraco ContentController.cs 139KB > 24KB 形态）
                source = session.readEntryTextWindowed(
                        entry.getFilePath(), MAX_ENTRY_SOURCE_CHARS, entry.getLine());
            }
            if (source == null) {
                return new PatrolEntryResult(entry.getLogicalId(), "skipped",
                        "入口源码不可得: " + entry.getFilePath(), 0);
            }
            // 预加载关联 Service 源码（在 runner.run 之前——Agent 首轮即可看到 Service 层）；
            // 同时收集单元文件域（入口 + 已解析 Service 文件）供 A5 SAST 只读传感器作用域守门
            java.util.Set<String> unitScopeFiles = new java.util.LinkedHashSet<String>();
            unitScopeFiles.add(entry.getFilePath());
            String serviceText = preloadCalledServices(session, entry.getFilePath(), source, unitScopeFiles);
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
                    .register(ArchiveSearchTools.grepSource(session))
                    .register(ArchiveSearchTools.discoverSource(session))
                    .register(ArchiveSearchTools.readSourceFile(session))
                    .register(SastSensorTools.runSastRules(vulnerabilityRepository, projectId,
                            unitScopeFiles, sensorBudget))
                    .register(SastSensorTools.getFinding(vulnerabilityRepository, projectId,
                            unitScopeFiles, sensorBudget));
            AgentGraphRunner runner = new AgentGraphRunner(
                    new SkillEngineStreamingTurnRunner(skillEngineInvoker), toolbox);
            runner.setMaxToolOutputChars(PiScenePolicy.INSPECTION_TOOL_OUTPUT_MAX_CHARS);
            configureHarvest(runner, PATROL_ANSWER_VALIDATOR);
            NativeAgentOutcome outcome = null;
            for (int attempt = 0; attempt < 3 && outcome == null; attempt++) {
                try {
                    auxFacts.requireSource(session);
                    String userPrompt = EntryPatrolPrompts.projectMetaLine(config)
                            + EntryPatrolPrompts.buildUserPrompt(entry, source, serviceText,
                            coverageFact, auxFacts.contrast.get(LegacyEntryIdentity.key(entry)));
                    if (configDiscoveryEnabled) {
                        userPrompt = com.codeaudit.code_audit_backend.audit.ai.ArtifactConfigSections
                                .append(userPrompt, session);
                    }
                    outcome = runner.run(systemPrompt, userPrompt,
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
            auxFacts.requireSource(session);
            return conclude(projectId, entry, outcome, System.currentTimeMillis() - startedAt,
                    config, coverageFact, session);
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
    private String preloadCalledServices(ProjectArchiveSession session, String entryFilePath,
            String entrySource, java.util.Set<String> resolvedServiceFiles) {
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
            java.util.List<String> resolvedFiles = new java.util.ArrayList<String>();
            for (String className : calledClasses) {
                String implName = className.replace("Service", "ServiceImpl");
                // 先找 Impl 再找接口同名的实现类
                String serviceFile = findServiceFile(session, entryFilePath, implName, className);
                String source = session.readEntryText(serviceFile, MAX_SERVICE_SOURCE_CHARS);
                if (source != null) {
                    if (resolvedServiceFiles != null && serviceFile != null) {
                        resolvedServiceFiles.add(serviceFile);
                    }
                    resolvedFiles.add(serviceFile);
                    sb.append("// ── ").append(className).append(" 实现 ──\n")
                      .append(source).append("\n\n");
                }
            }
            // 命中与否都留痕：预加载落空曾是静默的（查找区分大小写时恒 0 命中，无人察觉）
            log.debug("[EntryPatrol] Service 预加载：入口调用类={}，命中文件={}", calledClasses, resolvedFiles);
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

    /**
     * 在归档中查找 Service 实现文件（先找 Impl 再找同名）。文件名匹配忽略大小写（{@link #isClassFileNamed}）；
     * 同名类可能分散在多个包：优先入口同目录的，全局唯一才跨目录取，多个且都不在入口目录下则不猜——
     * 提示词让模型不必再读，注错源码会直接误导审计。
     */
    private String findServiceFile(ProjectArchiveSession session, String entryFilePath,
                                   String implName, String interfaceName) {
        try {
            for (String candidate : new String[]{implName, interfaceName}) {
                String soleHit = null;
                int hits = 0;
                java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = session.zipEntries();
                while (entries.hasMoreElements()) {
                    java.util.zip.ZipEntry e = entries.nextElement();
                    if (!isClassFileNamed(e.getName(), candidate)) {
                        continue;
                    }
                    if (sameDirectory(entryFilePath, e.getName())) {
                        return e.getName();
                    }
                    hits++;
                    soleHit = e.getName();
                }
                if (hits == 1) {
                    return soleHit;
                }
            }
        } catch (Exception ex) {
            log.debug("[EntryPatrol] Service 文件查找失败: {}", ex.getMessage());
        }
        return null;
    }

    /** 两个归档路径是否在同一目录：目录部分相等，或一方多出前缀（平台解包会剥 zip 顶层目录）。 */
    private static boolean sameDirectory(String a, String b) {
        String dirA = directoryOf(a);
        String dirB = directoryOf(b);
        if (dirA.equalsIgnoreCase(dirB)) {
            return true;
        }
        String lowerA = dirA.toLowerCase(Locale.ROOT);
        String lowerB = dirB.toLowerCase(Locale.ROOT);
        return !lowerA.isEmpty() && !lowerB.isEmpty()
                && (lowerA.endsWith("/" + lowerB) || lowerB.endsWith("/" + lowerA));
    }

    private static String directoryOf(String path) {
        int cut = path.lastIndexOf('/');
        return cut < 0 ? "" : path.substring(0, cut);
    }

    /**
     * 归档条目是否为 {@code <simpleName>.java}（任意目录下，忽略大小写）。
     * 入口源码里抓到的多半是字段名（batchOrderService），而文件名是类名
     * （BatchOrderServiceImpl.java）——只有首字母大小写不同；区分大小写时永远对不上，
     * 预加载曾因此恒为空（2026-10-31 上线至 2026-12-16 修复）。
     */
    private static boolean isClassFileNamed(String entryName, String simpleName) {
        if (entryName == null || simpleName == null || simpleName.isEmpty()) {
            return false;
        }
        String expected = simpleName + ".java";
        int start = entryName.lastIndexOf('/') + 1;
        return entryName.length() - start == expected.length()
                && entryName.regionMatches(true, start, expected, 0, expected.length());
    }

    /**
     * 解析失败的语义映射（gold-diff dev1 r2 生产实测 2026-11-12：单轮墙钟超时 300s 后
     * fullAnswer 是调查叙述（"正在读取配置确认 Secret 默认值…"）而非结论 schema——4 入口
     * 全落 CONCLUSION_UNPARSEABLE/failed。按「不猜测」纪律转 review 而非 failed：调查
     * 部分完成、证据有价值，应转人工复核；answerHead 随行（镜像深审 answerHead 观测）供诊断。
     */
    static PatrolEntryResult unparseableToReview(String logicalId, String marker,
                                                 String fullAnswer, long tokens, long durationMs) {
        String head = fullAnswer == null ? "" : fullAnswer.replace('\n', ' ').trim();
        if (head.length() > 120) {
            head = head.substring(0, 120);
        }
        return new PatrolEntryResult(logicalId, "review",
                marker + "（智能体未收束出结论 schema——常见于单轮墙钟超时/轮预算耗尽，需人工复核）answerHead=" + head,
                tokens, durationMs, null, null);
    }

    private PatrolEntryResult conclude(Long projectId, EntryRecord entry, NativeAgentOutcome outcome,
                                       long durationMs, ProjectConfigDTO config,
                                       String coverageFact,
                                       ProjectArchiveSession session) {
        long tokens = outcome != null ? Math.max(0, outcome.getTokensIn()) + Math.max(0, outcome.getTokensOut()) : 0;
        if (outcome == null || !outcome.hasAnswer() || outcome.getFullAnswer() == null) {
            return new PatrolEntryResult(entry.getLogicalId(), "failed",
                    outcome != null ? outcome.getError() : "无返回", tokens, durationMs, null, null);
        }
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(outcome.getFullAnswer());
        if (parsed.isParseFailed()) {
            return unparseableToReview(entry.getLogicalId(), "CONCLUSION_UNPARSEABLE",
                    outcome.getFullAnswer(), tokens, durationMs);
        }
        if (parsed.isTruncated()) {
            // TODO-228 / W4-1：输出被截断、经有限修复才解析成功——字段可能不完整，保留已解析论证
            // 供复核，但不得据此给出终局（「存在漏洞」尤其不得确认落库）
            return new PatrolEntryResult(entry.getLogicalId(), "review",
                    "OUTPUT_TRUNCATED: 结论 JSON 被截断（已修复解析，字段可能不完整）——需人工复核",
                    tokens, durationMs, parsed, null);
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
                    coverageFact, session == null ? null : sourceFingerprint(session));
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
        if (session != null) {
            try { session.verifySourceIdentity(); }
            catch (java.io.IOException exception) {
                return new PatrolEntryResult(entry.getLogicalId(), "review", "LEGACY_SOURCE_CHANGED_BEFORE_PUBLICATION", tokens, durationMs, parsed, null);
            }
        }
        Long vulnerabilityId = persistFinding(session, projectId, entry, parsed);
        return new PatrolEntryResult(entry.getLogicalId(), "confirmed",
                adversarialNote != null ? adversarialNote + parsed.getCategory()
                        + " " + firstLine(parsed.getRiskEvidence())
                        : parsed.getCategory() + " " + firstLine(parsed.getRiskEvidence()),
                tokens, durationMs, parsed, vulnerabilityId);
    }

    private static String sourceFingerprint(ProjectArchiveSession session) {
        try { return session.verifySourceIdentity().fingerprint(); }
        catch (java.io.IOException exception) { return "SOURCE_UNAVAILABLE"; }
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
     * 清理范围带文件路径：同批次里另一个文件的同名入口（PHP 的逻辑键只有「类名@方法」）的失败行不动。
     */
    private void cleanupSupersededRows(Long jobId, EntryRecord entry) {
        if (jobId == null) {
            return;
        }
        try {
            int removed = patrolResultRepository.deleteSupersededFailedRows(
                    jobId, entry.getLogicalId(), entry.getFilePath());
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
            // IDOR：鉴权可能存在（用户已登录），关键是对象归属未逐对象校验。
            // TODO-230 / W6：改判 object_binding（对象归属是否逐对象与当前主体校验）——
            // 此前判 ownership_binding，模型常把「身份是否服务端派生」填进该字段，正确论证被降复核；
            // 老答案没有 object_binding 时回退 ownership_binding（向后兼容）
            String objectBinding = parsed.getObjectBinding();
            boolean ownerMissing = objectBinding.isEmpty()
                    ? "否".equals(parsed.getOwnershipBinding())
                    : "owner_missing".equals(objectBinding);
            if (!ownerMissing) {
                return "IDOR 要求 object_binding=owner_missing（对象归属未逐对象校验，实际: object_binding="
                        + (objectBinding.isEmpty() ? "(缺省)" : objectBinding) + ", ownership_binding="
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
    private Long persistFinding(ProjectArchiveSession session, Long projectId, EntryRecord entry,
                                 EntryPatrolAnswerParser.Parsed parsed) {
        if (rootCauseMergeEnabled && PatrolRootCauseMerge.isControlOnly(parsed.getComponents())) {
            return persistRootFinding(projectId, entry, parsed);
        }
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
            // round2 修复（miss-analysis 杠杆 4）：论证点名的二级源码文件拆分关联行
            persistSecondaryRefs(session, projectId, entry, parsed, vulnerabilityId);
            return vulnerabilityId;
        } catch (Exception e) {
            log.warn("[EntryPatrol] 巡检发现落库失败 entry={} reason={}", entry.getLogicalId(), e.getMessage());
            return null;
        }
    }

    /**
     * 控制面根因归并落库（TODO-230 / W6）：根因发现锚在「控制面文件 + 类别」——同一控制文件的不同行号、
     * 不同入口归同一条；受影响入口按批次累积（并集后经指纹幂等通道刷新同一行）。位置锚不含行号，
     * 使指纹跨批次稳定。巡检结果行的 vulnerabilityId 仍指向这条根因发现（覆盖视图可回链）。
     */
    private Long persistRootFinding(Long projectId, EntryRecord entry, EntryPatrolAnswerParser.Parsed parsed) {
        try {
            EntryPatrolAnswerParser.DefectComponent control = parsed.getComponents().get(0);
            String controlFile = PatrolRootCauseMerge.controlAnchor(control.getCodeRef());
            String rootKey = "ai-patrol-root|" + controlFile + "|" + parsed.getCategory();
            Map<String, Object> affected = new LinkedHashMap<String, Object>();
            affected.put("logicalId", entry.getLogicalId());
            affected.put("route", entry.getRoute());
            affected.put("httpMethod", entry.getHttpMethod());
            affected.put("methodName", entry.getMethodName());
            affected.put("filePath", entry.getFilePath());
            UnifiedFinding root = rootCauseFindings.compute(rootKey, (key, existing) ->
                    existing != null ? existing : newRootFinding(key, controlFile, parsed, control));
            synchronized (root) {
                Map<String, Object> evidence = root.getPatrolEvidence();
                @SuppressWarnings("unchecked")
                List<Map<String, Object>> previous = (List<Map<String, Object>>) evidence.get("affectedEntries");
                evidence.put("affectedEntries", PatrolRootCauseMerge.unionAffected(previous, affected));
                Long vulnerabilityId = findingPersistenceService.persist("entry-patrol-root", root, null, true);
                writeBackConclusion(vulnerabilityId);
                return vulnerabilityId;
            }
        } catch (Exception e) {
            log.warn("[EntryPatrol] 根因发现归并落库失败 entry={} reason={}", entry.getLogicalId(), e.getMessage());
            return null;
        }
    }

    private static UnifiedFinding newRootFinding(String rootKey, String controlFile,
                                                 EntryPatrolAnswerParser.Parsed parsed,
                                                 EntryPatrolAnswerParser.DefectComponent control) {
        UnifiedFinding root = new UnifiedFinding();
        root.setFindingKey(rootKey);
        root.setEngine(AnalysisEngineCodes.AI_PATROL);
        root.setAlgorithmVersion("entry-patrol/1");
        root.setRuleCode(PatrolRootCauseMerge.ROOT_RULE_CODE);
        root.setType(parsed.getCategory());
        root.setSeverity(severityOf(parsed.getCategory()));
        root.setTitle("控制面根因: " + control.getTitle() + " @ " + controlFile);
        root.setDescription(parsed.getRiskEvidence());
        root.setRecommendation(parsed.getFixSuggestions());
        root.setFile(controlFile);
        root.setMethodName(PatrolRootCauseMerge.ROOT_METHOD_ANCHOR);
        root.setProofStatus(FindingVerdict.CANDIDATE);
        root.setConfidenceScore(0.7d);
        Map<String, Object> evidence = new LinkedHashMap<String, Object>();
        // 整型标志位而非布尔值（fastjson2 2.0.41 对 Map 内 Boolean 的并发写出不安全，见 withCoverage）
        evidence.put("rootCause", Integer.valueOf(1));
        Map<String, Object> component = new LinkedHashMap<String, Object>();
        component.put("title", control.getTitle());
        component.put("codeRef", control.getCodeRef());
        component.put("why", control.getWhy());
        evidence.put("controlComponent", component);
        evidence.put("affectedEntries", new ArrayList<Map<String, Object>>());
        root.setPatrolEvidence(evidence);
        return root;
    }

    /**
     * round2 修复（2026-11-17，miss-analysis 杠杆 4）：巡检把一族问题锚在单入口行（实测
     * xxljob：/jobinfo/update 的 confirmed 论证已覆盖 childJobId 服务层语义，但行锚在
     * JobInfoController.java，台账按文件对账时服务层锚点错位判 FN）。对缺陷组件
     * （defect_components[].code_ref）点到的源码文件追加关联行（至多 3 个，存在性经归档会话
     * 校验防幻影行）；主行语义/指纹不变，关联行仅作锚点富化（标题前缀「入口巡检(关联层)」可辨识）。
     *
     * <p>2026-12-16 起不再按 riskEvidence 论证文字里出现的文件名拆：模型常点名 safe 的同类入口作
     * 正面对照（「同库对照组 X.java:23 实现 owner 比对，本链缺失」），也引用本来正确的控制，按文字
     * 拆会把它们挂上漏洞行。也不认 evidence_refs——code_ref 证据同样会引用「非漏洞点」。</p>
     */
    private void persistSecondaryRefs(ProjectArchiveSession session, Long projectId, EntryRecord entry,
                                      EntryPatrolAnswerParser.Parsed parsed, Long primaryVulnerabilityId) {
        if (session == null || parsed == null) {
            return;
        }
        int emitted = 0;
        for (String hint : chainFileHints(parsed.getComponents(), entry.getFilePath())) {
            if (emitted >= 3) {
                break;
            }
            // 存在性校验：归档会话找不到该文件即丢弃（防 UI/台账幻影行）。
            // 用窗口化读取（流式截断、不抛超限）：readEntryText 对超过上限的文件整读失败返回 null，
            // 源码文件普遍大于探测上限，会把存在的文件也判成不存在
            if (session.readEntryTextWindowed(hint, 256, 1) == null) {
                continue;
            }
            try {
                UnifiedFinding ref = new UnifiedFinding();
                ref.setFindingKey("ai-patrol|" + entry.getLogicalId() + "|" + parsed.getCategory()
                        + "|ref:" + hint);
                ref.setProjectId(projectId);
                ref.setEngine(AnalysisEngineCodes.AI_PATROL);
                ref.setAlgorithmVersion("entry-patrol/1");
                ref.setRuleCode(patrolRuleCode(parsed.getCategory()));
                ref.setType(parsed.getCategory());
                ref.setSeverity(severityOf(parsed.getCategory()));
                ref.setTitle("入口巡检(关联层): " + parsed.getCategory() + " @ "
                        + entry.getMethodName() + " → " + basenameOf(hint));
                ref.setDescription(parsed.getRiskEvidence());
                ref.setRecommendation(parsed.getFixSuggestions());
                ref.setFile(hint);
                ref.setMethodName(entry.getMethodName());
                ref.setProofStatus(FindingVerdict.CANDIDATE);
                ref.setConfidenceScore(0.5d);
                ref.setPatrolEvidence(patrolEvidenceOf(entry, parsed));
                Long refVulnId = findingPersistenceService.persist("entry-patrol", ref, null, true);
                writeBackConclusion(refVulnId);
                emitted++;
            } catch (Exception e) {
                log.debug("[EntryPatrol] 关联层行落库跳过 entry={} hint={} reason={}",
                        entry.getLogicalId(), hint, e.getMessage());
            }
        }
    }

    /** code_ref 里的源码文件部分：Foo.java / app/Bar.java（可带行号，如 Foo.java:12-20、Foo.java#L18）。 */
    private static final java.util.regex.Pattern SOURCE_FILE_IN_REF = java.util.regex.Pattern.compile(
            "\\b([A-Za-z_][\\w./\\\\-]*\\.(?:java|php|cs|go|py|js|ts|kt))\\b");

    /** 纯函数（单测锚点）：缺陷组件点到的源码文件——取 code_ref 的文件部分，按基名去重保序，
     * 排除入口自身文件（入口已有主行）。 */
    static java.util.List<String> chainFileHints(java.util.List<EntryPatrolAnswerParser.DefectComponent> components,
                                                 String entryFilePath) {
        java.util.LinkedHashSet<String> hints = new java.util.LinkedHashSet<String>();
        java.util.Set<String> seen = new java.util.HashSet<String>();
        if (components != null) {
            for (EntryPatrolAnswerParser.DefectComponent component : components) {
                java.util.regex.Matcher m = SOURCE_FILE_IN_REF.matcher(component.getCodeRef());
                if (m.find() && seen.add(basenameOf(m.group(1)).toLowerCase(Locale.ROOT))) {
                    hints.add(m.group(1));
                }
            }
        }
        String entryBasename = basenameOf(entryFilePath);
        java.util.List<String> out = new ArrayList<String>();
        for (String hint : hints) {
            if (!basenameOf(hint).equalsIgnoreCase(entryBasename)) {
                out.add(hint);
            }
        }
        return out;
    }

    private static String basenameOf(String path) {
        if (path == null) {
            return "";
        }
        String p = path.replace('\\', '/');
        int slash = p.lastIndexOf('/');
        return slash >= 0 ? p.substring(slash + 1) : p;
    }

    /**
     * PR-H3 列映射前置：巡检行落库即回写 ai_audit_conclusion（扫描漏洞页 AI 结论列
     * 对 LLM 行显示「Agent 确认」而非恒「未审查」——该行本身是 AI 发现，空结论语义不成立）。
     * TODO-226：改写白名单规范值（{@link PatrolConclusionWriter}）——来源可辨性由
     * discovery_source=LLM 与 rule_code 承担，不再挤占结论列。
     */
    private void writeBackConclusion(Long vulnerabilityId) {
        PatrolConclusionWriter.markConfirmed(vulnerabilityRepository, vulnerabilityId);
    }

    // ───────────────────────── 项目级「已知漏洞指纹定位」pass（intel） ─────────────────────────

    /** 情报 pass 合成条目（结果行锚点，复用 persistResult 全 verdict 落库链）。 */
    private static EntryRecord syntheticIntelEntry() {
        EntryRecord record = new EntryRecord();
        record.setLogicalId(INTEL_LOGICAL_ID);
        record.setClassName("(project)");
        record.setMethodName("known-cve-fingerprint");
        record.setFilePath("(project)");
        record.setLine(0);
        record.setFramework("intel");
        record.setPriorityScore(10);
        return record;
    }

    /**
     * 情报 pass 主体：独立归档会话 → 情报/源码检索工具循环 → 逐条结论守门落库。
     * 与 patrolOne 同款三尝试重试；单 Agent 单次执行（成本可控）。
     */
    private PatrolEntryResult patrolProjectIntel(ProjectConfigDTO config, Long projectId,
                                                 List<EntryRecord> entries) {
        long startedAt = System.currentTimeMillis();
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                uploadFilePath, config.getFileUuid(), new DefaultCodeParser())) {
            com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternLibrary patternLibrary =
                    com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternResolver
                            .resolveForSkill(skillId, patternOverridesEnabled);
            AgentToolbox toolbox = new AgentToolbox()
                    .register(VulnIntelSearchTools.searchVulnIntel(vulnIntelQueryService))
                    .register(ArchiveSearchTools.grepSource(session))
                    .register(ArchiveSearchTools.searchSecurityConfig(session, patternLibrary))
                    .register(ArchiveSearchTools.readSourceFile(session));
            AgentGraphRunner runner = new AgentGraphRunner(
                    new SkillEngineStreamingTurnRunner(skillEngineInvoker), toolbox);
            runner.setMaxToolOutputChars(PiScenePolicy.INSPECTION_TOOL_OUTPUT_MAX_CHARS);
            configureHarvest(runner, INTEL_ANSWER_VALIDATOR);
            NativeAgentOutcome outcome = null;
            for (int attempt = 0; attempt < 3 && outcome == null; attempt++) {
                try {
                    outcome = runner.run(EntryPatrolPrompts.INTEL_SYSTEM_PROMPT,
                            EntryPatrolPrompts.buildIntelUserPrompt(config, entries),
                            PiScenePolicy.forInspection(intelPassMaxTurns), null, null, null);
                } catch (Exception llmEx) {
                    if (attempt == 0) {
                        log.warn("[EntryPatrol] INTEL LLM 调用失败将重试一次 reason={}", llmEx.getMessage());
                        try {
                            Thread.sleep(5000L);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    } else {
                        log.warn("[EntryPatrol] INTEL LLM 调用重试仍失败 reason={}", llmEx.getMessage());
                    }
                }
            }
            return concludeIntel(projectId, outcome, System.currentTimeMillis() - startedAt);
        }
    }

    /**
     * 情报 pass 结论：解析 findings 数组，逐条映射回巡检 JSON 契约（复用
     * EntryPatrolAnswerParser + evidenceGuard），守门通过的直接落库。
     * verdict 聚合规则：任一 confirmed → confirmed；否则任一 review → review；
     * 否则 rejected（含「情报无适配条目」）。
     */
    private PatrolEntryResult concludeIntel(Long projectId, NativeAgentOutcome outcome, long durationMs) {
        long tokens = outcome != null ? Math.max(0, outcome.getTokensIn()) + Math.max(0, outcome.getTokensOut()) : 0;
        if (outcome == null || !outcome.hasAnswer() || outcome.getFullAnswer() == null) {
            return new PatrolEntryResult(INTEL_LOGICAL_ID, "failed",
                    outcome != null ? outcome.getError() : "无返回", tokens, durationMs, null, null);
        }
        JSONArray findings = extractIntelFindings(outcome.getFullAnswer());
        if (findings == null || findings.isEmpty()) {
            return unparseableToReview(INTEL_LOGICAL_ID, "INTEL_CONCLUSION_UNPARSEABLE",
                    outcome.getFullAnswer(), tokens, durationMs);
        }
        int confirmedCnt = 0;
        int reviewCnt = 0;
        StringBuilder cveList = new StringBuilder();
        EntryPatrolAnswerParser.Parsed representative = null;
        Long lastVulnerabilityId = null;
        for (int i = 0; i < findings.size(); i++) {
            JSONObject item = findings.getJSONObject(i);
            if (item == null) {
                continue;
            }
            String cveId = item.getString("cve_id");
            String pkg = item.getString("package");
            String applicable = item.getString("applicable");
            JSONObject patrolShaped = intelItemToPatrolJson(item, applicable);
            EntryPatrolAnswerParser.Parsed parsed =
                    EntryPatrolAnswerParser.parse(patrolShaped.toJSONString());
            if (parsed.isParseFailed()) {
                reviewCnt++;
                continue;
            }
            if (!EntryPatrolAnswerParser.VERDICT_VULNERABLE.equals(parsed.getVerdict())) {
                continue; // 不是漏洞/需复核的条目不进 confirmed 聚合（需复核计入 review）
            }
            String guardReason = intelGuard(parsed);
            if (guardReason != null) {
                reviewCnt++;
                if (cveId != null) {
                    cveList.append(cveId).append("(review:").append(guardReason).append(") ");
                }
                if (representative == null) {
                    representative = parsed;
                }
                continue;
            }
            Long vulnerabilityId = persistIntelFinding(projectId, cveId, pkg, parsed);
            if (vulnerabilityId != null) {
                confirmedCnt++;
                lastVulnerabilityId = vulnerabilityId;
                representative = parsed;
                if (cveId != null) {
                    cveList.append(cveId).append(" ");
                }
            } else {
                reviewCnt++;
            }
        }
        String detail = "CVE 定位: confirmed=" + confirmedCnt + " review=" + reviewCnt
                + (cveList.length() > 0 ? " [" + cveList.toString().trim() + "]" : "");
        String verdict = confirmedCnt > 0 ? "confirmed" : (reviewCnt > 0 ? "review" : "rejected");
        return new PatrolEntryResult(INTEL_LOGICAL_ID, verdict, detail, tokens, durationMs,
                representative, lastVulnerabilityId);
    }

    /** 从 Agent 全文提取 findings 数组（容忍围栏/前后噪声；条目为空时返回 null）。 */
    static JSONArray extractIntelFindings(String fullAnswer) {
        if (fullAnswer == null) {
            return null;
        }
        String text = fullAnswer.trim();
        int braceStart = text.indexOf('{');
        int braceEnd = text.lastIndexOf('}');
        if (braceStart >= 0 && braceEnd > braceStart) {
            try {
                JSONObject root = JSON.parseObject(text.substring(braceStart, braceEnd + 1));
                JSONArray findings = root.getJSONArray("findings");
                if (findings != null) {
                    return findings;
                }
            } catch (Exception ignored) {
                // 整体对象解析失败 → 尝试顶层数组形态
            }
        }
        int bracketStart = text.indexOf('[');
        int bracketEnd = text.lastIndexOf(']');
        if (bracketStart >= 0 && bracketEnd > bracketStart) {
            try {
                return JSON.parseArray(text.substring(bracketStart, bracketEnd + 1));
            } catch (Exception ignored) {
                return null;
            }
        }
        return null;
    }

    /** 情报条目 → 巡检 JSON 契约（applicable→verdict，其余字段同名透传）。 */
    private static JSONObject intelItemToPatrolJson(JSONObject item, String applicable) {
        JSONObject shaped = new JSONObject();
        String verdict = applicable != null && applicable.contains("存在漏洞") ? "存在漏洞"
                : (applicable != null && applicable.contains("不是漏洞") ? "不是漏洞" : "需要人工复核");
        shaped.put("verdict", verdict);
        for (String key : new String[]{"vuln_category", "authz_present", "authz_evidence",
                "ownership_binding", "client_trust_violation", "control_effective",
                "risk_evidence", "defect_components", "evidence_refs", "fix_suggestions"}) {
            if (item.get(key) != null) {
                shaped.put(key, item.get(key));
            }
        }
        return shaped;
    }

    /**
     * 情报 pass 守门：复用 {@link #evidenceGuard}（三元组/论证充分性语义）+
     * code_ref 硬要求——纯情报引用无源码定位的结论一律 review，防「只抄 CVE 编号」
     * 的无证据断言进台账。
     */
    static String intelGuard(EntryPatrolAnswerParser.Parsed parsed) {
        String guard = evidenceGuard(parsed);
        if (guard != null) {
            return guard;
        }
        for (EntryPatrolAnswerParser.EvidenceRef ref : parsed.getEvidenceRefs()) {
            if ("code_ref".equals(ref.getKind())) {
                return null;
            }
        }
        return "INTEL_REQUIRES_CODE_REF: 已知漏洞指纹定位需至少一处制品源码定位证据";
    }

    /** 情报 pass 发现落库（engine=AI_PATROL，findingKey 以 CVE 号去重；file/line 取首个 code_ref）。 */
    private Long persistIntelFinding(Long projectId, String cveId, String pkg,
                                     EntryPatrolAnswerParser.Parsed parsed) {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setFindingKey("ai-patrol|" + INTEL_LOGICAL_ID + "|" + (cveId != null ? cveId : "unknown-cve"));
        finding.setProjectId(projectId);
        finding.setEngine(AnalysisEngineCodes.AI_PATROL);
        finding.setAlgorithmVersion("entry-patrol-intel/1");
        finding.setRuleCode("entry-patrol-known-cve");
        finding.setType(parsed.getCategory());
        finding.setSeverity(severityOf(parsed.getCategory()));
        finding.setTitle("已知漏洞指纹: " + (cveId != null ? cveId : "未知编号") + " " + parsed.getCategory());
        finding.setDescription((cveId != null ? "[" + cveId + "] " : "")
                + (pkg != null && !pkg.trim().isEmpty() ? "[" + pkg + "] " : "")
                + parsed.getRiskEvidence());
        finding.setRecommendation(parsed.getFixSuggestions());
        locateByFirstCodeRef(parsed, finding);
        finding.setProofStatus(FindingVerdict.CANDIDATE);
        finding.setConfidenceScore(0.6d);
        finding.setPatrolEvidence(intelEvidenceOf(cveId, pkg, parsed));
        try {
            Long vulnerabilityId = findingPersistenceService.persist("entry-patrol-intel", finding, null, true);
            writeBackConclusion(vulnerabilityId);
            return vulnerabilityId;
        } catch (Exception e) {
            log.warn("[EntryPatrol] INTEL 发现落库失败 cve={} reason={}", cveId, e.getMessage());
            return null;
        }
    }

    /** 从首个 code_ref 证据（"path#L123"/"path:L123"/"path:123"）提取漏洞行定位。 */
    private static void locateByFirstCodeRef(EntryPatrolAnswerParser.Parsed parsed, UnifiedFinding finding) {
        for (EntryPatrolAnswerParser.EvidenceRef ref : parsed.getEvidenceRefs()) {
            if (!"code_ref".equals(ref.getKind()) || ref.getRef() == null) {
                continue;
            }
            String raw = ref.getRef().trim();
            java.util.regex.Matcher m = CODE_REF_PATTERN.matcher(raw);
            if (m.find()) {
                finding.setFile(m.group(1));
                try {
                    finding.setLine(Integer.parseInt(m.group(2)));
                } catch (NumberFormatException ignored) {
                    // 行号不合法时保留默认值
                }
                finding.setMethodName(raw);
                return;
            }
        }
    }

    private static final java.util.regex.Pattern CODE_REF_PATTERN =
            java.util.regex.Pattern.compile("^(.*?)(?:#L|:L|:)(\\d+)$");

    /** 情报 pass 的结构化论证（intelRef 溯源 + 复用巡检三元组结构）。 */
    private static java.util.Map<String, Object> intelEvidenceOf(String cveId, String pkg,
                                                                 EntryPatrolAnswerParser.Parsed parsed) {
        java.util.Map<String, Object> ev = new java.util.LinkedHashMap<String, Object>();
        ev.put("logicalId", INTEL_LOGICAL_ID);
        java.util.Map<String, String> intelRef = new java.util.LinkedHashMap<String, String>();
        intelRef.put("cveId", cveId);
        intelRef.put("package", pkg);
        ev.put("intelRef", intelRef);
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
