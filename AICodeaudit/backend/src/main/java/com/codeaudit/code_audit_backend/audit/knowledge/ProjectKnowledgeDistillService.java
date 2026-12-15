package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.dto.AiAuditLogDTO;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityAuditPathRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import javax.annotation.PreDestroy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 项目知识蒸馏（工作流 D）：批次 / 巡检完成后的一次单轮 REPORT 场景 LLM 调用——
 * 从已审结论与巡检论证中提取可跨缺陷复用的架构描述性事实，经证据解析与内容守门后写入
 * {@link ProjectKnowledgeService}，供后续缺陷审计确定性注入（「理解一次、处处复用」）。
 *
 * <p>语料由 {@link KnowledgeCorpusDigester} 构建；证据必须能在制品中定位
 * （{@link KnowledgeEvidenceResolver}），制品打不开按失败处理，不得放行；
 * 内容守门见 {@link KnowledgeContentGuard}。知识只加速不裁决。</p>
 *
 * <p>结果与失败全部落事件：{@code KNOWLEDGE_DISTILL_COMPLETED} 的 {@code outcome} 为
 * {@code ACCEPTED / NO_FACTS / ALL_FILTERED / UNPARSEABLE}，逐条处置见 {@code items}；
 * 未执行时记 {@code KNOWLEDGE_DISTILL_SKIPPED}，原因为
 * {@code RUNNING / NO_NEW_CORPUS / DISABLED / SHUTDOWN / QUEUE_FULL / PROJECT_DELETED}。</p>

 * <p>项目可能在蒸馏期间被删除（批末触发的蒸馏要等模型几分钟）：开始前、模型返回后各核对一次项目是否还在，
 * 不在就不入库；写完之后再核对一次，项目已被删除就把这一轮写入的行清掉——项目删除的清理跑在提交后回调里，
 * 早于这次写入，不会再回来收尾。</p>
 *
 * <p>蒸馏请求不带 {@code projectId}：REPORT 单发路径上 projectId 只用于 RAG 检索，
 * 带上会把整段蒸馏提示词当成检索词。</p>
 */
@Service
@Slf4j
public class ProjectKnowledgeDistillService {

    static final int MAX_DEFECTS = 50;
    /** 事件 items 条数上限（提示词要求最多 10 条，留余量）。 */
    static final int MAX_FACTS_PER_RUN = 20;
    /** 对照用的已沉淀知识条数上限（与提示词里带的上限一致）。 */
    static final int EXISTING_KNOWLEDGE_LIMIT = KnowledgeCorpusDigester.EXISTING_KNOWLEDGE_MAX_ROWS;
    static final int MAX_ITEM_TITLE_CHARS = 60;
    static final int MAX_ITEM_DETAIL_CHARS = 160;
    /** 事件 detail_json 落库上限 8000 字符；超出时先缩原始回答、再裁逐条明细。 */
    static final int MAX_EVENT_DETAIL_CHARS = 7600;

    static final String SCENE_KNOWLEDGE_DISTILL = "knowledge_distill";

    static final String OUTCOME_ACCEPTED = "ACCEPTED";
    static final String OUTCOME_NO_FACTS = "NO_FACTS";
    static final String OUTCOME_ALL_FILTERED = "ALL_FILTERED";
    static final String OUTCOME_UNPARSEABLE = "UNPARSEABLE";

    static final String DISPOSITION_ACCEPTED = "ACCEPTED";
    static final String DISPOSITION_FILTER_NO_EVIDENCE = "FILTER_NO_EVIDENCE";
    static final String DISPOSITION_REJECT_EVALUATIVE = "REJECT_EVALUATIVE";
    static final String DISPOSITION_REJECT_BLANK = "REJECT_BLANK";
    static final String DISPOSITION_ERROR = "ERROR";

    static final String SKIP_RUNNING = "RUNNING";
    static final String SKIP_NO_NEW_CORPUS = "NO_NEW_CORPUS";
    static final String SKIP_DISABLED = "DISABLED";
    static final String SKIP_SHUTDOWN = "SHUTDOWN";
    static final String SKIP_QUEUE_FULL = "QUEUE_FULL";
    /** 项目已删除：模型调用前是跳过原因，模型调用后是失败码（失败事件才带得出用量）。 */
    static final String PROJECT_DELETED = "PROJECT_DELETED";

    static final String ERROR_NO_CORPUS = "NO_CORPUS";
    static final String ERROR_ARTIFACT_UNAVAILABLE = "ARTIFACT_UNAVAILABLE";
    static final String ERROR_EMPTY_ANSWER = "EMPTY_ANSWER";
    static final String ERROR_UNPARSEABLE_ANSWER = "UNPARSEABLE_ANSWER";
    static final String ERROR_LLM_FAILED = "LLM_FAILED";
    static final String ERROR_INTERNAL = "INTERNAL_ERROR";

    @Value("${ai.audit.knowledge-distill.enabled:false}")
    private boolean enabled;

    /** 事件里保留的原始回答长度；0 表示不记录。 */
    @Value("${ai.audit.knowledge-distill.raw-answer-log-chars:2000}")
    private int rawAnswerLogChars = 2000;

    @Value("${ai.audit.knowledge-distill.corpus-budget-chars:30000}")
    private int corpusBudgetChars = KnowledgeCorpusDigester.DEFAULT_BUDGET_CHARS;

    @Value("${uploadFilePath:}")
    private String uploadFilePath;

    private final VulnerabilityService vulnerabilityService;
    private final AiAuditLogService aiAuditLogService;
    private final NativeAgentRuntime nativeAgentRuntime;
    private final ProjectKnowledgeService projectKnowledgeService;
    private final EntryPatrolResultRepository entryPatrolResultRepository;
    private final ProjectConfigService projectConfigService;
    private final VulnerabilityAuditPathRepository vulnerabilityAuditPathRepository;
    private final ProjectRepository projectRepository;

    /** 蒸馏专用单线程（队列 2；队满丢弃并记事件——批末低频任务，无需并发）。 */
    private final ThreadPoolExecutor distillExecutor = new ThreadPoolExecutor(
            0, 1, 60L, TimeUnit.SECONDS,
            new LinkedBlockingQueue<Runnable>(2),
            new NamedThreadFactory());

    /** 执行中或排队中的项目（同项目互斥）。 */
    private final Set<Long> activeProjects = ConcurrentHashMap.newKeySet();
    /** 运行期间又收到触发的项目：本轮结束后补跑一次，是否重复由语料签名把关。 */
    private final Set<Long> rerunRequested = ConcurrentHashMap.newKeySet();
    /** 上次完成时的语料签名（按项目；进程内存，重启后会重新蒸馏一次）。 */
    private final Map<Long, String> lastCompletedSignatures = new ConcurrentHashMap<Long, String>();
    private volatile boolean shuttingDown;

    public ProjectKnowledgeDistillService(
            @Autowired(required = false) VulnerabilityService vulnerabilityService,
            @Autowired(required = false) AiAuditLogService aiAuditLogService,
            @Autowired(required = false) NativeAgentRuntime nativeAgentRuntime,
            @Autowired(required = false) ProjectKnowledgeService projectKnowledgeService,
            @Autowired(required = false) EntryPatrolResultRepository entryPatrolResultRepository,
            @Autowired(required = false) ProjectConfigService projectConfigService,
            @Autowired(required = false) VulnerabilityAuditPathRepository vulnerabilityAuditPathRepository,
            @Autowired(required = false) ProjectRepository projectRepository) {
        this.vulnerabilityService = vulnerabilityService;
        this.aiAuditLogService = aiAuditLogService;
        this.nativeAgentRuntime = nativeAgentRuntime;
        this.projectKnowledgeService = projectKnowledgeService;
        this.entryPatrolResultRepository = entryPatrolResultRepository;
        this.projectConfigService = projectConfigService;
        this.vulnerabilityAuditPathRepository = vulnerabilityAuditPathRepository;
        this.projectRepository = projectRepository;
    }

    public boolean isEnabled() {
        return enabled;
    }

    /** 测试缝：单测翻转开关（生产经 @Value 注入）。 */
    void setEnabled(boolean value) {
        this.enabled = value;
    }

    void setRawAnswerLogChars(int value) {
        this.rawAnswerLogChars = value;
    }

    void setCorpusBudgetChars(int value) {
        this.corpusBudgetChars = value;
    }

    /** 该项目是否有蒸馏在执行或排队。 */
    public boolean isRunning(Long projectId) {
        return projectId != null && activeProjects.contains(projectId);
    }

    /** 关闭线程池；应用退出不再被蒸馏线程拖住。 */
    @PreDestroy
    public void shutdown() {
        shuttingDown = true;
        distillExecutor.shutdown();
        try {
            if (!distillExecutor.awaitTermination(5, TimeUnit.SECONDS)) {
                distillExecutor.shutdownNow();
            }
        } catch (InterruptedException e) {
            distillExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    /** 批末异步触发：操作人在调用线程解析（不在异步线程里解析）。 */
    public DistillResult triggerAsync(Long projectId) {
        return triggerAsync(projectId, LogUtils.resolveUsername());
    }

    /**
     * 异步触发（静默失败——蒸馏是加速器不是依赖，不阻塞批次主流程）。
     * 同项目进行中、总开关关闭、应用正在关闭、队列已满时不执行，记 {@code KNOWLEDGE_DISTILL_SKIPPED}。
     */
    public DistillResult triggerAsync(Long projectId, String operator) {
        if (projectId == null) {
            return DistillResult.notAccepted("项目 ID 为空");
        }
        if (shuttingDown) {
            return skip(projectId, operator, SKIP_SHUTDOWN, "应用正在关闭");
        }
        if (!enabled) {
            return skip(projectId, operator, SKIP_DISABLED, "项目知识蒸馏总开关已关闭");
        }
        if (nativeAgentRuntime == null || projectKnowledgeService == null) {
            // 未装配自建 Agent 或知识服务：与现状一致，静默返回
            return DistillResult.notAccepted("自建 Agent 或知识服务未装配，蒸馏不可用");
        }
        if (!activeProjects.add(projectId)) {
            // 运行中又来了触发：本轮结束后补跑，期间新增的审计结论不会丢
            rerunRequested.add(projectId);
            return skip(projectId, operator, SKIP_RUNNING, "同项目的蒸馏正在进行，结束后补跑一次");
        }
        try {
            distillExecutor.execute(() -> runQueued(projectId, operator, false));
        } catch (RejectedExecutionException e) {
            activeProjects.remove(projectId);
            return skip(projectId, operator, shuttingDown ? SKIP_SHUTDOWN : SKIP_QUEUE_FULL, e.getMessage());
        }
        return DistillResult.submitted("已提交，蒸馏在后台执行");
    }

    private void runQueued(Long projectId, String operator, boolean manual) {
        try {
            DistillResult result = distill(projectId, operator, manual);
            if (result.isAccepted()) {
                log.info("[KnowledgeDistill] 蒸馏完成 projectId={} outcome={} factCount={} accepted={} filtered={}",
                        projectId, result.getOutcome(), result.getFactCount(), result.getAcceptedCount(),
                        result.getFilteredCount());
            } else {
                log.warn("[KnowledgeDistill] 蒸馏未产生知识 projectId={} outcome={} message={}",
                        projectId, result.getOutcome(), result.getMessage());
            }
        } catch (Exception e) {
            log.warn("[KnowledgeDistill] 蒸馏失败（忽略）projectId={} reason={}", projectId, e.toString());
        } finally {
            activeProjects.remove(projectId);
            if (rerunRequested.remove(projectId)) {
                triggerAsync(projectId, operator);
            }
        }
    }

    /** 手动触发（项目配置页「重新蒸馏」）：不受语料签名去重限制。 */
    public DistillResult triggerManual(Long projectId, String operator) {
        if (projectId == null) {
            return DistillResult.notAccepted("项目 ID 为空");
        }
        if (!enabled) {
            return DistillResult.notAccepted("项目知识蒸馏总开关已关闭");
        }
        if (nativeAgentRuntime == null || projectKnowledgeService == null) {
            return DistillResult.notAccepted("自建 Agent 或知识服务未装配，蒸馏不可用");
        }
        if (shuttingDown) {
            return DistillResult.notAccepted("应用正在关闭，暂不能蒸馏");
        }
        if (!activeProjects.add(projectId)) {
            return DistillResult.notAccepted("该项目的蒸馏正在进行中，请稍后刷新");
        }
        try {
            distillExecutor.execute(() -> runQueued(projectId, operator, true));
        } catch (RejectedExecutionException e) {
            activeProjects.remove(projectId);
            return DistillResult.notAccepted("蒸馏队列已满，请稍后重试");
        }
        return DistillResult.submitted("已提交，蒸馏在后台执行，完成后自动刷新");
    }

    /**
     * 同步执行（供单测与手动验证）：收集语料 → 单轮蒸馏 → 证据解析与守门入库 → 事件留痕。
     * 预期内的情况都不抛异常，统一以 {@link DistillResult} 返回。
     *
     * @param manual 手动触发不受语料签名去重限制
     */
    public DistillResult distill(Long projectId, String operator, boolean manual) {
        long startedAt = System.currentTimeMillis();
        try {
            return doDistill(projectId, operator, manual, startedAt);
        } catch (Exception e) {
            if (shuttingDown) {
                // 应用关闭中断了运行中的任务：按跳过留痕，不算蒸馏失败
                return skip(projectId, operator, SKIP_SHUTDOWN, "应用关闭，蒸馏中断");
            }
            log.warn("[KnowledgeDistill] 蒸馏异常 projectId={}", projectId, e);
            recordCompleted(projectId, operator, false, ERROR_INTERNAL, "蒸馏执行异常：" + e,
                    new LinkedHashMap<String, Object>(), startedAt, 0L, 0L, null, null);
            return DistillResult.notAccepted("蒸馏执行异常：" + e.getMessage());
        }
    }

    private DistillResult doDistill(Long projectId, String operator, boolean manual, long startedAt) {
        if (shuttingDown) {
            return skip(projectId, operator, SKIP_SHUTDOWN, "应用正在关闭");
        }
        if (projectDeleted(projectId)) {
            // 排队等执行的那几分钟里项目被删：不为已删除的项目收集语料、调模型
            return skip(projectId, operator, PROJECT_DELETED, "项目已删除");
        }
        List<String> warnings = new ArrayList<String>();
        List<VulnerabilityDTO> concluded = collectConcluded(projectId);
        PathCorpus paths = loadPaths(concluded, warnings);
        List<EntryPatrolResult> patrolRows = collectPatrolRows(projectId, warnings);
        KnowledgeCorpusDigester digester = new KnowledgeCorpusDigester(corpusBudgetChars);
        KnowledgeCorpusDigester.Corpus corpus =
                digester.build(patrolRows, paths.audited, paths.active, paths.byId);
        if (corpus.isEmpty()) {
            Map<String, Object> details = baseDetails(operator);
            details.put("concludedDefects", concluded.size());
            details.put("auditedDefects", paths.audited.size());
            details.put("pathRowsWithResult", paths.active.size());
            details.put("patrolRowsTotal", corpus.getPatrolRowsTotal());
            putWarnings(details, warnings);
            return fail(projectId, operator, ERROR_NO_CORPUS, "该项目暂无可蒸馏语料（无已审结论与巡检结果）",
                    details, startedAt);
        }
        Map<String, Object> details = baseDetails(operator);
        details.put("corpusSignature", corpus.getSignature());
        details.put("trackARows", corpus.getTrackARowsUsed());
        details.put("trackBRows", corpus.getTrackBRowsUsed());
        details.put("trackAChars", corpus.getTrackAChars());
        details.put("trackBChars", corpus.getTrackBChars());
        details.put("patrolRowsTotal", corpus.getPatrolRowsTotal());
        details.put("patrolRowsFilteredOut", corpus.getPatrolRowsFilteredOut());
        details.put("trackBDefects", corpus.getTrackBDefects());
        details.put("dedupRows", corpus.getDedupRows());
        details.put("representativeMissing", corpus.getRepresentativeMissing());
        details.put("concludedDefects", concluded.size());
        details.put("auditedDefects", paths.audited.size());
        putWarnings(details, warnings);
        if (!manual && corpus.getSignature().equals(lastCompletedSignatures.get(projectId))) {
            return skip(projectId, operator, SKIP_NO_NEW_CORPUS, "语料与上次完成时相同", details);
        }
        if (nativeAgentRuntime == null || projectKnowledgeService == null) {
            return fail(projectId, operator, ERROR_INTERNAL, "自建 Agent 或知识服务未装配，蒸馏不可用",
                    details, startedAt);
        }
        // 已沉淀知识带进提示词供模型对照：每批审计结束都会再蒸馏，不对照的话同一件事每轮换个标题多出一条
        List<ProjectKnowledge> existing =
                projectKnowledgeService.listActiveDistilled(projectId, EXISTING_KNOWLEDGE_LIMIT);
        details.put("existingKnowledge", existing.size());
        String fileUuid = resolveFileUuid(projectId);
        if (!StringUtils.hasText(fileUuid)) {
            return fail(projectId, operator, ERROR_ARTIFACT_UNAVAILABLE, "项目未配置代码包，证据无法校验",
                    details, startedAt);
        }
        // 制品打不开一律按失败处理：没有可校验的制品，任何事实都不能放行。
        try (KnowledgeEvidenceResolver resolver = KnowledgeEvidenceResolver.open(uploadFilePath, fileUuid)) {
            if (!resolver.isAvailable()) {
                return fail(projectId, operator, ERROR_ARTIFACT_UNAVAILABLE,
                        "项目代码包无法打开（fileUuid=" + fileUuid + "），证据无法校验", details, startedAt);
            }
            String prompt = digester.buildPrompt(projectId, corpus, existing);
            details.put("promptChars", prompt.length());
            // 不带 projectId：REPORT 单发路径上 projectId 只用于 RAG 检索，带上会把整段提示词当成检索词。
            NativeAgentOutcome outcome =
                    nativeAgentRuntime.run(NativeAgentRequest.report(prompt), null);
            long durationMs = System.currentTimeMillis() - startedAt;
            applyOutcome(details, outcome, durationMs);
            if (projectDeleted(projectId)) {
                // 批末触发的蒸馏要等模型几分钟，这期间项目可能被删：删除清理已经跑完，结果不能再入库
                return fail(projectId, operator, PROJECT_DELETED, "项目在蒸馏期间被删除，本轮结果不入库",
                        details, startedAt, outcome);
            }
            if (outcome == null || !StringUtils.hasText(outcome.getFullAnswer())) {
                String error = outcome == null ? null : outcome.getError();
                String errorCode = outcome != null && StringUtils.hasText(outcome.getErrorCode())
                        ? outcome.getErrorCode()
                        : (StringUtils.hasText(error) ? ERROR_LLM_FAILED : ERROR_EMPTY_ANSWER);
                // 模型已经调用过：失败事件同样带出用量
                return fail(projectId, operator, errorCode,
                        StringUtils.hasText(error) ? error : "蒸馏模型未返回内容", details, startedAt, outcome);
            }
            return handleAnswer(projectId, fileUuid, operator, resolver, outcome, corpus, details, startedAt, existing);
        }
    }

    private DistillResult handleAnswer(Long projectId, String fileUuid, String operator,
                                       KnowledgeEvidenceResolver resolver, NativeAgentOutcome outcome,
                                       KnowledgeCorpusDigester.Corpus corpus, Map<String, Object> details,
                                       long startedAt, List<ProjectKnowledge> existingKnowledge) {
        KnowledgeDistillAnswer answer = KnowledgeDistillAnswerParser.parse(outcome.getFullAnswer());
        details.put("jsonPresent", answer.isJsonPresent());
        details.put("rawAnswerHead", rawAnswerHead(outcome.getFullAnswer()));
        if (!answer.isJsonPresent()) {
            return fail(projectId, operator, ERROR_UNPARSEABLE_ANSWER, "模型回答里没有可解析的 JSON 对象",
                    details, startedAt, outcome);
        }
        List<KnowledgeDistillAnswer.DistillFact> facts = answer.getFacts();
        int factCount = Math.min(facts.size(), MAX_FACTS_PER_RUN);
        int accepted = 0;
        int updatedInPlace = 0;
        int evidenceVerified = 0;
        int evidenceTotal = 0;
        Map<String, Integer> reasons = new LinkedHashMap<String, Integer>();
        List<Map<String, Object>> items = new ArrayList<Map<String, Object>>();
        List<KnowledgeDistillAnswer.DistillFact> considered =
                new ArrayList<KnowledgeDistillAnswer.DistillFact>(facts.subList(0, factCount));
        List<KnowledgeEvidenceResolver.FactEvidence> evidences = resolver.resolveAll(considered);
        RestatedKnowledge restated = new RestatedKnowledge(existingKnowledge);
        for (int i = 0; i < factCount; i++) {
            FactOutcome factOutcome = processFact(projectId, fileUuid, considered.get(i), evidences.get(i), restated);
            if (factOutcome.accepted) {
                accepted++;
                if (factOutcome.updatedInPlace) {
                    updatedInPlace++;
                }
            } else {
                bump(reasons, factOutcome.disposition);
            }
            evidenceVerified += factOutcome.evidenceVerified;
            evidenceTotal += factOutcome.evidenceTotal;
            items.add(item(considered.get(i), factOutcome.storedTitle, factOutcome.disposition, factOutcome.detail));
        }
        if (accepted > 0 && projectDeleted(projectId)) {
            // 上一处核对通过之后、写完之前项目被删：删除清理可能已经跑完，这一轮写入的行由这里清掉
            details.put("removedAfterProjectDeletion", projectKnowledgeService.purgeProject(projectId));
            return fail(projectId, operator, PROJECT_DELETED,
                    "项目在入库期间被删除，本轮入库的 " + accepted + " 条已清除", details, startedAt, outcome);
        }
        String outcomeName = accepted > 0 ? OUTCOME_ACCEPTED
                : (factCount == 0 ? OUTCOME_NO_FACTS : OUTCOME_ALL_FILTERED);
        details.put("outcome", outcomeName);
        details.put("factCount", factCount);
        details.put("accepted", accepted);
        details.put("filtered", factCount - accepted);
        details.put("updatedInPlace", updatedInPlace);
        details.put("reasons", reasons);
        details.put("items", items);
        details.put("evidenceVerified", evidenceVerified);
        details.put("evidenceTotal", evidenceTotal);
        // 四种结果都算「完成」：语料没变就不重复花钱；失败不留签名，下次触发会重试
        lastCompletedSignatures.put(projectId, corpus.getSignature());
        long durationMs = System.currentTimeMillis() - startedAt;
        recordCompleted(projectId, operator, true, null, null, details, startedAt,
                outcome.getTokensIn(), outcome.getTokensOut(), outcome.getModel(), outcome.getLlmCalls());
        String message = accepted > 0
                ? "已入库 " + accepted + " 条事实（模型提出 " + factCount + " 条）"
                        + (updatedInPlace > 0 ? "，其中 " + updatedInPlace + " 条是已有知识的就地更新" : "")
                : (factCount == 0 ? "模型没有提取出项目事实" : "模型提出 " + factCount + " 条事实，全部未通过校验");
        return new DistillResult(true, outcomeName, message, factCount, accepted, factCount - accepted, reasons);
    }

    /** 单条事实的处置结果。 */
    private static final class FactOutcome {
        String disposition;
        String detail;
        boolean accepted;
        /** 这条是已有知识的再表述：沿用了那一行的标题与类别，入库时就地更新而不是新增一行。 */
        boolean updatedInPlace;
        /** 就地更新时沿用的标题；新增的条目为 null（显示模型给的标题）。 */
        String storedTitle;
        int evidenceVerified;
        int evidenceTotal;
    }

    /**
     * 本轮事实与已沉淀知识的对应：模型标了 updateOf、或标题与已有知识只差大小写与标点，都算同一条事实的再表述。
     * 同一条已有知识只被第一条对上的事实更新；之后又对上它的按新事实入库，免得同一轮里自己覆盖自己。
     * 只认蒸馏来源的行（清单由 {@code listActiveDistilled} 给出，这里再筛一遍）。
     */
    private static final class RestatedKnowledge {
        private final Map<Long, ProjectKnowledge> byId = new HashMap<Long, ProjectKnowledge>();
        private final Map<String, ProjectKnowledge> byTitle = new HashMap<String, ProjectKnowledge>();
        private final Set<Long> claimed = new HashSet<Long>();

        RestatedKnowledge(List<ProjectKnowledge> existingKnowledge) {
            if (existingKnowledge == null) {
                return;
            }
            for (ProjectKnowledge knowledge : existingKnowledge) {
                if (knowledge == null || knowledge.getId() == null
                        || knowledge.getOrigin() != ProjectKnowledge.Origin.AGENT_DISTILL
                        || !StringUtils.hasText(knowledge.getTitle())) {
                    continue;
                }
                byId.put(knowledge.getId(), knowledge);
                String title = normalizeTitle(knowledge.getTitle());
                if (!title.isEmpty() && !byTitle.containsKey(title)) {
                    byTitle.put(title, knowledge);
                }
            }
        }

        /** 这条事实再表述的那条已有知识；对不上任何一条时为 null。 */
        ProjectKnowledge claim(KnowledgeDistillAnswer.DistillFact fact) {
            ProjectKnowledge target = fact.getUpdateOf() != null ? byId.get(fact.getUpdateOf()) : null;
            if (target == null) {
                target = byTitle.get(normalizeTitle(fact.getTitle()));
            }
            if (target == null || !claimed.add(target.getId())) {
                return null;
            }
            return target;
        }

        /** 标题的比对键：去掉大小写、空白与标点，只留字母和数字（含汉字）。 */
        private static String normalizeTitle(String title) {
            if (title == null) {
                return "";
            }
            return title.toLowerCase(java.util.Locale.ROOT).replaceAll("[^\\p{L}\\p{N}]+", "");
        }
    }

    /**
     * 逐条处置，顺序：标题或正文为空 → 没有证据 → 内容守门 → 证据定位 → 写入。
     * 处置码与方案一致：ACCEPTED / FILTER_NO_EVIDENCE / FILTER_EVIDENCE_* / REJECT_EVALUATIVE / REJECT_BLANK / ERROR。
     */
    private FactOutcome processFact(Long projectId, String fileUuid, KnowledgeDistillAnswer.DistillFact fact,
                                    KnowledgeEvidenceResolver.FactEvidence evidence, RestatedKnowledge restated) {
        FactOutcome outcome = new FactOutcome();
        outcome.disposition = DISPOSITION_ERROR;
        if (!StringUtils.hasText(fact.getTitle()) || !StringUtils.hasText(fact.getContent())) {
            outcome.disposition = DISPOSITION_REJECT_BLANK;
            outcome.detail = "标题或正文为空";
            return outcome;
        }
        if (fact.getEvidence().isEmpty()) {
            outcome.disposition = DISPOSITION_FILTER_NO_EVIDENCE;
            outcome.detail = "事实没有带证据引用";
            return outcome;
        }
        KnowledgeContentGuard.Verdict verdict =
                KnowledgeContentGuard.evaluate(fact.getTitle(), fact.getContent());
        if (verdict.isRejected()) {
            outcome.disposition = DISPOSITION_REJECT_EVALUATIVE;
            outcome.detail = verdict.summary();
            return outcome;
        }
        outcome.evidenceTotal = evidence.getEvidences().size();
        outcome.detail = evidence.detail();
        if (!evidence.isVerified()) {
            outcome.disposition = evidence.rejectionCode();
            return outcome;
        }
        outcome.evidenceVerified = evidence.verifiedCount();
        ProjectKnowledge restates = restated.claim(fact);
        try {
            outcome.accepted = recordFact(projectId, fileUuid, fact, evidence, restates);
        } catch (Exception e) {
            log.warn("[KnowledgeDistill] 事实入库异常 projectId={} title={}", projectId, fact.getTitle(), e);
            outcome.detail = evidence.detail() + "；写入异常：" + e;
            return outcome;
        }
        if (outcome.accepted) {
            outcome.disposition = DISPOSITION_ACCEPTED;
            if (restates != null) {
                outcome.updatedInPlace = true;
                outcome.storedTitle = restates.getTitle();
                outcome.detail = "与已有知识 #" + restates.getId() + " 是同一件事，已就地更新；" + evidence.detail();
            }
        } else {
            outcome.detail = evidence.detail() + "；写入守门拒收";
        }
        return outcome;
    }

    /**
     * restates 非空表示这条事实是那一行的再表述：沿用它的标题与类别，{@code record} 按
     * （项目、类别、标题）找到它并就地更新，不会多出一行。
     */
    private boolean recordFact(Long projectId, String fileUuid, KnowledgeDistillAnswer.DistillFact fact,
                               KnowledgeEvidenceResolver.FactEvidence evidence, ProjectKnowledge restates) {
        ProjectKnowledge knowledge = new ProjectKnowledge();
        knowledge.setProjectId(projectId);
        knowledge.setKind(restates != null ? restates.getKind() : resolveKind(fact.getKind()));
        knowledge.setTitle(restates != null ? restates.getTitle() : fact.getTitle());
        knowledge.setContent(fact.getContent());
        // 证据引用保留模型原样输出；定位结果写 sourceFile / fileHash
        knowledge.setEvidenceRefs(JSON.toJSONString(fact.getEvidence()));
        knowledge.setOrigin(ProjectKnowledge.Origin.AGENT_DISTILL);
        knowledge.setScanFileUuid(fileUuid);
        knowledge.setConfidence(fact.getConfidence());
        KnowledgeEvidenceResolver.Resolution verified = evidence.firstVerified();
        knowledge.setSourceFile(verified.getSourceFile());
        knowledge.setFileHash(verified.getSha256());
        return projectKnowledgeService.record(knowledge);
    }

    /**
     * 项目是否已被删除。未装配项目仓储、查询出错都按「还在」处理：
     * 判成已删除会清掉一个在用项目的知识，判成还在最坏只是给已删除的项目多留一轮结果。
     */
    private boolean projectDeleted(Long projectId) {
        if (projectRepository == null || projectId == null) {
            return false;
        }
        try {
            return !projectRepository.existsById(projectId);
        } catch (Exception e) {
            log.warn("[KnowledgeDistill] 项目是否已删除查不出来（按未删除继续）projectId={}：{}",
                    projectId, e.getMessage());
            return false;
        }
    }

    // ── 结果载体 ──────────────────────────────────────────────

    /** 一次触发或一次蒸馏的结果。 */
    public static final class DistillResult {
        private final boolean accepted;
        private final String outcome;
        private final String message;
        private final int factCount;
        private final int acceptedCount;
        private final int filteredCount;
        private final Map<String, Integer> reasons;

        private DistillResult(boolean accepted, String outcome, String message, int factCount,
                              int acceptedCount, int filteredCount, Map<String, Integer> reasons) {
            this.accepted = accepted;
            this.outcome = outcome;
            this.message = message;
            this.factCount = factCount;
            this.acceptedCount = acceptedCount;
            this.filteredCount = filteredCount;
            this.reasons = reasons;
        }

        static DistillResult submitted(String message) {
            return new DistillResult(true, "SUBMITTED", message, 0, 0, 0, new LinkedHashMap<String, Integer>());
        }

        static DistillResult notAccepted(String message) {
            return new DistillResult(false, null, message, 0, 0, 0, new LinkedHashMap<String, Integer>());
        }

        /** 提交被接受、或蒸馏正常完成（含 NO_FACTS / ALL_FILTERED）时为 true。 */
        public boolean isAccepted() {
            return accepted;
        }

        public String getOutcome() {
            return outcome;
        }

        public String getMessage() {
            return message;
        }

        public int getFactCount() {
            return factCount;
        }

        public int getAcceptedCount() {
            return acceptedCount;
        }

        public int getFilteredCount() {
            return filteredCount;
        }

        public Map<String, Integer> getReasons() {
            return reasons;
        }
    }

    // ── 语料收集 ──────────────────────────────────────────────

    /** 路径表语料：进入缺陷轨道的缺陷 + 它们的 active 路径行 + 按 ID 补取的代表路径。 */
    private static final class PathCorpus {
        /** 带结论、路径表有非空结果的缺陷，最新在前，最多 {@link #MAX_DEFECTS} 条。 */
        final List<VulnerabilityDTO> audited = new ArrayList<VulnerabilityDTO>();
        final List<VulnerabilityAuditPath> active = new ArrayList<VulnerabilityAuditPath>();
        final Map<Long, VulnerabilityAuditPath> byId = new HashMap<Long, VulnerabilityAuditPath>();
    }

    /** 带结论的缺陷，最新在前（从列表尾部向前取）。 */
    private List<VulnerabilityDTO> collectConcluded(Long projectId) {
        List<VulnerabilityDTO> concluded = new ArrayList<VulnerabilityDTO>();
        if (vulnerabilityService == null) {
            return concluded;
        }
        List<VulnerabilityDTO> all = vulnerabilityService.getVulnerabilitiesByProjectId(projectId);
        if (all == null) {
            return concluded;
        }
        for (int i = all.size() - 1; i >= 0; i--) {
            VulnerabilityDTO v = all.get(i);
            if (v != null && v.getId() != null && StringUtils.hasText(v.getAiAuditConclusion())) {
                concluded.add(v);
            }
        }
        return concluded;
    }

    /**
     * 缺陷轨道的候选：带结论的缺陷里，「路径表有非空结果」的最新 {@link #MAX_DEFECTS} 条。
     * 先排除没有路径结果的、再取上限——反过来上限会作用在过滤之前：项目 62 最新的 50 条带结论缺陷
     * 路径结果全空（needs_review / paused），101 条有真实论证的缺陷一条也进不了语料。
     * 筛选取数失败时退回「最新 50 条带结论者」（过滤后可能为空），并记告警。
     */
    private List<VulnerabilityDTO> selectTrackB(List<VulnerabilityDTO> concluded, List<String> warnings) {
        if (concluded.size() <= MAX_DEFECTS) {
            return concluded;
        }
        try {
            List<Long> candidateIds = new ArrayList<Long>();
            for (VulnerabilityDTO defect : concluded) {
                candidateIds.add(defect.getId());
            }
            Set<Long> withResult = new HashSet<Long>(
                    vulnerabilityAuditPathRepository.findVulnerabilityIdsWithResult(candidateIds));
            List<VulnerabilityDTO> selected = new ArrayList<VulnerabilityDTO>();
            for (VulnerabilityDTO defect : concluded) {
                if (withResult.contains(defect.getId())) {
                    selected.add(defect);
                    if (selected.size() >= MAX_DEFECTS) {
                        break;
                    }
                }
            }
            return selected;
        } catch (Exception e) {
            warnings.add("路径结果筛选失败：" + e.getMessage());
            log.warn("[KnowledgeDistill] 路径结果筛选失败（退回最新 50 条带结论缺陷）：{}", e.getMessage());
            return new ArrayList<VulnerabilityDTO>(concluded.subList(0, MAX_DEFECTS));
        }
    }

    /**
     * 定向加载：只查进入缺陷轨道的缺陷的 active 路径行。不做全量查询——
     * {@code findByProjectIdAndActiveTrue} 在大项目上会加载数千行、数十 MB 文本。
     */
    private PathCorpus loadPaths(List<VulnerabilityDTO> concluded, List<String> warnings) {
        PathCorpus corpus = new PathCorpus();
        if (vulnerabilityAuditPathRepository == null || concluded.isEmpty()) {
            return corpus;
        }
        List<VulnerabilityDTO> audited = selectTrackB(concluded, warnings);
        corpus.audited.addAll(audited);
        if (audited.isEmpty()) {
            return corpus;
        }
        try {
            List<Long> ids = new ArrayList<Long>();
            for (VulnerabilityDTO defect : audited) {
                ids.add(defect.getId());
            }
            List<VulnerabilityAuditPath> withResult = KnowledgeCorpusDigester.pathsWithResult(
                    vulnerabilityAuditPathRepository.findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(ids));
            corpus.active.addAll(withResult);
            for (VulnerabilityAuditPath path : withResult) {
                if (path.getId() != null) {
                    corpus.byId.put(path.getId(), path);
                }
            }
            // 派生行只存桩：完整论证在代表路径上，代表路径常不在本批缺陷自己的路径行里
            Set<Long> missing = KnowledgeCorpusDigester.missingRepresentativeIds(withResult);
            if (!missing.isEmpty()) {
                for (VulnerabilityAuditPath representative : vulnerabilityAuditPathRepository.findAllById(missing)) {
                    if (representative != null && representative.getId() != null) {
                        corpus.byId.put(representative.getId(), representative);
                    }
                }
            }
        } catch (Exception e) {
            warnings.add("路径表读取失败：" + e.getMessage());
            log.warn("[KnowledgeDistill] 路径语料读取失败（按空继续）：{}", e.getMessage());
            corpus.active.clear();
            corpus.byId.clear();
        }
        return corpus;
    }

    /**
     * 最近一次成功收尾（success，或同为终态的 partial）的巡检任务的结果行；
     * 失败 / 取消 / 暂停的批次行不是终态结论。
     */
    private List<EntryPatrolResult> collectPatrolRows(Long projectId, List<String> warnings) {
        if (entryPatrolResultRepository == null) {
            return new ArrayList<EntryPatrolResult>();
        }
        try {
            List<EntryPatrolResult> rows = entryPatrolResultRepository.findLatestSuccessJobResultsByProject(
                    projectId, java.util.Arrays.asList(
                            EntryPatrolJob.JobStatus.success, EntryPatrolJob.JobStatus.partial));
            return rows != null ? rows : new ArrayList<EntryPatrolResult>();
        } catch (Exception e) {
            warnings.add("巡检语料读取失败：" + e.getMessage());
            log.warn("[KnowledgeDistill] 巡检语料读取失败（按空继续）projectId={}：{}", projectId, e.getMessage());
            return new ArrayList<EntryPatrolResult>();
        }
    }

    // ── 事件 ──────────────────────────────────────────────────

    private DistillResult skip(Long projectId, String operator, String reason, String note) {
        return skip(projectId, operator, reason, note, null);
    }

    private DistillResult skip(Long projectId, String operator, String reason, String note,
                               Map<String, Object> extraDetails) {
        Map<String, Object> details = extraDetails != null
                ? new LinkedHashMap<String, Object>(extraDetails) : baseDetails(operator);
        details.put("reason", reason);
        if (note != null) {
            details.put("note", note);
        }
        AiAuditLogRecord record = AiAuditLogRecord.of(AiAuditLogEventType.KNOWLEDGE_DISTILL_SKIPPED,
                        AiAuditLogEventType.STATUS_SKIPPED)
                .operator(operator)
                .projectId(projectId)
                .scene(SCENE_KNOWLEDGE_DISTILL);
        for (Map.Entry<String, Object> entry : fitDetails(details).entrySet()) {
            record = record.detail(entry.getKey(), entry.getValue());
        }
        record(record);
        log.info("[KnowledgeDistill] 跳过蒸馏 projectId={} reason={} note={}", projectId, reason, note);
        return new DistillResult(false, reason, "蒸馏未执行：" + note, 0, 0, 0, new LinkedHashMap<String, Integer>());
    }

    private DistillResult fail(Long projectId, String operator, String errorCode, String message,
                               Map<String, Object> details, long startedAt) {
        return fail(projectId, operator, errorCode, message, details, startedAt, null);
    }

    private DistillResult fail(Long projectId, String operator, String errorCode, String message,
                               Map<String, Object> details, long startedAt, NativeAgentOutcome outcome) {
        boolean called = outcome != null;
        return recordCompleted(projectId, operator, false, errorCode, message, details, startedAt,
                called ? outcome.getTokensIn() : 0L, called ? outcome.getTokensOut() : 0L,
                called ? outcome.getModel() : null, called ? Integer.valueOf(outcome.getLlmCalls()) : null);
    }

    private DistillResult recordCompleted(Long projectId, String operator, boolean success, String errorCode,
                                          String errorMessage, Map<String, Object> details, long startedAt,
                                          long tokensIn, long tokensOut, String model, Integer llmCalls) {
        details.put("durationMs", System.currentTimeMillis() - startedAt);
        details.put("tokensIn", tokensIn);
        details.put("tokensOut", tokensOut);
        details.put("model", model);
        details.put("llmCalls", llmCalls == null ? 0 : llmCalls);
        AiAuditLogRecord record = AiAuditLogRecord.of(
                        AiAuditLogEventType.KNOWLEDGE_DISTILL_COMPLETED,
                        success ? AiAuditLogEventType.STATUS_SUCCESS : AiAuditLogEventType.STATUS_FAILED)
                .operator(operator)
                .projectId(projectId)
                .scene(SCENE_KNOWLEDGE_DISTILL)
                .durationMs(System.currentTimeMillis() - startedAt)
                .llmCalls(llmCalls == null ? 0 : llmCalls)
                .modelName(model);
        if (!success) {
            record = record.error(errorCode, KnowledgeContentGuard.clip(errorMessage, 500));
            details.put("outcome", "FAILED");
        }
        Map<String, Object> fitted = fitDetails(details);
        for (Map.Entry<String, Object> entry : fitted.entrySet()) {
            record = record.detail(entry.getKey(), entry.getValue());
        }
        record(record);
        if (!success) {
            log.warn("[KnowledgeDistill] 蒸馏失败 projectId={} errorCode={} message={}", projectId, errorCode, errorMessage);
        }
        return DistillResult.notAccepted(errorMessage == null ? "蒸馏失败：" + errorCode : errorMessage);
    }

    private void applyOutcome(Map<String, Object> details, NativeAgentOutcome outcome, long durationMs) {
        if (outcome == null) {
            return;
        }
        if (StringUtils.hasText(outcome.getError())) {
            details.put("error", outcome.getError());
        }
        if (StringUtils.hasText(outcome.getErrorCode())) {
            details.put("errorCode", outcome.getErrorCode());
        }
        details.put("outcomeDurationMs", durationMs);
    }

    private Map<String, Object> baseDetails(String operator) {
        Map<String, Object> details = new LinkedHashMap<String, Object>();
        details.put("operator", operator);
        return details;
    }

    private static void putWarnings(Map<String, Object> details, List<String> warnings) {
        if (!warnings.isEmpty()) {
            details.put("warnings", warnings);
        }
    }

    private String rawAnswerHead(String fullAnswer) {
        if (rawAnswerLogChars <= 0 || fullAnswer == null) {
            return null;
        }
        return fullAnswer.length() <= rawAnswerLogChars ? fullAnswer : fullAnswer.substring(0, rawAnswerLogChars);
    }

    private static Map<String, Object> item(KnowledgeDistillAnswer.DistillFact fact, String storedTitle,
                                            String disposition, String detail) {
        Map<String, Object> item = new LinkedHashMap<String, Object>();
        // 就地更新的条目显示库里沿用的标题，而不是模型这一轮的另一种说法
        item.put("title", KnowledgeContentGuard.clip(
                storedTitle != null ? storedTitle : fact.getTitle(), MAX_ITEM_TITLE_CHARS));
        item.put("kind", resolveKind(fact.getKind()).name());
        item.put("disposition", disposition);
        if (detail != null) {
            item.put("detail", KnowledgeContentGuard.clip(detail, MAX_ITEM_DETAIL_CHARS));
        }
        return item;
    }

    private static void bump(Map<String, Integer> reasons, String disposition) {
        Integer count = reasons.get(disposition);
        reasons.put(disposition, count == null ? 1 : count + 1);
    }

    /** 事件明细总量控制在 detail_json 落库上限内：先缩原始回答，再裁逐条明细、减少条数。 */
    @SuppressWarnings("unchecked")
    static Map<String, Object> fitDetails(Map<String, Object> details) {
        Map<String, Object> fitted = new LinkedHashMap<String, Object>(details);
        if (sizeOf(fitted) <= MAX_EVENT_DETAIL_CHARS) {
            return fitted;
        }
        String head = (String) fitted.get("rawAnswerHead");
        while (head != null && sizeOf(fitted) > MAX_EVENT_DETAIL_CHARS) {
            int next = head.length() / 2;
            if (next < 200) {
                fitted.remove("rawAnswerHead");
                head = null;
            } else {
                head = head.substring(0, next);
                fitted.put("rawAnswerHead", head);
            }
        }
        if (sizeOf(fitted) <= MAX_EVENT_DETAIL_CHARS) {
            return fitted;
        }
        List<Map<String, Object>> items = (List<Map<String, Object>>) fitted.get("items");
        if (items == null) {
            return fitted;
        }
        List<Map<String, Object>> trimmed = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> item : items) {
            Map<String, Object> copy = new LinkedHashMap<String, Object>(item);
            if (copy.get("detail") != null) {
                copy.put("detail", KnowledgeContentGuard.clip(String.valueOf(copy.get("detail")), 60));
            }
            trimmed.add(copy);
        }
        fitted.put("items", trimmed);
        while (sizeOf(fitted) > MAX_EVENT_DETAIL_CHARS && trimmed.size() > 1) {
            trimmed.remove(trimmed.size() - 1);
        }
        fitted.put("itemsTruncated", Boolean.valueOf(trimmed.size() < items.size()));
        return fitted;
    }

    private static int sizeOf(Map<String, Object> details) {
        return JSON.toJSONString(details).length();
    }

    private void record(AiAuditLogRecord record) {
        if (aiAuditLogService == null) {
            return;
        }
        try {
            aiAuditLogService.record(record);
        } catch (Exception e) {
            log.warn("[KnowledgeDistill] 事件留痕失败 projectId={}：{}", record.getProjectId(), e.getMessage());
        }
    }

    /**
     * 该项目最近一次蒸馏（完成或跳过）的事件摘要，供接口展示；没有记录返回 null。
     */
    public Map<String, Object> lastRun(Long projectId) {
        if (aiAuditLogService == null || projectId == null) {
            return null;
        }
        try {
            AiAuditLogDTO completed = latest(projectId, AiAuditLogEventType.KNOWLEDGE_DISTILL_COMPLETED);
            AiAuditLogDTO skipped = latest(projectId, AiAuditLogEventType.KNOWLEDGE_DISTILL_SKIPPED);
            AiAuditLogDTO latest = completed;
            if (skipped != null && (completed == null || (skipped.getCreatedAt() != null
                    && (completed.getCreatedAt() == null || skipped.getCreatedAt().isAfter(completed.getCreatedAt()))))) {
                latest = skipped;
            }
            if (latest == null) {
                return null;
            }
            Map<String, Object> out = new LinkedHashMap<String, Object>();
            out.put("at", latest.getCreatedAt() == null ? null : latest.getCreatedAt().toString());
            out.put("eventType", latest.getEventType());
            out.put("status", latest.getStatus());
            out.put("errorCode", latest.getErrorCode());
            out.put("errorMessage", latest.getErrorMessage());
            out.put("model", latest.getModelName());
            out.put("operator", latest.getOperatorUsername());
            out.put("durationMs", latest.getDurationMs());
            JSONObject stored = new JSONObject();
            if (StringUtils.hasText(latest.getDetailJson())) {
                try {
                    stored = JSON.parseObject(latest.getDetailJson());
                } catch (Exception e) {
                    // 旧事件被落库截断：明细不可读，只返回事件级字段
                    stored = null;
                }
            }
            if (stored != null) {
                for (String key : new String[]{
                        "outcome", "reason", "note", "jsonPresent", "factCount", "accepted", "filtered",
                        "reasons", "items", "corpusSignature", "trackARows", "trackBRows", "tokensIn", "tokensOut",
                        "existingKnowledge", "updatedInPlace"}) {
                    if (stored.get(key) != null) {
                        out.put(key, stored.get(key));
                    }
                }
            }
            return out;
        } catch (Exception e) {
            log.warn("[KnowledgeDistill] 上次蒸馏读取失败 projectId={}：{}", projectId, e.getMessage());
            return null;
        }
    }

    private AiAuditLogDTO latest(Long projectId, String eventType) {
        Page<AiAuditLogDTO> page = aiAuditLogService.search(eventType, null, projectId, null, null, null, null,
                null, null, PageRequest.of(0, 1, Sort.by(Sort.Direction.DESC, "createdAt")));
        return page == null || page.isEmpty() ? null : page.getContent().get(0);
    }

    // ── 辅助 ──────────────────────────────────────────────────

    private String resolveFileUuid(Long projectId) {
        if (projectConfigService == null) {
            return null;
        }
        try {
            ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
            return config != null && config.getFileUuid() != null ? config.getFileUuid().trim() : null;
        } catch (Exception e) {
            return null;
        }
    }

    static ProjectKnowledge.Kind resolveKind(String kind) {
        if ("PATTERN_OBSERVATION".equalsIgnoreCase(kind)) {
            return ProjectKnowledge.Kind.PATTERN_OBSERVATION;
        }
        if ("AUTHZ_CONTROL".equalsIgnoreCase(kind)) {
            return ProjectKnowledge.Kind.AUTHZ_CONTROL;
        }
        return ProjectKnowledge.Kind.ARCH_FACT;
    }

    private static final class NamedThreadFactory implements ThreadFactory {
        private final AtomicInteger counter = new AtomicInteger();

        @Override
        public Thread newThread(Runnable runnable) {
            Thread thread = new Thread(runnable, "knowledge-distill-" + counter.incrementAndGet());
            return thread;
        }
    }
}
