package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditBatchJobService;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditModelSnapshot;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOptions;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOrchestrator;
import com.codeaudit.code_audit_backend.audit.ai.NativeAgentReadinessService;
import com.codeaudit.code_audit_backend.audit.ai.SseHitDefectAuditProgressReporter;
import com.codeaudit.code_audit_backend.audit.ai.VulnerabilityAuditPathService;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.util.StringUtils;
import org.springframework.scheduling.annotation.Scheduled;
import javax.annotation.PreDestroy;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;

@RestController
@RequestMapping("/api/ai-audit")
@RequiredArgsConstructor
@Slf4j
public class AIAuditController {

    private static final Logger logger = LoggerFactory.getLogger(AIAuditController.class);
    private static final String INPUT_KEY_LLM_MODEL = "llm_model";
    /** 会话归属权威解析（越权收口 2026-10）：忽略客户端传参身份。 */
    private final com.codeaudit.code_audit_backend.security.CurrentUserResolver currentUserResolver;
    private final NativeAgentRuntime nativeAgentRuntime;
    private final EnvVariableRepository envVariableRepository;
    private final AiChatSessionRepository aiChatSessionRepository;
    private final AiChatMessageRepository aiChatMessageRepository;
    private final AiChatSessionService aiChatSessionService;
    private final ProjectRepository projectRepository;
    private final HitDefectAuditOrchestrator hitDefectAuditOrchestrator;
    private final AiAuditBatchJobService aiAuditBatchJobService;
    private final com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository aiAuditBatchJobRepository;
    private final com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository entryPatrolJobRepository;
    private final NativeAgentReadinessService agentReadinessService;

    /** 11-跨缺陷复盘 Agent（可选装配）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.debrief.AuditDebriefService auditDebriefService;

    /** 12-批次审计报告（可选装配）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.report.BatchAuditReportService batchAuditReportService;
    /** 工作流 C：项目知识库只读（可选装配——分离部署未装配时返回 available=false）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeService projectKnowledgeService;
    /** 工作流 D：项目知识蒸馏（手动触发、运行状态、上次结果）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeDistillService projectKnowledgeDistillService;
    private final AiAuditRuntimeCacheService runtimeCache;
    private final AiAuditLogService aiAuditLogService;
    /** 对话链路可插拔技能解析（命中消息关键词 → 注入段 + SSE 命中展示）。 */
    private final com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillPromptEnricher chatSkillEnricher;
    /** 对话技能扫描快照落库（data.ingest → 组件风险；失败开放）。 */
    private final com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillScanIngestService chatSkillScanIngestService;
    /** chat Agent 工具循环取消注册表（「停止」按钮 → 轮次边界中断）。 */
    private final com.codeaudit.code_audit_backend.audit.ai.ChatAgentCancelRegistry chatAgentCancelRegistry;
    private final VulnerabilityAuditPathService vulnerabilityAuditPathService;
    private final VulnerabilityService vulnerabilityService;
    private final ObjectMapper objectMapper;
    private final com.codeaudit.code_audit_backend.service.ProjectConfigService projectConfigService;
    private final com.codeaudit.code_audit_backend.scan.incremental.ProjectScanModeService projectScanModeService;
    private final com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService aiModelRegistryCompat;
    private final com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagIndexService localRagIndexService;
    @Value("${uploadFilePath}")
    private String uploadFilePath;
    @Value("${ai.audit.skip-audited-default:true}")
    private boolean skipAuditedDefault;

    private static final long CHAT_REQUEST_DEDUP_TTL_MS = 120_000L;
    private final java.util.concurrent.ExecutorService defectAuditExecutor =
            new java.util.concurrent.ThreadPoolExecutor(
                    2,
                    12,
                    60L,
                    java.util.concurrent.TimeUnit.SECONDS,
                    new java.util.concurrent.LinkedBlockingQueue<Runnable>(120),
                    new java.util.concurrent.ThreadPoolExecutor.CallerRunsPolicy()
            );
    /**
     * 批次进度订阅专用线程池。一条订阅在批次结束前一直占着一个线程（被动观看，不代表有人在等审计结果），
     * 此前与单条重审、对话流共用 defectAuditExecutor（核心 2 线程）：两条订阅就能把单条重审堵在队列里，
     * 页面却显示「AI审计进行中」（2026-12-17 项目 64 实测：排队 12 分 19 秒，直到批次结束才启动）。
     * 按需建线程、空闲 60 秒回收；上限防连接泄漏，超出的订阅直接回「繁忙」而不是排队。
     */
    static final int JOB_SUBSCRIBE_MAX_THREADS = 32;
    private final java.util.concurrent.atomic.AtomicInteger jobSubscribeThreadSeq =
            new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.ExecutorService jobSubscribeExecutor =
            new java.util.concurrent.ThreadPoolExecutor(
                    0,
                    JOB_SUBSCRIBE_MAX_THREADS,
                    60L,
                    java.util.concurrent.TimeUnit.SECONDS,
                    new java.util.concurrent.SynchronousQueue<Runnable>(),
                    r -> {
                        Thread t = new Thread(r, "hit-defects-subscribe-" + jobSubscribeThreadSeq.incrementAndGet());
                        t.setDaemon(true);
                        return t;
                    }
            );
    private final ScheduledExecutorService heartbeatScheduler =
            java.util.concurrent.Executors.newScheduledThreadPool(2);

    /** 每小时清理超过 2 小时未使用的 conversationId 缓存 */
    @Scheduled(fixedDelay = 3_600_000)
    public void evictStaleConversationIds() {
        runtimeCache.evictStaleConversationIds(2 * 3_600_000L);
    }

    /**
     * 兜底回收 SSE 会话残留（内存优化阶段 3）。
     *
     * <p>{@code responseQueue} / {@code processingFlags} 原本只在会话正常结束时移除，
     * 客户端异常断开（关浏览器、断网、进程被杀）时条目会永久驻留。
     *
     * <p>阈值 6 小时远大于任何正常会话时长（SSE 本身设的是 {@code Long.MAX_VALUE} 超时，
     * 但实际审计会话以分钟计），因此不会打断进行中的会话，
     * 回收的都是客户端早已消失、永远不会再被读取的条目。
     */
    @Scheduled(fixedDelay = 3_600_000)
    public void evictStaleSseSessions() {
        runtimeCache.evictStaleSessions(6 * 3_600_000L);
    }

    /** null systemId/projectId 统一转为哨兵 0，确保唯一键对 NULL 作用域正常约束 */
    private static long scopeId(Long v) { return v != null ? v : 0L; }

    /**
     * 批量 hit 漏洞 AI 审计（SSE）。
     * <p>
     * 审计会话按漏洞自动管理：{@code scene=defect_audit:{vulnerabilityId}}，
     * {@code user=project-{projectId}}。参数 {@code conversationId} 已废弃，传入将被忽略。
     */
    /** 12-批次审计报告（?withDebrief=false 跳过复盘叙述段，零 LLM 成本）。 */
    @GetMapping("/projects/{projectId}/report")
    public ResponseEntity<Map<String, Object>> batchReport(
            @PathVariable("projectId") Long projectId,
            @RequestParam(value = "withDebrief", defaultValue = "true") boolean withDebrief) {
        if (batchAuditReportService == null) {
            return ResponseEntity.status(org.springframework.http.HttpStatus.SERVICE_UNAVAILABLE)
                    .body(errorBody("报告服务未装配"));
        }
        return ResponseEntity.ok(batchAuditReportService.buildReport(projectId, withDebrief));
    }

    /**
     * 12-复盘段独立端点（两段式加载后半段）：按已审集合指纹缓存，
     * 命中秒出；审计数据变化自动失效。?force=true 跳过缓存重新推理并回写。
     */
    @GetMapping("/projects/{projectId}/report/debrief")
    public ResponseEntity<Map<String, Object>> reportDebrief(
            @PathVariable("projectId") Long projectId,
            @RequestParam(value = "force", defaultValue = "false") boolean force) {
        if (batchAuditReportService == null) {
            return ResponseEntity.status(org.springframework.http.HttpStatus.SERVICE_UNAVAILABLE)
                    .body(errorBody("报告服务未装配"));
        }
        return ResponseEntity.ok(batchAuditReportService.buildDebriefSection(projectId, force));
    }

    /** 11-跨缺陷复盘：通读项目全部已审判定，二阶审视系统性模式（同根因/误报簇）。 */
    @PostMapping("/projects/{projectId}/debrief")
    public ResponseEntity<Map<String, Object>> debrief(@PathVariable("projectId") Long projectId) {
        if (auditDebriefService == null) {
            return ResponseEntity.status(org.springframework.http.HttpStatus.SERVICE_UNAVAILABLE)
                    .body(errorBody("复盘服务未装配"));
        }
        try {
            return ResponseEntity.ok(auditDebriefService.debrief(projectId));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(errorBody(e.getMessage()));
        } catch (Exception e) {
            logger.warn("跨缺陷复盘失败 projectId={}: {}", projectId, e.getMessage());
            return ResponseEntity.status(org.springframework.http.HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(errorBody("复盘失败：" + e.getMessage()));
        }
    }

    private static Map<String, Object> errorBody(String message) {
        Map<String, Object> body = new java.util.LinkedHashMap<String, Object>();
        body.put("success", Boolean.FALSE);
        body.put("message", message);
        return body;
    }

    @GetMapping(value = "/hit-defects", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter getHitDefects(@RequestParam Long projectId,
                                    @RequestParam(required = false) String userId,
                                    @RequestParam(required = false) Long systemId,
                                    @RequestParam(required = false) String scene,
                                    @RequestParam(required = false) String llmModelAudit,
                                    @RequestParam(required = false) String llmModelAuditProvider,
                                    @RequestParam(required = false) String llmModelRag,
                                    @RequestParam(required = false) String llmModelRagProvider,
                                    @RequestParam(required = false) String conversationId,
                                    @RequestParam(required = false) String token,
                                    @RequestParam(required = false, defaultValue = "true") boolean skipAudited,
                                    @RequestParam(required = false, defaultValue = "false") boolean force,
                                    @RequestParam(required = false) Integer concurrency,
                                    @RequestParam(required = false) Long jobId,
                                    @RequestParam(required = false) List<Long> defectIds,
                                    @RequestParam(required = false) Long pathId,
                                    @RequestParam(required = false) String pathKeyHash,
                                    HttpServletRequest request,
                                    HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-cache, no-transform");
        response.setHeader("X-Accel-Buffering", "no");
        response.setHeader("Connection", "keep-alive");
        final String resolvedScene = scene == null || scene.trim().isEmpty()
                ? AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT
                : normalizeScene(scene);
        if (conversationId != null && !conversationId.trim().isEmpty()) {
            logger.warn("hit-defects 忽略已废弃参数 conversationId（批量审计按 defect_audit:{{漏洞ID}} 自动管理审计会话）"
                    + " projectId={} scene={}", projectId, resolvedScene);
        }
        List<Long> normalizedDefectIds = normalizeDefectIds(defectIds);
        HitDefectAuditModelSnapshot modelSnapshot = HitDefectAuditModelSnapshot.builder()
                .llmModelAudit(trimToNull(llmModelAudit))
                .llmModelAuditProvider(trimToNull(llmModelAuditProvider))
                .llmModelRag(trimToNull(llmModelRag))
                .llmModelRagProvider(trimToNull(llmModelRagProvider))
                .build();
        logger.info("hit-defects projectId={} scene={} skipAudited={} force={} jobId={} defectIds={} pathId={} pathKeyHash={}",
                projectId, resolvedScene, skipAudited, force, jobId, normalizedDefectIds, pathId, pathKeyHash);
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.HIT_DEFECTS_SSE, AiAuditLogEventType.STATUS_RUNNING)
                .operator(LogUtils.resolveUsername())
                .projectId(projectId)
                .systemId(systemId)
                .jobId(jobId)
                .scene(resolvedScene)
                .modelName(trimToNull(llmModelAudit))
                .detail("force", force)
                .detail("skipAudited", skipAudited)
                .detail("defectIds", normalizedDefectIds)
                .detail("defectCount", normalizedDefectIds.size())
                .detail("pathId", pathId)
                .detail("pathKeyHash", trimToNull(pathKeyHash)));

        SseEmitter emitter = new SseEmitter(Long.MAX_VALUE);
        String sessionId = UUID.randomUUID().toString();
        runtimeCache.getResponseQueue().put(sessionId, new ArrayList<>());
        final java.util.concurrent.atomic.AtomicBoolean cancelled = new java.util.concurrent.atomic.AtomicBoolean(false);
        runtimeCache.getProcessingFlags().put(sessionId, true);
        // 记录会话创建时刻，供 SSE 异常断开时的兜底回收（见 evictStaleSseSessions）
        runtimeCache.registerSession(sessionId);

        if (projectId == null) {
            try {
                Map<String, Object> errorData = ErrorResponses.toHttpBody(
                        ErrorCode.BAD_REQUEST, "projectId is null", null);
                emitter.send(SseEmitter.event().name("error").data(errorData));
                emitter.complete();
            } catch (Exception ignored) {
            }
            return emitter;
        }

        if (jobId != null && jobId > 0) {
            runHitDefectsJobSubscribe(jobId, emitter, sessionId, cancelled);
            return emitter;
        }

        final boolean effectiveSkip = force ? false : (skipAudited || skipAuditedDefault);
        // 指定单条/子集时默认 force，便于重新审计
        final boolean effectiveForce = force || !normalizedDefectIds.isEmpty();
        HitDefectAuditOptions options = HitDefectAuditOptions.builder()
                .projectId(projectId)
                .systemId(systemId)
                .userId(userId)
                .scene(resolvedScene)
                .skipAudited(effectiveForce ? false : effectiveSkip)
                .force(effectiveForce)
                .concurrency(concurrency != null ? concurrency : (!normalizedDefectIds.isEmpty() ? 1 : 0))
                .defectIds(normalizedDefectIds)
                .pathId(pathId)
                .pathKeyHash(trimToNull(pathKeyHash))
                .modelSnapshot(modelSnapshot)
                .build();

        try {
            // 整批事件的操作人在批次线程上解析（那里没有登录态）：与作业批次同口径，
            // 提交时把发起人带到执行线程，否则批次开始 / 逐条审计 / 发布等事件都记成 anonymous
            defectAuditExecutor.submit(LogUtils.carryOperator(() -> {
                try {
                    SseHitDefectAuditProgressReporter reporter =
                            new SseHitDefectAuditProgressReporter(emitter, cancelled);
                    hitDefectAuditOrchestrator.auditBatch(options, reporter);
                } catch (Exception e) {
                    logger.error("hit-defects batch failed: {}", e.getMessage(), e);
                    try {
                        Map<String, Object> errorData = ErrorResponses.toHttpBody(
                                ErrorCode.INTERNAL_ERROR, e.getMessage(), null);
                        emitter.send(SseEmitter.event().name("error").data(errorData));
                        emitter.completeWithError(e);
                    } catch (Exception ex) {
                        logger.error("Error sending error event: {}", ex.getMessage());
                    }
                } finally {
                    runtimeCache.getProcessingFlags().put(sessionId, false);
                    runtimeCache.getResponseQueue().remove(sessionId);
                }
            }));
        } catch (java.util.concurrent.RejectedExecutionException rex) {
            logger.error("缺陷审计任务提交失败: {}", rex.getMessage());
            try {
                Map<String, Object> errorData = ErrorResponses.toHttpBody(
                        ErrorCode.SERVICE_UNAVAILABLE,
                        "系统繁忙，漏洞审计任务队列已满，请稍后重试", null);
                emitter.send(SseEmitter.event().name("error").data(errorData));
            } catch (Exception ignored) {
            } finally {
                runtimeCache.getResponseQueue().remove(sessionId);
                runtimeCache.getProcessingFlags().remove(sessionId);
                runtimeCache.evictSessionQueues(java.util.Collections.singletonList(sessionId));
                emitter.complete();
            }
        }
        return emitter;
    }

    /**
     * 查询项目 Agent 就绪状态（不创建）。
     * 单漏洞审计前可先调用：若 needsConfig=true，需先配置代码审计模型。
     */
    @GetMapping({"/workflow/readiness", "/agent/readiness"})
    public ResponseEntity<Map<String, Object>> getWorkflowReadiness(@RequestParam Long projectId) {
        if (projectId == null || projectId <= 0) {
            Map<String, Object> err = ErrorResponses.toHttpBody(
                    ErrorCode.BAD_REQUEST, "projectId 无效", null);
            err.put("ready", false);
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus()).body(err);
        }
        return ResponseEntity.ok(agentReadinessService.getReadiness(projectId));
    }

    /**
     * 确保项目 Agent 就绪：无 API Key 时按模型配置解析（自建 Agent 直连模型供应商）。
     */
    @PostMapping({"/workflow/ensure", "/agent/ensure"})
    public ResponseEntity<Map<String, Object>> ensureWorkflow(@RequestParam Long projectId,
                                                              @RequestParam(required = false) String llmModelAudit,
                                                              @RequestParam(required = false) String llmModelAuditProvider,
                                                              @RequestParam(required = false) String llmModelRag,
                                                              @RequestParam(required = false) String llmModelRagProvider) {
        if (projectId == null || projectId <= 0) {
            Map<String, Object> err = ErrorResponses.toHttpBody(
                    ErrorCode.BAD_REQUEST, "projectId 无效", null);
            err.put("ready", false);
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus()).body(err);
        }
        HitDefectAuditModelSnapshot modelSnapshot = HitDefectAuditModelSnapshot.builder()
                .llmModelAudit(trimToNull(llmModelAudit))
                .llmModelAuditProvider(trimToNull(llmModelAuditProvider))
                .llmModelRag(trimToNull(llmModelRag))
                .llmModelRagProvider(trimToNull(llmModelRagProvider))
                .build();
        return ResponseEntity.ok(agentReadinessService.ensureReadyDetailed(projectId, modelSnapshot));
    }

    /**
     * 创建异步审计任务。{@code attachIfActive=true}（AI 审计工作台「发起批量审计」使用）：项目已有
     * 进行中批次时不新建，返回该批次并置 {@code attached=true}——双击、或扫描后自动派发与手动发起
     * 并发时不再出现重复批次/重复会话。不带该参数的调用方（如审计抽屉按缺陷审计）需要一个专属
     * 批次承载后续 SSE 流，保持原语义：总是新建。
     */
    @PostMapping("/hit-defects/jobs")
    public ResponseEntity<Map<String, Object>> createHitDefectsJob(
            @RequestParam Long projectId,
            @RequestParam(required = false) Boolean skipAudited,
            @RequestParam(required = false) Boolean force,
            @RequestParam(required = false) Integer concurrency,
            @RequestParam(required = false) String reviewReasonCodes,
            @RequestParam(required = false) Boolean attachIfActive) {
        boolean forceFlag = Boolean.TRUE.equals(force);
        boolean skipFlag = Boolean.TRUE.equals(skipAudited);
        if (skipAudited == null && force == null) {
            // 调用方未显式选模式：跟随项目配置「默认扫描模式」（全量→全量重审，增量→跳过已审计）
            forceFlag = com.codeaudit.code_audit_backend.scan.incremental.ScanOptions.MODE_FULL
                    .equals(projectScanModeService.getProjectDefaultScanMode(projectId));
            skipFlag = !forceFlag;
        }
        boolean effectiveSkip = forceFlag ? false : (skipFlag || skipAuditedDefault);
        // G9（2026-11-04）：按复核分桶码定向重审（逗号分隔，如
        // PATH_AUDIT_FAILED,SUPPLEMENT_UNRESOLVED）——筛选即重审语义，service 层固化 force
        java.util.Set<String> reasonCodes = java.util.Collections.emptySet();
        if (reviewReasonCodes != null && !reviewReasonCodes.trim().isEmpty()) {
            reasonCodes = java.util.Arrays.stream(reviewReasonCodes.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .collect(java.util.stream.Collectors.toSet());
        }
        int effectiveConcurrency = concurrency != null ? concurrency : 0;
        java.util.Set<String> effectiveReasonCodes = reasonCodes.isEmpty() ? null : reasonCodes;
        AiAuditBatchJobService.BatchJobStartResult started = Boolean.TRUE.equals(attachIfActive)
                ? aiAuditBatchJobService.createAndStartOrAttach(
                        projectId, effectiveSkip, forceFlag, effectiveConcurrency, effectiveReasonCodes)
                : aiAuditBatchJobService.createAndStart(
                        projectId, effectiveSkip, forceFlag, effectiveConcurrency, effectiveReasonCodes);
        Map<String, Object> body = new HashMap<>();
        body.put("jobId", started.getJobId());
        body.put("sessionId", started.getChatSessionId());
        body.put("status", "running");
        // attached=true 时请求的 force/skip 并未生效：mode 如实回报被复用批次的口径
        boolean jobForce = started.isAttached() ? started.isAttachedJobForce() : forceFlag;
        body.put("mode", jobForce ? "full" : "increment");
        body.put("attached", started.isAttached());
        return ResponseEntity.ok(body);
    }

    @GetMapping("/hit-defects/jobs/{jobId}")
    public ResponseEntity<Map<String, Object>> getHitDefectsJob(@PathVariable Long jobId) {
        return ResponseEntity.ok(aiAuditBatchJobService.getJobStatus(jobId));
    }

    /** 全量审计页·批次历史：AiAuditBatchJob 持久化表最近 N 条（含进度/统计/结果摘要）。 */
    @GetMapping("/projects/{projectId}/batch-jobs")
    public ResponseEntity<Map<String, Object>> projectBatchJobs(
            @PathVariable("projectId") Long projectId,
            @RequestParam(value = "limit", defaultValue = "10") int limit) {
        int effectiveLimit = Math.max(1, Math.min(limit, 50));
        java.util.List<com.codeaudit.code_audit_backend.model.AiAuditBatchJob> jobs =
                aiAuditBatchJobRepository.findByProjectIdOrderByCreatedAtDesc(projectId);
        java.util.List<Map<String, Object>> rows = new java.util.ArrayList<Map<String, Object>>();
        for (com.codeaudit.code_audit_backend.model.AiAuditBatchJob job : jobs) {
            if (rows.size() >= effectiveLimit) {
                break;
            }
            Map<String, Object> row = new HashMap<>();
            row.put("jobId", job.getId());
            row.put("status", job.getStatus() != null ? job.getStatus().name() : null);
            row.put("progressPercent", job.getProgressPercent());
            row.put("totalCount", job.getTotalCount());
            row.put("processedCount", job.getProcessedCount());
            row.put("skippedCount", job.getSkippedCount());
            row.put("failedCount", job.getFailedCount());
            row.put("chainNodesProcessed", job.getChainNodesProcessed());
            row.put("cancelRequested", job.getCancelRequested());
            row.put("errorMessage", job.getErrorMessage());
            if (job.getResultSummary() != null) {
                try {
                    row.put("resultSummary", com.alibaba.fastjson2.JSON.parseObject(job.getResultSummary()));
                } catch (Exception e) {
                    row.put("resultSummary", null);
                }
            }
            row.put("createdAt", job.getCreatedAt());
            row.put("updatedAt", job.getUpdatedAt());
            rows.add(row);
        }
        Map<String, Object> body = new HashMap<>();
        body.put("batches", rows);
        return ResponseEntity.ok(body);
    }

    @PostMapping("/hit-defects/jobs/{jobId}/cancel")
    public ResponseEntity<Map<String, Object>> cancelHitDefectsJob(@PathVariable Long jobId) {
        aiAuditBatchJobService.requestCancel(jobId);
        Map<String, Object> body = new HashMap<>();
        body.put("jobId", jobId);
        body.put("status", "cancel_requested");
        return ResponseEntity.ok(body);
    }

    /**
     * 2026-12 暂停续跑：续跑预算熔断挂起的批次——派生新批次点名重派暂停清单
     * （只重派挂起路径行，已审终态不重审；预算窗口重新起算）。
     */
    @PostMapping("/hit-defects/jobs/{jobId}/resume")
    public ResponseEntity<Map<String, Object>> resumeHitDefectsJob(@PathVariable Long jobId) {
        Map<String, Object> body = new HashMap<>();
        try {
            com.codeaudit.code_audit_backend.audit.ai.AiAuditBatchJobService.BatchJobStartResult result =
                    aiAuditBatchJobService.resumePausedJob(jobId);
            body.put("jobId", result.getJobId());
            body.put("chatSessionId", result.getChatSessionId());
            body.put("resumedFromJobId", jobId);
            return ResponseEntity.ok(body);
        } catch (IllegalStateException | IllegalArgumentException e) {
            logger.warn("续跑失败 jobId={}：{}", jobId, e.getMessage());
            body.put("error", e.getMessage());
            return ResponseEntity.status(org.springframework.http.HttpStatus.CONFLICT).body(body);
        }
    }

    private void runHitDefectsJobSubscribe(Long jobId, SseEmitter emitter, String sessionId,
                                           java.util.concurrent.atomic.AtomicBoolean cancelled) {
        try {
            jobSubscribeExecutor.submit(() -> {
                try {
                    aiAuditBatchJobService.subscribeProgress(jobId, emitter, cancelled);
                } catch (InterruptedException e) {
                    // 停机时的中断：不算错误
                    Thread.currentThread().interrupt();
                } catch (java.io.IOException e) {
                    // 客户端早已断开（刷新 / 关页），推送或收尾时才写失败：正常情况，不再记 ERROR
                    logger.info("job subscribe closed jobId={}: 客户端已断开（{}）", jobId, e.getMessage());
                    try {
                        emitter.complete();
                    } catch (Exception ignored) {
                    }
                } catch (Exception e) {
                    logger.error("job subscribe failed jobId={}: {}", jobId, e.getMessage());
                    try {
                        Map<String, Object> errorData = ErrorResponses.toHttpBody(
                                ErrorCode.INTERNAL_ERROR, e.getMessage(), null);
                        emitter.send(SseEmitter.event().name("error").data(errorData));
                        emitter.complete();
                    } catch (Exception ignored) {
                    }
                } finally {
                    releaseHitDefectsSession(sessionId);
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException rex) {
            logger.warn("批次进度订阅被拒绝 jobId={}：{}", jobId, rex.getMessage());
            try {
                Map<String, Object> errorData = ErrorResponses.toHttpBody(
                        ErrorCode.SERVICE_UNAVAILABLE, "查看该批次进度的页面过多，请稍后刷新重试", null);
                emitter.send(SseEmitter.event().name("error").data(errorData));
                emitter.complete();
            } catch (Exception ignored) {
            } finally {
                releaseHitDefectsSession(sessionId);
            }
        }
    }

    /** 订阅结束（正常收尾 / 出错 / 被拒绝）后清掉这次 SSE 会话的运行时记录。 */
    private void releaseHitDefectsSession(String sessionId) {
        runtimeCache.getProcessingFlags().remove(sessionId);
        runtimeCache.evictSessionQueues(java.util.Collections.singletonList(sessionId));
        runtimeCache.getResponseQueue().remove(sessionId);
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    @GetMapping("/chat-queue")
    public ResponseEntity<List<Map<String, Object>>> getChatQueue(@RequestParam String sessionId) {
        List<Map<String, Object>> queue = runtimeCache.getResponseQueue().getOrDefault(sessionId, new ArrayList<>());
        return ResponseEntity.ok(queue);
    }

    @PostMapping("/chat-queue/clear")
    public ResponseEntity<Map<String, Object>> clearQueue(@RequestParam String sessionId) {
        runtimeCache.getResponseQueue().remove(sessionId);
        runtimeCache.getProcessingFlags().remove(sessionId);
        runtimeCache.evictSessionQueues(java.util.Collections.singletonList(sessionId));
        Map<String, Object> result = new HashMap<>();
        result.put("status", "cleared");
        return ResponseEntity.ok(result);
    }

    private void addToQueue(String sessionId, Map<String, Object> data) {
        List<Map<String, Object>> queue = runtimeCache.getResponseQueue().get(sessionId);
        if (queue != null) {
            queue.add(data);
        }
    }

    private void sendSseEvent(SseEmitter emitter, String eventName, Map<String, Object> data) {
        try {
            emitter.send(SseEmitter.event().name(eventName).data(data));
        } catch (Exception e) {
            logger.error("Error sending SSE event: {}", e.getMessage());
        }
    }

    private static List<Long> normalizeDefectIds(List<Long> defectIds) {
        if (defectIds == null || defectIds.isEmpty()) {
            return Collections.emptyList();
        }
        return defectIds.stream()
                .filter(Objects::nonNull)
                .filter(id -> id > 0)
                .distinct()
                .collect(Collectors.toList());
    }

    private String readEnvValue(String key, String defaultValue) {
        try {
            EnvVariable env = envVariableRepository.findByVarName(key).orElse(null);
            if (env != null && env.isEnabled() && env.getVarValue() != null && !env.getVarValue().trim().isEmpty()) {
                return env.getVarValue().trim();
            }
        } catch (Exception e) {
            logger.warn("读取环境变量失败 key={} err={}", key, e.getMessage());
        }
        return defaultValue;
    }

    /**
     * 流式调用自建 Agent 并实时将 thinking/answer token 推送给前端 SSE。
     * 使用 CountDownLatch 等待异步流完成后再返回，以保证多缺陷串行处理。
     *
     * @param userKey       会话 key（userId 或 sessionId），用于审计会话归档
     * @param fullAnswerOut 出参，用于接收 AI 完整回答文本（可传 null 忽略）
     * @return 最终 conversationId
     */
    private String sendMessageWithStream(SseEmitter emitter, String sessionId, String userKey,
                                         String conversationId,
                                         String Type, String Slink, String Stack, String code,
                                         String[] fullAnswerOut,
                                         Long projectId,
                                         AiChatSession chatSession,
                                         String scene) {
        try {
            String prompt = buildPrompt(Type, Slink, Stack, code);
            Map<String, Object> inputs = buildChatInputs(scene);
            persistChatMessage(chatSession, "user", "prompt", prompt, null);

            logger.info("===== 流式发送给自建 Agent ===== userKey={} conversationId={}", userKey, conversationId);
            logAgentInputMeta("hit-defects", inputs);

            Map<String, Object> startData = new HashMap<>();
            startData.put("event", "thinking_start");
            emitter.send(SseEmitter.event().name("message").data(startData));

            final String[] resultConvId = {conversationId};
            final StringBuilder fullAnswerBuilder = new StringBuilder();
            NativeAgentOutcome outcome = nativeAgentRuntime.run(
                    NativeAgentRequest.chat(chatSession != null ? chatSession.getId() : null, prompt,
                            chatSession != null ? chatSession.getProjectId() : projectId),
                    new SkillEngineInvoker.StreamDeltaListener() {
                        @Override
                        public void onThinkingDelta(String delta) {
                            if (delta == null || delta.isEmpty()) {
                                return;
                            }
                            try {
                                Map<String, Object> d = new HashMap<>();
                                d.put("event", "message");
                                d.put("thinking", delta);
                                d.put("answer", "");
                                emitter.send(SseEmitter.event().name("message").data(d));
                            } catch (Exception e) {
                                logger.error("SSE token 推送失败: {}", e.getMessage());
                            }
                        }

                        @Override
                        public void onAnswerDelta(String delta) {
                            if (delta == null || delta.isEmpty()) {
                                return;
                            }
                            fullAnswerBuilder.append(delta);
                            try {
                                Map<String, Object> d = new HashMap<>();
                                d.put("event", "message");
                                d.put("thinking", "");
                                d.put("answer", delta);
                                emitter.send(SseEmitter.event().name("message").data(d));
                            } catch (Exception e) {
                                logger.error("SSE token 推送失败: {}", e.getMessage());
                            }
                        }
                    });
            String built = outcome.hasAnswer() ? outcome.getFullAnswer() : fullAnswerBuilder.toString();
            if (outcome.getError() != null && !outcome.hasAnswer()) {
                String readable = LlmErrorClassifier.humanize(outcome.getError());
                if (fullAnswerOut != null) {
                    fullAnswerOut[0] = "";
                }
                persistChatMessage(chatSession, "assistant", "error", readable, null);
                chatSession.setLastMessageAt(new Date());
                aiChatSessionRepository.save(chatSession);
                try {
                    Map<String, Object> errData = ErrorResponses.toHttpBody(
                            ErrorCode.AUDIT_MODEL_REQUEST_FAILED, readable, null);
                    errData.put("event", "error");
                    errData.put("thinking", "");
                    errData.put("answer", "分析出错: " + readable);
                    emitter.send(SseEmitter.event().name("message").data(errData));
                    Map<String, Object> completData = new HashMap<>();
                    completData.put("event", "message_complete");
                    emitter.send(SseEmitter.event().name("message").data(completData));
                } catch (Exception e) {
                    logger.error("SSE 错误事件推送失败: {}", e.getMessage());
                }
                return resultConvId[0];
            }
            if (fullAnswerOut != null) {
                fullAnswerOut[0] = built;
            }
            persistChatMessage(chatSession, "assistant", "response", built, outcome.getFullThinking());
            if (resultConvId[0] != null && !resultConvId[0].isEmpty()) {
                chatSession.setConversationId(resultConvId[0]);
            }
            chatSession.setLastMessageAt(new Date());
            aiChatSessionRepository.save(chatSession);
            try {
                Map<String, Object> completeData = new HashMap<>();
                completeData.put("event", "message_complete");
                emitter.send(SseEmitter.event().name("message").data(completeData));
            } catch (Exception e) {
                logger.error("SSE message_complete 推送失败: {}", e.getMessage());
            }
            return resultConvId[0];

        } catch (Exception e) {
            logger.error("sendMessageWithStream 失败: {}", e.getMessage());
            return conversationId;
        }
    }

    @PostMapping("/test-agent")
    public ResponseEntity<Map<String, Object>> testAgent(@RequestBody Map<String, String> request) {
        logger.info("Received request to test native agent");

        try {
            String type = request.getOrDefault("type", "SQL注入");
            String slink = request.getOrDefault("slink", "PreparedStatement.execute()");
            String stack = request.getOrDefault("stack", "api.java→userService.java→dbUtils.java:25");
            String code = request.getOrDefault("code", "String sql = \"SELECT * FROM users WHERE id = \" + userId; PreparedStatement stmt = conn.prepareStatement(sql); stmt.execute();");

            sendMessage(type, slink, stack, code);

            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.TEST_AGENT, AiAuditLogEventType.STATUS_SUCCESS)
                    .operator(LogUtils.resolveUsername())
                    .detail("type", type));

            Map<String, Object> response = new HashMap<>();
            response.put("status", "success");
            response.put("message", "Message sent to agent successfully");
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            logger.error("Failed to test agent: {}", e.getMessage());
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.TEST_AGENT, AiAuditLogEventType.STATUS_FAILED)
                    .operator(LogUtils.resolveUsername())
                    .error("test_agent_failed", e.getMessage()));
            Map<String, Object> response = ErrorResponses.toHttpBody(
                    ErrorCode.BAD_GATEWAY, "Failed to send message to agent: " + e.getMessage(), null);
            return ResponseEntity.status(ErrorCode.BAD_GATEWAY.getHttpStatus()).body(response);
        }
    }

    @GetMapping(value = "/stream-chat", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter streamChat(@RequestParam String type,
                                  @RequestParam String slink,
                                  @RequestParam String stack,
                                  @RequestParam String code,
                                  @RequestParam(required = false) String userId,
                                  @RequestParam(required = false) Long systemId,
                                  @RequestParam(required = false) Long projectId) {
        SseEmitter emitter = new SseEmitter(Long.MAX_VALUE);
        final ScheduledFuture<?> streamHbTask = startHeartbeat(emitter, "stream-chat");
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.STREAM_CHAT, AiAuditLogEventType.STATUS_RUNNING)
                .operator(LogUtils.resolveUsername())
                .projectId(projectId)
                .systemId(systemId)
                .scene(AiAuditRuntimeCacheService.SCENE_STREAM_CHAT)
                .detail("type", type)
                .detail("promptChars", code != null ? code.length() : 0));
        emitter.onCompletion(() -> stopHeartbeat(streamHbTask));
        emitter.onTimeout(() -> stopHeartbeat(streamHbTask));
        emitter.onError((ex) -> stopHeartbeat(streamHbTask));

        // 以 projectId 为会话键，一个项目一个 session；归属键服务端权威解析
        final String resolvedUserId = resolveChatUserId(projectId);
        // 与主聊天共用同一会话，避免 stream-chat 与 chat 分裂成两个 conversation
        final String sharedChatScene = AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT;
        AiChatSession streamSession = aiChatSessionService.resolveChatSession(
                null, false, resolvedUserId, systemId, projectId, sharedChatScene, null, null);
        String existingConvId = streamSession.getConversationId();
        if (existingConvId == null || existingConvId.isEmpty()) {
            AiAuditRuntimeCacheService.ConvEntry existingEntry = runtimeCache.getConversationIds().get(AiAuditRuntimeCacheService.projectConvKey(scopeId(projectId), sharedChatScene));
            existingConvId = existingEntry != null ? existingEntry.id : null;
        }
        final String finalExistingConvId = existingConvId;

        try {
            String prompt = buildPrompt(type, slink, stack, code);
            Map<String, Object> inputs = buildChatInputs(AiAuditRuntimeCacheService.SCENE_STREAM_CHAT);
            persistChatMessage(streamSession, "user", "prompt", prompt, null);
            final StringBuilder streamAnswerBuilder = new StringBuilder();
            final String[] workflowFailureMessage = {null};

            logger.info("========== 发送给自建 Agent ==========");
            logger.info("Type: {}", type);
            logger.info("Slink: {}", slink);
            logger.info("Stack: {}", stack);
            logger.info("Code: {}", code);
            logger.info("UserId: {}", resolvedUserId);
            logger.info("ConversationId: {}", finalExistingConvId);
            logAgentInputMeta("stream-chat", inputs);
            logger.info("==========================================");

            defectAuditExecutor.execute(() -> {
                try {
                    com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillPromptEnricher.ChatSkillHit skillHit =
                            chatSkillEnricher.resolve(streamSession.getProjectId(), streamSession.getId(), prompt);
                    sendSkillHitEvent(emitter, skillHit, finalExistingConvId, streamSession.getId());
                    NativeAgentOutcome outcome = nativeAgentRuntime.run(
                            NativeAgentRequest.chat(streamSession.getId(), prompt, streamSession.getProjectId(),
                                    resolveChatModelOverride(streamSession.getProjectId()),
                                    skillHit != null ? skillHit.getSection() : null),
                            new SkillEngineInvoker.StreamDeltaListener() {
                                @Override
                                public void onThinkingDelta(String delta) {
                                    if (delta == null || delta.isEmpty()) {
                                        return;
                                    }
                                    try {
                                        Map<String, Object> eventData = new HashMap<>();
                                        eventData.put("event", "message");
                                        eventData.put("thinking", delta);
                                        eventData.put("answer", "");
                                        eventData.put("message", "");
                                        emitter.send(SseEmitter.event().name("message").data(eventData));
                                    } catch (Exception e) {
                                        logger.error("Error sending SSE event: {}", e.getMessage());
                                    }
                                }

                                @Override
                                public void onAnswerDelta(String delta) {
                                    if (delta == null || delta.isEmpty()) {
                                        return;
                                    }
                                    streamAnswerBuilder.append(delta);
                                    try {
                                        Map<String, Object> eventData = new HashMap<>();
                                        eventData.put("event", "message");
                                        eventData.put("thinking", "");
                                        eventData.put("answer", delta);
                                        eventData.put("message", "");
                                        emitter.send(SseEmitter.event().name("message").data(eventData));
                                    } catch (Exception e) {
                                        logger.error("Error sending SSE event: {}", e.getMessage());
                                    }
                                }
                            });
                    if (outcome.getError() != null && !outcome.hasAnswer()) {
                        workflowFailureMessage[0] = LlmErrorClassifier.humanize(outcome.getError());
                        persistAssistantOutcome(streamSession, null, workflowFailureMessage[0]);
                        sendModelErrorAsMessage(emitter, workflowFailureMessage[0]);
                    } else {
                        persistAssistantOutcome(streamSession, streamAnswerBuilder.toString(), null);
                    }
                    streamSession.setLastMessageAt(new Date());
                    aiChatSessionRepository.save(streamSession);
                    Map<String, Object> completeData = new HashMap<>();
                    completeData.put("status", "complete");
                    emitter.send(SseEmitter.event().name("complete").data(completeData));
                    emitter.complete();
                } catch (Exception e) {
                    logger.error("自建 Agent stream-chat 失败: {}", e.getMessage());
                    try {
                        sendModelErrorAsMessage(emitter, e.getMessage());
                        Map<String, Object> completeData = new HashMap<>();
                        completeData.put("status", "complete");
                        emitter.send(SseEmitter.event().name("complete").data(completeData));
                        emitter.complete();
                    } catch (Exception ex) {
                        emitter.completeWithError(e);
                    }
                }
            });
        } catch (Exception e) {
            logger.error("Failed to start streaming: {}", e.getMessage());
            try {
                sendModelErrorAsMessage(emitter, e.getMessage());
                Map<String, Object> completeData = new HashMap<>();
                completeData.put("status", "complete");
                emitter.send(SseEmitter.event().name("complete").data(completeData));
                emitter.complete();
            } catch (Exception ex) {
                emitter.completeWithError(e);
            }
        }

        return emitter;
    }

    // ── RAG 本地知识库（TODO-090 配置收敛：管理入口移至项目配置页；索引为纯本地构建，无 LLM 依赖） ──

    /** 每项目一次本地索引构建的运行状态（内存态；重启后可重新发起） */
    private final java.util.concurrent.ConcurrentHashMap<Long, RagLocalBuildRun> ragLocalBuilds =
            new java.util.concurrent.ConcurrentHashMap<Long, RagLocalBuildRun>();
    private final java.util.concurrent.ExecutorService ragLocalBuildExecutor =
            java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "rag-local-build");
                t.setDaemon(true);
                return t;
            });

    private static final class RagLocalBuildRun {
        volatile boolean running;
        volatile String stage = "idle";
        volatile String message = "";
        volatile int percentage;
    }

    @GetMapping("/rag/local/status")
    public ResponseEntity<Map<String, Object>> ragLocalStatus(@RequestParam Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagIndex index = localRagIndexService.status(projectId);
        body.put("exists", index != null);
        if (index != null) {
            body.put("fileCount", index.getFileCount());
            body.put("chunkCount", index.getChunkCount());
            body.put("updatedAt", index.getUpdatedAt());
            body.put("embeddingSource", index.getEmbeddingSource());
            body.put("embeddingModel", index.getEmbeddingModel());
            // B6：索引可观测——版本（null=旧 v1 格式，建议重建获得行号/结构元数据）、
            // 排除文件数（配额/前端排除，消除静默截断）、分类覆盖、真实向量覆盖率
            body.put("indexVersion", index.getIndexVersion() != null
                    ? index.getIndexVersion() : Integer.valueOf(1));
            java.util.List<String> excluded = index.getExcludedFiles();
            body.put("excludedFileCount", excluded != null ? excluded.size() : 0);
            java.util.Map<String, Integer> coverageByKind = new LinkedHashMap<String, Integer>();
            int withVector = 0;
            if (index.getChunks() != null) {
                for (com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagChunk chunk : index.getChunks()) {
                    String kind = chunk.getKind() != null ? chunk.getKind() : "unknown";
                    Integer count = coverageByKind.get(kind);
                    coverageByKind.put(kind, count == null ? 1 : count + 1);
                    if (chunk.getEmbedding() != null && chunk.getEmbedding().length > 0) {
                        withVector++;
                    }
                }
            }
            body.put("coverageByKind", coverageByKind);
            int totalChunks = index.getChunks() == null ? 0 : index.getChunks().size();
            body.put("vectorCoverageRatio", totalChunks == 0 ? 0d
                    : Math.round(withVector * 100d / totalChunks) / 100d);
        }
        body.put("previewFileCount", localRagIndexService.previewFileCount(projectId));
        RagLocalBuildRun run = ragLocalBuilds.get(projectId);
        if (run != null) {
            body.put("building", run.running);
            body.put("buildStage", run.stage);
            body.put("buildMessage", run.message);
            body.put("buildPercentage", run.percentage);
        } else {
            body.put("building", false);
        }
        return ResponseEntity.ok(body);
    }

    /**
     * 工作流 C6：项目知识只读列表（确定性提取 + 批次蒸馏的架构事实）。
     * 同时给出蒸馏开关、注入开关、运行状态与上次蒸馏结果（事件摘要），供项目配置页展示状态行。
     */
    @GetMapping("/knowledge")
    public ResponseEntity<Map<String, Object>> projectKnowledge(@RequestParam Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        if (projectId == null || projectId <= 0) {
            body.put("message", "projectId 无效");
            return ResponseEntity.badRequest().body(body);
        }
        java.util.List<Map<String, Object>> items = new java.util.ArrayList<Map<String, Object>>();
        if (projectKnowledgeService != null) {
            for (com.codeaudit.code_audit_backend.model.ProjectKnowledge knowledge
                    : projectKnowledgeService.list(projectId)) {
                Map<String, Object> item = new LinkedHashMap<String, Object>();
                item.put("id", knowledge.getId());
                item.put("kind", knowledge.getKind() != null ? knowledge.getKind().name() : null);
                item.put("title", knowledge.getTitle());
                item.put("content", knowledge.getContent());
                item.put("origin", knowledge.getOrigin() != null ? knowledge.getOrigin().name() : null);
                item.put("status", knowledge.getStatus() != null ? knowledge.getStatus().name() : null);
                item.put("updatedAt", knowledge.getUpdatedAt() != null
                        ? knowledge.getUpdatedAt().toString() : null);
                // 证据引用保留模型原样输出；sourceFile 是解析器定位到的制品条目（可重定位写法）
                item.put("evidence", knowledgeEvidence(knowledge.getEvidenceRefs()));
                item.put("sourceFile", knowledge.getSourceFile());
                items.add(item);
            }
        }
        body.put("available", projectKnowledgeService != null);
        body.put("items", items);
        body.put("total", items.size());
        boolean distillAssembled = projectKnowledgeDistillService != null;
        body.put("distillEnabled", distillAssembled && projectKnowledgeDistillService.isEnabled());
        body.put("injectEnabled", projectKnowledgeService == null || projectKnowledgeService.isInjectEnabled());
        body.put("running", distillAssembled && projectKnowledgeDistillService.isRunning(projectId));
        if (distillAssembled) {
            Map<String, Object> lastRun = projectKnowledgeDistillService.lastRun(projectId);
            body.put("lastRun", lastRun);
            body.put("lastRunAvailable", lastRun != null);
        }
        return ResponseEntity.ok(body);
    }

    /** evidence_refs_json（[{file,line,quote}]）转成前端可直接渲染的列表；旧数据或解析失败返回空列表。 */
    private static java.util.List<Map<String, Object>> knowledgeEvidence(String evidenceRefsJson) {
        java.util.List<Map<String, Object>> evidence = new java.util.ArrayList<Map<String, Object>>();
        if (evidenceRefsJson == null || evidenceRefsJson.trim().isEmpty()) {
            return evidence;
        }
        try {
            com.alibaba.fastjson2.JSONArray array = com.alibaba.fastjson2.JSON.parseArray(evidenceRefsJson);
            for (int i = 0; i < array.size(); i++) {
                com.alibaba.fastjson2.JSONObject ref = array.getJSONObject(i);
                if (ref == null) {
                    continue;
                }
                Map<String, Object> item = new LinkedHashMap<String, Object>();
                item.put("file", ref.getString("file"));
                item.put("line", ref.getInteger("line"));
                item.put("quote", ref.getString("quote"));
                evidence.add(item);
            }
        } catch (Exception e) {
            // 存量数据不是合法 JSON：按无证据展示
        }
        return evidence;
    }

    /**
     * 手动触发项目知识蒸馏（项目配置页「重新蒸馏」）。异步执行：单次蒸馏 3–4 分钟，不能同步等。
     * 鉴权口径同 {@code /rag/local/build}；运行中或开关关闭时返回 accepted=false 并说明原因。
     */
    @PostMapping("/knowledge/distill")
    public ResponseEntity<Map<String, Object>> projectKnowledgeDistill(@RequestParam Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        if (projectId == null || projectId <= 0) {
            body.put("accepted", false);
            body.put("message", "projectId 无效");
            return ResponseEntity.badRequest().body(body);
        }
        if (projectKnowledgeDistillService == null) {
            body.put("accepted", false);
            body.put("message", "项目知识蒸馏服务未装配");
            return ResponseEntity.ok(body);
        }
        com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeDistillService.DistillResult result =
                projectKnowledgeDistillService.triggerManual(projectId, LogUtils.resolveUsername());
        body.put("accepted", result.isAccepted());
        body.put("message", result.getMessage());
        return ResponseEntity.ok(body);
    }

    @PostMapping("/rag/local/build")
    public ResponseEntity<Map<String, Object>> ragLocalBuild(@RequestParam Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        if (projectId == null || projectId <= 0) {
            body.put("started", false);
            body.put("message", "projectId 无效");
            return ResponseEntity.badRequest().body(body);
        }
        final RagLocalBuildRun run = ragLocalBuilds.computeIfAbsent(projectId, k -> new RagLocalBuildRun());
        if (run.running) {
            body.put("started", false);
            body.put("message", "该项目索引正在构建中");
            return ResponseEntity.ok(body);
        }
        run.running = true;
        run.stage = "starting";
        run.message = "已提交构建任务";
        run.percentage = 0;
        ragLocalBuildExecutor.execute(() -> {
            try {
                localRagIndexService.build(projectId, new com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagIndexService.ProgressListener() {
                    @Override
                    public void status(String status, String message) {
                        run.stage = status;
                        run.message = message;
                    }

                    @Override
                    public void progress(int percentage, String message) {
                        run.percentage = percentage;
                        if (message != null && !message.isEmpty()) {
                            run.message = message;
                        }
                    }
                });
                run.stage = "done";
                run.message = "本地索引完成";
                run.percentage = 100;
                logger.info("RAG 本地索引构建完成 projectId={}", projectId);
            } catch (Exception e) {
                run.stage = "failed";
                run.message = e.getMessage() != null ? e.getMessage() : String.valueOf(e);
                logger.warn("RAG 本地索引构建失败 projectId={}: {}", projectId, run.message);
            } finally {
                run.running = false;
            }
        });
        body.put("started", true);
        return ResponseEntity.ok(body);
    }

    @org.springframework.web.bind.annotation.DeleteMapping("/rag/local")
    public ResponseEntity<Map<String, Object>> ragLocalDelete(@RequestParam Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        RagLocalBuildRun run = ragLocalBuilds.get(projectId);
        if (run != null && run.running) {
            body.put("deleted", false);
            body.put("message", "索引正在构建中，请稍后再删除");
            return ResponseEntity.ok(body);
        }
        boolean deleted = localRagIndexService.delete(projectId);
        body.put("deleted", deleted);
        return ResponseEntity.ok(body);
    }

    @GetMapping(value = "/chat", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter chat(@RequestParam String message,
                           @RequestParam(required = false) String userId,
                           @RequestParam(required = false) String requestId,
                           @RequestParam(required = false) String conversationId,
                           @RequestParam(required = false) Long systemId,
                           @RequestParam(required = false) Long projectId,
                           @RequestParam(required = false) Long sessionId,
                           @RequestParam(required = false, defaultValue = "false") boolean newSession) {
        SseEmitter emitter = new SseEmitter(Long.MAX_VALUE);

        final String chatUserId = resolveChatUserId(projectId);

        // 多会话：newSession 强制新建（「新建会话」首条消息）；sessionId 精确路由；缺省回退最新 active
        AiChatSession chatSession = aiChatSessionService.resolveChatSession(
                sessionId, newSession, chatUserId, systemId, projectId,
                AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT, message, LogUtils.resolveUsername());
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.CHAT_REQUEST, AiAuditLogEventType.STATUS_RUNNING)
                .operator(LogUtils.resolveUsername())
                .projectId(projectId)
                .systemId(systemId)
                .sessionId(chatSession.getId() != null ? String.valueOf(chatSession.getId()) : null)
                .scene(AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT)
                .detail("messageChars", message != null ? message.length() : 0));
        // DB会话优先：以当前系统/项目的持久会话 conversationId 为准，前端传入仅作首次兜底
        String resolvedConversationId = chatSession.getConversationId();
        if ((resolvedConversationId == null || resolvedConversationId.isEmpty()) && conversationId != null && !conversationId.isEmpty()) {
            resolvedConversationId = conversationId;
        }
        final String finalConversationId = resolvedConversationId;
        final String chatRequestKey = buildChatRequestKey(chatUserId, scopeId(systemId), scopeId(projectId), requestId);
        if (isDuplicateChatRequest(chatRequestKey)) {
            completeDuplicateRequest(emitter, "请求已在处理中或刚完成，已忽略重复提交");
            return emitter;
        }
        markChatRequestStarted(chatRequestKey);
        // 断连兜底：连接超时/出错/心跳发送失败时取消该轮 Agent 循环（轮次边界收口，
        // 取消分支会落库已流出的部分内容），防止客户端离开后循环继续空跑、结果永远无人接收。
        // 优先挂 requestId（每轮唯一）：若挂 sessionId，取消标志可能与 finish() 清理竞态残留，
        // 误杀同会话的下一轮循环
        final String cancelRequestIdKey = requestId != null && !requestId.trim().isEmpty() ? requestId.trim() : null;
        final Runnable cancelAgentOnDisconnect = () -> chatAgentCancelRegistry.cancel(
                cancelRequestIdKey,
                cancelRequestIdKey != null ? null
                        : (chatSession.getId() != null ? String.valueOf(chatSession.getId()) : null));
        final ScheduledFuture<?> heartbeatTask = startHeartbeat(emitter, "chat", cancelAgentOnDisconnect);
        emitter.onCompletion(() -> { stopHeartbeat(heartbeatTask); markChatRequestFinished(chatRequestKey); });
        emitter.onTimeout(() -> { stopHeartbeat(heartbeatTask); markChatRequestFinished(chatRequestKey); cancelAgentOnDisconnect.run(); });
        emitter.onError((ex) -> { stopHeartbeat(heartbeatTask); markChatRequestFinished(chatRequestKey); cancelAgentOnDisconnect.run(); });

        // 用户消息在发起 Agent 请求前即入库，防止客户端断连导致数据丢失
        persistChatMessage(chatSession, "user", "prompt", message, null);

        try {
            logger.info("========== 通用对话 ==========");
            logger.info("Message: {}", message);
            logger.info("UserId: {}", chatUserId);
            logger.info("ConversationId: {}", finalConversationId);
            logger.info("==========================================");

            // ① 立即推送"等待响应"提示，让前端感知请求已到达
            Map<String, Object> waitingData = new HashMap<>();
            waitingData.put("event", "thinking");
            waitingData.put("thinking", "正在等待 AI 响应...");
            waitingData.put("answer", "");
            waitingData.put("conversation_id", finalConversationId);
            waitingData.put("session_id", chatSession.getId());
            emitter.send(SseEmitter.event().name("message").data(waitingData));

            final StringBuilder fullAnswerBuilder = new StringBuilder();
            final StringBuilder fullThinkingBuilder = new StringBuilder();
            Map<String, Object> inputs = buildChatInputs(AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT);
            logAgentInputMeta("chat", inputs);

            defectAuditExecutor.execute(() -> {
                // chat Agent 工具循环轨迹（开关关闭时恒空）：SSE tool 事件写入 → 落库 toolTrace
                List<Map<String, Object>> toolTrace =
                        java.util.Collections.synchronizedList(new ArrayList<Map<String, Object>>());
                try {
                    // 对话技能命中：先解析（含 chat 钩子脚本）并推 SSE 命中事件，注入段随请求进 runtime
                    com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillPromptEnricher.ChatSkillHit skillHit =
                            chatSkillEnricher.resolve(chatSession.getProjectId(), chatSession.getId(), message);
                    sendSkillHitEvent(emitter, skillHit, finalConversationId, chatSession.getId());
                    final String skillHitJson = serializeSkillHit(skillHit, true);
                    // chat Agent 工具循环事件监听：工具起止 → SSE tool 事件 + 轨迹采集；轮次边界 → 取消检查
                    final String cancelRequestId = requestId;
                    final String cancelSessionKey = chatSession.getId() != null
                            ? String.valueOf(chatSession.getId()) : null;
                    com.codeaudit.code_audit_backend.audit.ai.agentloop.ChatAgentEventListener chatAgentListener =
                            new com.codeaudit.code_audit_backend.audit.ai.agentloop.ChatAgentEventListener() {
                                @Override
                                public void onTurnStarted(int turn) {
                                    // 取消检查：异常向上传播中断循环（ChatAgentEventBridge 语义）
                                    if (chatAgentCancelRegistry.isCancelled(cancelRequestId, cancelSessionKey)) {
                                        throw new com.codeaudit.code_audit_backend.audit.ai.ChatAgentCancelledException(
                                                "用户已停止本轮对话");
                                    }
                                }

                                @Override
                                public void onToolStarted(int seq, int turn, String toolName, Map<String, Object> args) {
                                    Map<String, Object> frame = new LinkedHashMap<>();
                                    frame.put("event", "tool");
                                    frame.put("seq", seq);
                                    frame.put("turn", turn);
                                    frame.put("tool", toolName);
                                    frame.put("args", sanitizeToolArgs(args));
                                    frame.put("status", "running");
                                    frame.put("conversation_id", finalConversationId);
                                    frame.put("session_id", chatSession.getId());
                                    sendToolFrame(emitter, frame);
                                    Map<String, Object> traceEntry = new LinkedHashMap<>();
                                    traceEntry.put("seq", seq);
                                    traceEntry.put("turn", turn);
                                    traceEntry.put("tool", toolName);
                                    traceEntry.put("args", frame.get("args"));
                                    traceEntry.put("status", "running");
                                    toolTrace.add(traceEntry);
                                }

                                @Override
                                public void onToolCompleted(int seq, int turn, String toolName,
                                                            long durationMs, boolean success, String error) {
                                    Map<String, Object> frame = new LinkedHashMap<>();
                                    frame.put("event", "tool");
                                    frame.put("seq", seq);
                                    frame.put("turn", turn);
                                    frame.put("tool", toolName);
                                    frame.put("status", success ? "done" : "error");
                                    frame.put("durationMs", durationMs);
                                    if (!success && error != null) {
                                        frame.put("error", abbreviate(error, 200));
                                    }
                                    frame.put("conversation_id", finalConversationId);
                                    frame.put("session_id", chatSession.getId());
                                    sendToolFrame(emitter, frame);
                                    for (Map<String, Object> entry : toolTrace) {
                                        if (entry.get("seq") instanceof Number
                                                && seq == ((Number) entry.get("seq")).intValue()) {
                                            entry.put("status", success ? "done" : "error");
                                            entry.put("durationMs", durationMs);
                                            if (!success && error != null) {
                                                entry.put("error", abbreviate(error, 200));
                                            }
                                        }
                                    }
                                }
                            };
                    NativeAgentOutcome outcome = nativeAgentRuntime.run(
                            NativeAgentRequest.chat(chatSession.getId(), message, chatSession.getProjectId(),
                                    resolveChatModelOverride(chatSession.getProjectId()),
                                    skillHit != null ? skillHit.getSection() : null),
                            new SkillEngineInvoker.StreamDeltaListener() {
                                private void checkCancelled() {
                                    // 即点即停：流式 delta 期间检出取消（轮次边界检查之外的长流式调用兜底），
                                    // 异常沿 client→invoker→runner 向上传播，由 controller 取消收口分支处理
                                    if (chatAgentCancelRegistry.isCancelled(cancelRequestId, cancelSessionKey)) {
                                        throw new com.codeaudit.code_audit_backend.audit.ai.ChatAgentCancelledException(
                                                "用户已停止本轮对话");
                                    }
                                }

                                @Override
                                public void onThinkingDelta(String delta) {
                                    checkCancelled();
                                    if (delta == null || delta.isEmpty()) {
                                        return;
                                    }
                                    fullThinkingBuilder.append(delta);
                                    try {
                                        Map<String, Object> eventData = new HashMap<>();
                                        eventData.put("event", "message");
                                        eventData.put("thinking", delta);
                                        eventData.put("message", "");
                                        eventData.put("answer", "");
                                        eventData.put("conversation_id", finalConversationId);
                                        emitter.send(SseEmitter.event().name("message").data(eventData));
                                    } catch (Exception e) {
                                        logger.error("SSE 推送事件失败: {}", e.getMessage());
                                    }
                                }

                                @Override
                                public void onAnswerDelta(String delta) {
                                    checkCancelled();
                                    if (delta == null || delta.isEmpty()) {
                                        return;
                                    }
                                    fullAnswerBuilder.append(delta);
                                    try {
                                        Map<String, Object> eventData = new HashMap<>();
                                        eventData.put("event", "message");
                                        eventData.put("thinking", "");
                                        eventData.put("message", "");
                                        eventData.put("answer", delta);
                                        eventData.put("fullAnswer", fullAnswerBuilder.toString());
                                        eventData.put("conversation_id", finalConversationId);
                                        emitter.send(SseEmitter.event().name("message").data(eventData));
                                    } catch (Exception e) {
                                        logger.error("SSE 推送事件失败: {}", e.getMessage());
                                    }
                                }
                            },
                            chatAgentListener);
                    Long assistantMessageId = null;
                    // 循环路径：最终答案以 outcome 为准（fullAnswerBuilder 含中间轮文本）；
                    // thinking 落库 = 流式 thinking + 中间轮正文（历史回放以思考态呈现）
                    String finalAnswer = outcome.hasAnswer() ? outcome.getFullAnswer()
                            : fullAnswerBuilder.toString().trim();
                    String persistedThinking = buildPersistedThinking(
                            fullThinkingBuilder.toString(), outcome.getIntermediateTexts());
                    String metadataJson = mergeToolTraceIntoMetadata(skillHitJson, toolTrace,
                            outcome.getAgentTurns(), outcome.getLlmCalls());
                    // 注意：循环中途出错时 outcome 可能带"中间轮文本兜底答案"（OutcomeAdapter 回看
                    // 最后一条非空 assistant），错误必须显式暴露——不能因 hasAnswer 吞掉。
                    // 已流出的部分内容随错误消息一并落库（toolTrace 保留在元数据里）。
                    if (outcome.getError() != null && !outcome.hasAnswer() && finalAnswer.isEmpty()) {
                        String readable = LlmErrorClassifier.humanize(outcome.getError());
                        persistChatMessage(chatSession, "assistant", "error", readable, null);
                        sendModelErrorAsMessage(emitter, readable);
                    } else if (outcome.getError() != null) {
                        String readable = LlmErrorClassifier.humanize(outcome.getError());
                        // 中途失败：落库已有部分内容 + 追加失败说明，SSE 推 error 帧让前端重试入口可用
                        if (!finalAnswer.isEmpty()) {
                            assistantMessageId = persistAssistantOutcome(chatSession, finalAnswer,
                                    persistedThinking, null, metadataJson);
                        }
                        persistChatMessage(chatSession, "assistant", "error", readable, null);
                        sendModelErrorAsMessage(emitter, readable);
                    } else {
                        assistantMessageId = persistAssistantOutcome(chatSession, finalAnswer,
                                persistedThinking, null, metadataJson);
                    }
                    // 对话技能扫描快照落库（组件清单+漏洞 → 组件风险；快照任务替换语义），失败开放不影响对话
                    Map<String, Object> ingestSummary = null;
                    if (skillHit != null && assistantMessageId != null) {
                        try {
                            com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillScanIngestService.IngestSummary ingested =
                                    chatSkillScanIngestService.ingest(chatSession.getProjectId(), chatSession.getId(), skillHit);
                            if (ingested != null) {
                                ingestSummary = new LinkedHashMap<>();
                                ingestSummary.put("taskId", ingested.getTaskId());
                                ingestSummary.put("components", ingested.getComponents());
                                ingestSummary.put("vulns", ingested.getVulns());
                                skillHit.setIngestSummary(ingestSummary);
                            }
                        } catch (Exception ingestError) {
                            logger.warn("对话技能扫描快照落库异常（不影响对话）: {}", ingestError.getMessage());
                        }
                    }
                    chatSession.setLastMessageAt(new Date());
                    aiChatSessionRepository.save(chatSession);
                    // 快照已同步组件风险 → 前端 toast 提示（失败开放，不影响 complete 事件）
                    if (ingestSummary != null) {
                        try {
                            Map<String, Object> ingestEvent = new HashMap<>(ingestSummary);
                            ingestEvent.put("event", "skill_ingest");
                            ingestEvent.put("skillIds", skillHit.getSkillIds());
                            ingestEvent.put("session_id", chatSession.getId());
                            emitter.send(SseEmitter.event().name("message").data(ingestEvent));
                        } catch (Exception eventError) {
                            logger.debug("skill_ingest SSE 推送失败: {}", eventError.getMessage());
                        }
                    }
                    Map<String, Object> completeData = new HashMap<>();
                    completeData.put("status", "complete");
                    if (finalConversationId != null) {
                        completeData.put("conversation_id", finalConversationId);
                    }
                    completeData.put("session_id", chatSession.getId());
                    // 落库消息 id：前端据此立即可用消息级能力（技能产物下载），不必等历史刷新
                    if (assistantMessageId != null) {
                        completeData.put("message_id", assistantMessageId);
                    }
                    // Agent 循环元信息（开关关闭时 turns=0，前端不展示工具轨迹态）
                    if (!toolTrace.isEmpty()) {
                        completeData.put("agent_loop", true);
                        completeData.put("tool_calls", toolTrace.size());
                    }
                    emitter.send(SseEmitter.event().name("complete").data(completeData));
                    emitter.complete();
                } catch (com.codeaudit.code_audit_backend.audit.ai.ChatAgentCancelledException cancel) {
                    logger.info("chat Agent 循环被用户取消 session={}: {}", chatSession.getId(), cancel.getMessage());
                    try {
                        // 取消收口：落库已有部分内容（无则跳过），complete 携带 cancelled=true
                        String partial = fullAnswerBuilder.toString().trim();
                        if (!partial.isEmpty()) {
                            persistAssistantOutcome(chatSession, partial,
                                    buildPersistedThinking(fullThinkingBuilder.toString(), null),
                                    null, mergeToolTraceIntoMetadata(null, toolTrace, 0, 0));
                        }
                        chatSession.setLastMessageAt(new Date());
                        aiChatSessionRepository.save(chatSession);
                        Map<String, Object> completeData = new HashMap<>();
                        completeData.put("status", "complete");
                        completeData.put("cancelled", true);
                        completeData.put("session_id", chatSession.getId());
                        if (!toolTrace.isEmpty()) {
                            completeData.put("agent_loop", true);
                            completeData.put("tool_calls", toolTrace.size());
                        }
                        emitter.send(SseEmitter.event().name("complete").data(completeData));
                        emitter.complete();
                    } catch (Exception ex) {
                        emitter.completeWithError(cancel);
                    }
                } catch (Exception e) {
                    logger.error("自建 Agent 对话失败: {}", e.getMessage(), e);
                    // 异常收口也必须落库：已流出的部分回答 + 错误说明一并入库，
                    // 否则客户端断开后整轮对话无痕丢失（会话永远只剩 1 条用户消息）
                    try {
                        String readable = e.getMessage() == null ? null : LlmErrorClassifier.humanize(e.getMessage());
                        if (readable == null || readable.trim().isEmpty()) {
                            readable = "对话执行异常（" + e.getClass().getSimpleName() + "），详见后端日志";
                        }
                        String partial = fullAnswerBuilder.toString().trim();
                        if (!partial.isEmpty()) {
                            persistAssistantOutcome(chatSession, partial,
                                    buildPersistedThinking(fullThinkingBuilder.toString(), null),
                                    null, mergeToolTraceIntoMetadata(null, toolTrace, 0, 0));
                        }
                        persistChatMessage(chatSession, "assistant", "error", readable, null);
                        chatSession.setLastMessageAt(new Date());
                        aiChatSessionRepository.save(chatSession);
                    } catch (Exception persistEx) {
                        logger.error("异常收口落库失败 session={}: {}", chatSession.getId(), persistEx.getMessage());
                    }
                    try {
                        sendModelErrorAsMessage(emitter, e.getMessage());
                        Map<String, Object> completeData = new HashMap<>();
                        completeData.put("status", "complete");
                        completeData.put("session_id", chatSession.getId());
                        emitter.send(SseEmitter.event().name("complete").data(completeData));
                        emitter.complete();
                    } catch (Exception ex) {
                        emitter.completeWithError(e);
                    }
                } catch (Throwable t) {
                    // Error 类兜底（OOM/StackOverflow 等）：catch(Exception) 接不住，曾导致线程静默死亡、
                    // 既不落库也不发 complete。此处记录 + 尽力落库；吞掉 Error 是权衡——工作线程继续存活
                    // 比线程池静默替换更可观测。
                    logger.error("自建 Agent 对话发生 Error 级异常 session={}: {}", chatSession.getId(), String.valueOf(t), t);
                    try {
                        persistChatMessage(chatSession, "assistant", "error",
                                "对话执行发生严重异常（" + t.getClass().getSimpleName() + "），详见后端日志", null);
                        chatSession.setLastMessageAt(new Date());
                        aiChatSessionRepository.save(chatSession);
                    } catch (Exception persistEx) {
                        logger.error("Error 收口落库失败 session={}: {}", chatSession.getId(), persistEx.getMessage());
                    }
                    try {
                        emitter.complete();
                    } catch (Exception ignored) {
                    }
                } finally {
                    chatAgentCancelRegistry.finish(requestId, chatSession.getId() != null
                            ? String.valueOf(chatSession.getId()) : null);
                    stopHeartbeat(heartbeatTask);
                    markChatRequestFinished(chatRequestKey);
                }
            });
        } catch (Exception e) {
            logger.error("启动 chat 流式会话失败: {}", e.getMessage());
            try {
                String errMsg = e.getMessage() != null ? e.getMessage() : "启动 AI 会话失败";
                persistAssistantOutcome(chatSession, null, errMsg);
                chatSession.setLastMessageAt(new Date());
                aiChatSessionRepository.save(chatSession);
                sendModelErrorAsMessage(emitter, errMsg);
                Map<String, Object> completeData = new HashMap<>();
                completeData.put("status", "complete");
                if (finalConversationId != null) {
                    completeData.put("conversation_id", finalConversationId);
                }
                completeData.put("session_id", chatSession.getId());
                emitter.send(SseEmitter.event().name("complete").data(completeData));
                emitter.complete();
            } catch (Exception ex) {
                emitter.completeWithError(e);
            }
            stopHeartbeat(heartbeatTask);
            markChatRequestFinished(chatRequestKey);
        }

        return emitter;
    }

    /** 停止 chat Agent 工具循环（前端「停止」按钮）：置位后循环在下一轮次边界中断。 */
    @PostMapping("/chat/cancel")
    public ResponseEntity<Map<String, Object>> cancelChat(@RequestParam(required = false) String requestId,
                                                          @RequestParam(required = false) Long sessionId) {
        chatAgentCancelRegistry.cancel(requestId, sessionId != null ? String.valueOf(sessionId) : null);
        Map<String, Object> body = new HashMap<>();
        body.put("cancelled", true);
        return ResponseEntity.ok(body);
    }

    /** SSE tool 事件帧发送（失败开放，不影响循环）。 */
    private void sendToolFrame(SseEmitter emitter, Map<String, Object> frame) {
        try {
            emitter.send(SseEmitter.event().name("tool").data(frame));
        } catch (Exception e) {
            logger.debug("tool SSE 帧推送失败: {}", e.getMessage());
        }
    }

    /** 工具参数脱敏预览：剔除服务端注入键（projectId），截断到 300 字符。 */
    private String sanitizeToolArgs(Map<String, Object> args) {
        if (args == null || args.isEmpty()) {
            return "{}";
        }
        try {
            Map<String, Object> view = new LinkedHashMap<>(args);
            view.remove("projectId");
            view.remove("context");
            view.remove("parsed");
            String json = objectMapper.writeValueAsString(view);
            return json.length() > 300 ? json.substring(0, 300) + "…" : json;
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String abbreviate(String text, int max) {
        if (text == null || text.length() <= max) {
            return text;
        }
        return text.substring(0, max) + "…";
    }

    /** 落库 thinking = 流式 thinking + Agent 循环中间轮正文（分隔拼接；均空返回 null）。 */
    private String buildPersistedThinking(String streamedThinking, List<String> intermediateTexts) {
        StringBuilder sb = new StringBuilder();
        if (streamedThinking != null && !streamedThinking.trim().isEmpty()) {
            sb.append(streamedThinking.trim());
        }
        if (intermediateTexts != null) {
            for (String text : intermediateTexts) {
                if (text == null || text.trim().isEmpty()) {
                    continue;
                }
                if (sb.length() > 0) {
                    sb.append("\n\n");
                }
                sb.append(text.trim());
            }
        }
        return sb.length() > 0 ? sb.toString() : null;
    }

    /**
     * contextMetadataJson 合成：skillHit 字段（顶层，向后兼容）+ toolTrace/agentTurns/llmCalls。
     * skillHitJson 为空时仅写循环元数据；序列化失败退回原 skillHitJson（失败开放）。
     */
    private String mergeToolTraceIntoMetadata(String skillHitJson, List<Map<String, Object>> toolTrace,
                                              int agentTurns, int llmCalls) {
        if ((toolTrace == null || toolTrace.isEmpty()) && (skillHitJson == null || skillHitJson.trim().isEmpty())) {
            return skillHitJson;
        }
        try {
            Map<String, Object> merged = new LinkedHashMap<>();
            if (skillHitJson != null && !skillHitJson.trim().isEmpty()) {
                merged.putAll(objectMapper.readValue(skillHitJson,
                        new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {}));
            }
            if (toolTrace != null && !toolTrace.isEmpty()) {
                merged.put("toolTrace", toolTrace);
                merged.put("agentTurns", agentTurns);
                merged.put("llmCalls", llmCalls);
            }
            return objectMapper.writeValueAsString(merged);
        } catch (Exception e) {
            logger.warn("toolTrace 元数据合成失败（退回 skillHit 元数据）: {}", e.getMessage());
            return skillHitJson;
        }
    }

    private ScheduledFuture<?> startHeartbeat(SseEmitter emitter, String scope) {
        return startHeartbeat(emitter, scope, null);
    }

    /**
     * 带断连感知的心跳：SSE 发送失败即客户端已断开——停跳并回调 onDead（仅一次）。
     * chat 用它触发 Agent 循环取消，避免连接已死后循环继续空跑烧 token。
     */
    private ScheduledFuture<?> startHeartbeat(SseEmitter emitter, String scope, Runnable onDead) {
        final java.util.concurrent.atomic.AtomicReference<ScheduledFuture<?>> selfRef =
                new java.util.concurrent.atomic.AtomicReference<>();
        final java.util.concurrent.atomic.AtomicBoolean deadNotified =
                new java.util.concurrent.atomic.AtomicBoolean(false);
        ScheduledFuture<?> future = heartbeatScheduler.scheduleAtFixedRate(() -> {
            try {
                Map<String, Object> hb = new HashMap<>();
                hb.put("event", "heartbeat");
                hb.put("scope", scope);
                hb.put("ts", System.currentTimeMillis());
                emitter.send(SseEmitter.event().name("heartbeat").data(hb));
            } catch (Exception e) {
                if (deadNotified.compareAndSet(false, true)) {
                    ScheduledFuture<?> self = selfRef.get();
                    if (self != null) {
                        self.cancel(false);
                    }
                    if (onDead != null) {
                        try {
                            onDead.run();
                        } catch (Exception ignored) {
                        }
                    }
                }
            }
        }, 15, 15, java.util.concurrent.TimeUnit.SECONDS);
        selfRef.set(future);
        return future;
    }

    private void stopHeartbeat(ScheduledFuture<?> task) {
        if (task != null && !task.isCancelled()) {
            task.cancel(true);
        }
    }

    private String buildChatRequestKey(String userId, long systemId, long projectId, String requestId) {
        if (requestId == null || requestId.trim().isEmpty()) {
            return "";
        }
        return userId + "|" + systemId + "|" + projectId + "|" + requestId.trim();
    }

    private boolean isDuplicateChatRequest(String requestKey) {
        if (requestKey == null || requestKey.isEmpty()) return false;
        long now = System.currentTimeMillis();
        // 先检查 runtimeCache.getRecentChatRequests()（已完成），避免误写 inFlight
        Long doneAt = runtimeCache.getRecentChatRequests().get(requestKey);
        if (doneAt != null && now - doneAt < CHAT_REQUEST_DEDUP_TTL_MS) return true;
        // putIfAbsent 原子完成"检查+写入"，消除并发漏检
        Long existing = runtimeCache.getInFlightChatRequests().putIfAbsent(requestKey, now);
        if (existing != null && now - existing < CHAT_REQUEST_DEDUP_TTL_MS) return true;
        // putIfAbsent 成功写入即标记已启动，无需额外调 markChatRequestStarted
        cleanupExpiredChatRequestMarks(now);
        return false;
    }

    private void markChatRequestStarted(String requestKey) {
        // isDuplicateChatRequest 通过 putIfAbsent 已完成原子写入，此处仅做清理
        if (requestKey == null || requestKey.isEmpty()) return;
        cleanupExpiredChatRequestMarks(System.currentTimeMillis());
    }

    private void markChatRequestFinished(String requestKey) {
        if (requestKey == null || requestKey.isEmpty()) return;
        long now = System.currentTimeMillis();
        runtimeCache.getInFlightChatRequests().remove(requestKey);
        runtimeCache.getRecentChatRequests().put(requestKey, now);
        cleanupExpiredChatRequestMarks(now);
    }

    private void cleanupExpiredChatRequestMarks(long now) {
        final long expireBefore = now - CHAT_REQUEST_DEDUP_TTL_MS;
        runtimeCache.getInFlightChatRequests().entrySet().removeIf(e -> e.getValue() < expireBefore);
        runtimeCache.getRecentChatRequests().entrySet().removeIf(e -> e.getValue() < expireBefore);
    }

    private void completeDuplicateRequest(SseEmitter emitter, String message) {
        try {
            Map<String, Object> eventData = new HashMap<>();
            eventData.put("event", "message");
            eventData.put("answer", message);
            eventData.put("message", message);
            emitter.send(SseEmitter.event().name("message").data(eventData));
            Map<String, Object> completeData = new HashMap<>();
            completeData.put("status", "complete");
            emitter.send(SseEmitter.event().name("complete").data(completeData));
            emitter.complete();
        } catch (Exception e) {
            emitter.completeWithError(e);
        }
    }

    /**
     * 会话历史。前端内存整改 P1（《开发设计方案-前端大内容内存崩溃整改.md》§4.1）新增可选参数，
     * 不带任何新参数 = 原全量行为逐字节不变（defectPanelHistory 等旧消费方零影响）：
     * <ul>
     *   <li>{@code page}：从最近一页往前翻（page=0 = 最近 size 条，返回仍按时间正序）</li>
     *   <li>{@code size}：页大小，默认 50，上限 200</li>
     *   <li>{@code view=summary}：不下发 thinking / toolTrace（回放冷进入轻量化）</li>
     *   <li>{@code defectId}：按消息 contextMetadataJson.defectId 过滤（批量缺陷块按需拉思考过程）</li>
     * </ul>
     * 响应附带 {@code total}（过滤后总数）与 {@code hasMore}（是否还有更早消息）。
     */
    @GetMapping("/chat/history")
    public ResponseEntity<Map<String, Object>> getChatHistory(@RequestParam(required = false) String userId,
                                                              @RequestParam(required = false) Long systemId,
                                                              @RequestParam(required = false) Long projectId,
                                                              @RequestParam(required = false) String scene,
                                                              @RequestParam(required = false) Long pathId,
                                                              @RequestParam(required = false) String pathKeyHash,
                                                              @RequestParam(required = false) Long sessionId,
                                                              @RequestParam(required = false) Integer page,
                                                              @RequestParam(required = false) Integer size,
                                                              @RequestParam(required = false, defaultValue = "full") String view,
                                                              @RequestParam(required = false) Long defectId) {
        String chatUserId = resolveChatUserId(projectId);
        Map<String, Object> result = new HashMap<>();
        String resolvedScene = resolvePathHistoryScene(normalizeScene(scene), pathId, pathKeyHash);
        boolean summaryView = "summary".equalsIgnoreCase(view);
        int pageSize = size == null ? 50 : Math.max(1, Math.min(size, 200));
        // 单会话场景支持 sessionId 精确路由（多会话）；聚合场景（all/缺陷级）仍按 scene 展开
        AiChatSession routed = routeSessionById(sessionId, projectId, resolvedScene);
        List<AiChatSession> sessions = routed != null
                ? Collections.singletonList(routed)
                : resolveHistorySessions(chatUserId, systemId, projectId, resolvedScene);
        if (sessions.isEmpty()) {
            result.put("conversationId", null);
            result.put("sessionId", sessionId);
            result.put("messages", Collections.emptyList());
            result.put("scene", resolvedScene);
            result.put("total", 0);
            result.put("hasMore", false);
            return ResponseEntity.ok(result);
        }

        List<AiChatMessage> records = new ArrayList<>();
        String conversationId = null;
        Long sessionIdValue = null;
        String sceneValue = resolvedScene;
        if (routed == null
                && ("all".equals(resolvedScene)
                || AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT.equals(resolvedScene)
                || isDefectLevelScene(resolvedScene))) {
            for (AiChatSession s : sessions) {
                records.addAll(aiChatMessageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(s.getId()));
            }
            records.sort((a, b) -> {
                int cmp = a.getMessageTime().compareTo(b.getMessageTime());
                if (cmp != 0) return cmp;
                return a.getId().compareTo(b.getId());
            });
            if (!sessions.isEmpty()) {
                conversationId = sessions.get(0).getConversationId();
                sessionIdValue = sessions.get(0).getId();
            }
        } else {
            AiChatSession session = sessions.get(0);
            records = new ArrayList<>(aiChatMessageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(session.getId()));
            conversationId = session.getConversationId();
            sessionIdValue = session.getId();
            sceneValue = session.getScene();
        }

        // defectId 过滤（batch_defect 消息 contextMetadataJson.defectId）
        if (defectId != null) {
            List<AiChatMessage> filtered = new ArrayList<>();
            for (AiChatMessage record : records) {
                if (messageMetadataDefectIdEquals(record.getContextMetadataJson(), defectId)) {
                    filtered.add(record);
                }
            }
            records = filtered;
        }

        // 分页：page=0 取最近一页；返回保持时间正序。hasMore = 还有更早消息
        long total = records.size();
        boolean hasMore = false;
        if (page != null) {
            int p = Math.max(0, page);
            int to = (int) Math.max(0L, total - (long) p * pageSize);
            int from = (int) Math.max(0L, total - (long) (p + 1) * pageSize);
            hasMore = from > 0;
            records = new ArrayList<>(records.subList(from, to));
        }

        List<Map<String, Object>> messages = new ArrayList<>();
        for (AiChatMessage record : records) {
            Map<String, Object> row = new HashMap<>();
            row.put("id", record.getId());
            row.put("role", record.getRole());
            row.put("category", record.getCategory());
            row.put("content", record.getContent());
            // summary 视图不下发 thinking（批量回放冷进入轻量化；按需经 defectId&view=full 再取），
            // 但回带轻量 defectId 标量，供前端回放行渲染「查看思考过程」按需入口
            if (summaryView) {
                Long metaDefectId = extractMetadataDefectId(record.getContextMetadataJson());
                if (metaDefectId != null) {
                    row.put("defectId", metaDefectId);
                }
            } else {
                row.put("thinking", record.getThinking());
            }
            row.put("timestamp", record.getMessageTime());
            HitDefectAuditModelSnapshot modelSnapshot = readModelSnapshot(record.getModelSnapshotJson());
            if (modelSnapshot != null) {
                row.put("modelSnapshot", modelSnapshot);
            }
            Map<String, Object> skillHit = readSkillHitMetadata(record.getContextMetadataJson());
            if (skillHit != null) {
                // exportData 全量仅落库供下载端点回读，历史列表不下发（防 payload 膨胀）
                skillHit.remove("exportData");
                skillHit.remove("toolTrace");
                row.put("skillHit", skillHit);
            }
            // chat Agent 循环工具轨迹（无循环/旧消息为 null，前端按无轨迹渲染）；summary 视图不下发
            if (!summaryView) {
                List<Map<String, Object>> toolTrace = readToolTraceMetadata(record.getContextMetadataJson());
                if (toolTrace != null) {
                    row.put("toolTrace", toolTrace);
                }
            }
            // 批量审计收尾总结（category=batch_summary）：contextMetadataJson.summary 透出为 summary 对象，
            // 供前端渲染总结卡片（summary / full 视图都带；该消息不含 thinking / toolTrace）
            if (com.codeaudit.code_audit_backend.audit.ai.BatchAuditSessionRecorder.CATEGORY_BATCH_SUMMARY
                    .equals(record.getCategory())) {
                Map<String, Object> batchSummary = readBatchSummaryMetadata(record.getContextMetadataJson());
                if (batchSummary != null) {
                    row.put("summary", batchSummary);
                }
            }
            messages.add(row);
        }
        result.put("conversationId", conversationId);
        result.put("sessionId", sessionIdValue);
        result.put("scene", sceneValue);
        result.put("messages", messages);
        result.put("total", total);
        result.put("hasMore", hasMore);
        return ResponseEntity.ok(result);
    }

    /**
     * 消息级技能产物下载：chat 钩子脚本声明的 data.export（随 assistant 消息落库）
     * → 平台渲染的完整 CSV（UTF-8 BOM、分节、RFC4180 转义）。任何技能通用，平台不感知领域语义。
     */
    @GetMapping("/chat/messages/{messageId}/skill-export")
    @SuppressWarnings("unchecked")
    public ResponseEntity<byte[]> downloadSkillExport(@PathVariable Long messageId) {
        AiChatMessage message = aiChatMessageRepository.findById(messageId).orElse(null);
        if (message != null) {
            // 按消息 id 直操作的归属闸(2026-10 越权收口):消息所属会话必须可管理
            AiChatSession ownerSession = aiChatSessionRepository
                    .findById(message.getSessionId()).orElse(null);
            if (!canManageChatSession(ownerSession)) {
                return ResponseEntity.status(org.springframework.http.HttpStatus.FORBIDDEN)
                        .build();
            }
        }
        Map<String, Object> skillHit = message != null
                ? readSkillHitMetadata(message.getContextMetadataJson()) : null;
        Object exportRaw = skillHit != null ? skillHit.get("exportData") : null;
        if (!(exportRaw instanceof Map)) {
            return ResponseEntity.notFound().build();
        }
        try {
            Map<String, Object> exportData = (Map<String, Object>) exportRaw;
            byte[] csv = com.codeaudit.code_audit_backend.audit.ai.skill.SkillExportCsvRenderer.render(exportData);
            Object filenameRaw = exportData.get("filename");
            String filename = com.codeaudit.code_audit_backend.audit.ai.skill.SkillExportCsvRenderer.sanitizeFilename(
                    filenameRaw != null ? String.valueOf(filenameRaw) : null,
                    "skill-export-" + System.currentTimeMillis() + ".csv");
            return ResponseEntity.ok()
                    .header(org.springframework.http.HttpHeaders.CONTENT_DISPOSITION,
                            "attachment; filename=\"" + filename + "\"")
                    .contentType(new MediaType("text", "csv", java.nio.charset.StandardCharsets.UTF_8))
                    .body(csv);
        } catch (Exception e) {
            logger.warn("技能产物 CSV 渲染失败 messageId={}: {}", messageId, e.getMessage());
            return ResponseEntity.notFound().build();
        }
    }

    /**
     * 多会话路由：sessionId 命中且属于该项目的 active 会话才生效；聚合场景忽略。
     * 归属闸(2026-10 越权收口补全)：无项目上下文的个人会话单读同样必须过归属判定
     * ——此前仅项目面过滤,个人会话可被任意登录用户按 id 枚举读取。
     */
    private AiChatSession routeSessionById(Long sessionId, Long projectId, String resolvedScene) {
        if (sessionId == null || sessionId <= 0) {
            return null;
        }
        if ("all".equals(resolvedScene)
                || AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT.equals(resolvedScene)
                || isDefectLevelScene(resolvedScene)) {
            return null;
        }
        AiChatSession found = aiChatSessionRepository.findById(sessionId).orElse(null);
        if (found == null || !"active".equals(found.getStatus())) {
            return null;
        }
        if (projectId != null && projectId > 0 && scopeId(projectId) != scopeId(found.getProjectId())) {
            return null;
        }
        if (projectId == null || projectId <= 0) {
            if (!canManageChatSession(found)) {
                return null;
            }
        }
        return found;
    }

    @DeleteMapping("/chat/history")
    public ResponseEntity<Map<String, Object>> clearChatHistory(@RequestParam(required = false) String userId,
                                                                @RequestParam(required = false) Long systemId,
                                                                @RequestParam(required = false) Long projectId,
                                                                @RequestParam(required = false) String scene,
                                                                @RequestParam(required = false) Long pathId,
                                                                @RequestParam(required = false) String pathKeyHash,
                                                                @RequestParam(required = false) Long sessionId) {
        String chatUserId = resolveChatUserId(projectId);
        String resolvedScene = resolvePathHistoryScene(normalizeScene(scene), pathId, pathKeyHash);
        long pid = scopeId(projectId);

        // 多会话：带 sessionId 时只删该会话（含消息），不再按场景整批清
        if (sessionId != null && sessionId > 0) {
            AiChatSession target = aiChatSessionRepository.findById(sessionId).orElse(null);
            if (!canManageChatSession(target)) {
                return ResponseEntity.status(org.springframework.http.HttpStatus.FORBIDDEN)
                        .body(errorBody("无权操作他人会话"));
            }
            boolean deleted = aiChatSessionService.deleteChatSession(sessionId);
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.CHAT_HISTORY_CLEAR, AiAuditLogEventType.STATUS_SUCCESS)
                    .operator(LogUtils.resolveUsername())
                    .projectId(projectId)
                    .systemId(systemId)
                    .sessionId(String.valueOf(sessionId))
                    .scene(target != null ? target.getScene() : resolvedScene)
                    .detail("clearedSessions", deleted ? 1 : 0)
                    .detail("bySessionId", true));
            Map<String, Object> result = new HashMap<>();
            result.put("status", "ok");
            result.put("scene", target != null ? target.getScene() : resolvedScene);
            result.put("sessionId", sessionId);
            return ResponseEntity.ok(result);
        }

        List<AiChatSession> sessions = resolveHistorySessions(chatUserId, systemId, projectId, resolvedScene);
        int cleared = sessions.size();
        // 消息行以 session_id 逻辑关联（无 FK 级联），先删消息再删会话，避免孤儿消息累积
        sessions.forEach(s -> {
            aiChatMessageRepository.deleteBySessionId(s.getId());
            aiChatSessionRepository.deleteById(s.getId());
        });
        if (pid > 0) {
            if ("all".equals(resolvedScene)) {
                runtimeCache.getConversationIds().remove(AiAuditRuntimeCacheService.projectConvKey(pid, AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT));
                runtimeCache.getConversationIds().remove(AiAuditRuntimeCacheService.projectConvKey(pid, AiAuditRuntimeCacheService.SCENE_STREAM_CHAT));
                evictDefectAuditConversationCache(pid);
                runtimeCache.getConversationIds().remove(AiAuditRuntimeCacheService.projectConvKey(pid, AiAuditRuntimeCacheService.SCENE_RAG_CHAT));
                runtimeCache.getConversationIds().remove(AiAuditRuntimeCacheService.projectConvKey(pid, AiAuditRuntimeCacheService.SCENE_RAG_BUILD));
            } else if (AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT.equals(resolvedScene)) {
                evictDefectAuditConversationCache(pid);
            } else if (isDefectLevelScene(resolvedScene)) {
                // 缺陷级清除连带删除了链路级会话，内存会话缓存按该缺陷前缀一并失效
                evictDefectConversationCache(pid, resolvedScene);
            } else {
                runtimeCache.getConversationIds().remove(AiAuditRuntimeCacheService.projectConvKey(pid, resolvedScene));
            }
        }
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.CHAT_HISTORY_CLEAR, AiAuditLogEventType.STATUS_SUCCESS)
                .operator(LogUtils.resolveUsername())
                .projectId(projectId)
                .systemId(systemId)
                .scene(resolvedScene)
                .detail("clearedSessions", cleared));
        Map<String, Object> result = new HashMap<>();
        result.put("status", "ok");
        result.put("scene", resolvedScene);
        return ResponseEntity.ok(result);
    }

    // ── 主聊天多会话管理：一项目多会话（对齐 ZCode 心智模型）──

    private static final int CHAT_SESSION_LIST_LIMIT = 50;

    /** 会话面板列表：active 会话按 lastMessageAt 倒序；标题缺失时由首条用户消息懒回填 */
    @GetMapping("/projects/{projectId}/chat-sessions")
    public ResponseEntity<Map<String, Object>> listChatSessions(
            @PathVariable("projectId") Long projectId,
            @RequestParam(value = "scene", defaultValue = AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT) String scene) {
        Map<String, Object> result = new HashMap<>();
        String normalized = normalizeChatManageScene(scene);
        if (projectId == null || projectId <= 0) {
            result.put("sessions", Collections.emptyList());
            result.put("total", 0);
            result.put("scene", normalized);
            return ResponseEntity.ok(result);
        }
        List<AiChatSession> sessions = aiChatSessionService.listChatSessions(projectId, normalized);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (AiChatSession s : sessions) {
            if (rows.size() >= CHAT_SESSION_LIST_LIMIT) {
                break;
            }
            Map<String, Object> row = chatSessionRow(s);
            row.put("kind", "chat");
            rows.add(row);
        }
        // 批量审计动态会话（batch_audit:{jobId}）：附批次状态/进度，供侧栏运行徽标与会话视图直取
        if (rows.size() < CHAT_SESSION_LIST_LIMIT) {
            List<AiChatSession> batchSessions = aiChatSessionRepository.findActiveByProjectAndScenePrefix(
                    projectId, AiAuditRuntimeCacheService.SCENE_BATCH_AUDIT_PREFIX);
            for (AiChatSession s : batchSessions) {
                if (rows.size() >= CHAT_SESSION_LIST_LIMIT) {
                    break;
                }
                Map<String, Object> row = chatSessionRow(s);
                row.put("kind", "batch");
                Long batchJobId = parseBatchJobIdFromScene(s.getScene());
                if (batchJobId != null) {
                    row.put("jobId", batchJobId);
                    aiAuditBatchJobRepository.findById(batchJobId).ifPresent(j -> {
                        row.put("jobStatus", j.getStatus() != null ? j.getStatus().name() : null);
                        row.put("jobProgress", j.getProgressPercent());
                    });
                }
                rows.add(row);
            }
        }
        // 入口巡检动态会话（entry_patrol:{jobId}，§8.2a 会话准入）：附批次状态/进度/三态计数——
        // 此前该前缀进不了列表，巡检批次在 AI 审计页完全不可见（后端三态计数零消费）
        if (rows.size() < CHAT_SESSION_LIST_LIMIT) {
            List<AiChatSession> patrolSessions = aiChatSessionRepository.findActiveByProjectAndScenePrefix(
                    projectId, "entry_patrol:");
            for (AiChatSession s : patrolSessions) {
                if (rows.size() >= CHAT_SESSION_LIST_LIMIT) {
                    break;
                }
                Map<String, Object> row = chatSessionRow(s);
                row.put("kind", "patrol");
                int sep = s.getScene() != null ? s.getScene().lastIndexOf(':') : -1;
                if (sep > 0) {
                    try {
                        Long patrolJobId = Long.parseLong(s.getScene().substring(sep + 1));
                        row.put("jobId", patrolJobId);
                        entryPatrolJobRepository.findById(patrolJobId).ifPresent(j -> {
                            row.put("jobStatus", j.getStatus() != null ? j.getStatus().name() : null);
                            row.put("jobProgress", j.getProgressPercent());
                            row.put("confirmedCount", j.getConfirmedCount());
                            row.put("reviewCount", j.getReviewCount());
                            row.put("rejectedCount", j.getRejectedCount());
                            row.put("totalCount", j.getTotalCount());
                        });
                    } catch (NumberFormatException ignored) {
                        // scene 非数字尾段：跳过 job 附着，仍保留会话行
                    }
                }
                rows.add(row);
            }
        }
        // 混合列表按最近活跃全局排序：批次运行中 lastMessageAt 持续更新，
        // 项目进入时自动选中的 list[0] 应是最新活跃会话（含进行中的批次会话）
        rows.sort((a, b) -> {
            java.util.Date ta = asDate(a.get("lastMessageAt"));
            java.util.Date tb = asDate(b.get("lastMessageAt"));
            if (ta == null && tb == null) {
                return 0;
            }
            if (ta == null) {
                return 1;
            }
            if (tb == null) {
                return -1;
            }
            return tb.compareTo(ta);
        });
        result.put("sessions", rows);
        result.put("total", rows.size());
        result.put("scene", normalized);
        return ResponseEntity.ok(result);
    }

    private static java.util.Date asDate(Object value) {
        return value instanceof java.util.Date ? (java.util.Date) value : null;
    }

    /** 会话列表行公共字段（kind/jobId/jobStatus 由调用方补充） */
    private Map<String, Object> chatSessionRow(AiChatSession s) {
        Map<String, Object> row = new HashMap<>();
        row.put("id", s.getId());
        row.put("title", aiChatSessionService.resolveTitle(s));
        row.put("scene", s.getScene());
        row.put("createdAt", s.getCreateTime());
        row.put("lastMessageAt", s.getLastMessageAt());
        row.put("messageCount", aiChatMessageRepository.countBySessionId(s.getId()));
        row.put("createdBy", s.getCreatedBy());
        return row;
    }

    /** batch_audit:{jobId} → jobId；非该形状返回 null */
    private static Long parseBatchJobIdFromScene(String scene) {
        if (scene == null || !AiAuditRuntimeCacheService.isBatchAuditScene(scene)) {
            return null;
        }
        try {
            return Long.valueOf(scene.substring(AiAuditRuntimeCacheService.SCENE_BATCH_AUDIT_PREFIX.length()));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** 会话重命名（仅主聊天/流式聊天会话；标题 ≤100 字符） */
    @PatchMapping("/chat-sessions/{sessionId}")
    public ResponseEntity<Map<String, Object>> renameChatSession(@PathVariable("sessionId") Long sessionId,
                                                                 @RequestBody Map<String, String> body) {
        String title = body == null || body.get("title") == null ? "" : body.get("title").trim();
        if (title.isEmpty() || title.length() > 100) {
            return ResponseEntity.badRequest().body(errorBody("标题不能为空且不超过 100 字符"));
        }
        AiChatSession session = aiChatSessionRepository.findById(sessionId).orElse(null);
        if (session == null) {
            return ResponseEntity.status(org.springframework.http.HttpStatus.NOT_FOUND).body(errorBody("会话不存在"));
        }
        if (!isChatManageScene(session.getScene())) {
            return ResponseEntity.badRequest().body(errorBody("该会话类型不支持重命名"));
        }
        if (!canManageChatSession(session)) {
            return ResponseEntity.status(org.springframework.http.HttpStatus.FORBIDDEN)
                    .body(errorBody("无权操作他人会话"));
        }
        AiChatSession renamed = aiChatSessionService.renameChatSession(sessionId, title);
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.CHAT_SESSION_RENAME, AiAuditLogEventType.STATUS_SUCCESS)
                .operator(LogUtils.resolveUsername())
                .projectId(renamed.getProjectId())
                .systemId(renamed.getSystemId())
                .sessionId(String.valueOf(sessionId))
                .scene(renamed.getScene())
                .detail("titleChars", title.length()));
        Map<String, Object> result = new HashMap<>();
        result.put("id", renamed.getId());
        result.put("title", renamed.getTitle());
        return ResponseEntity.ok(result);
    }

    /** 删除单个会话及其全部消息 */
    @DeleteMapping("/chat-sessions/{sessionId}")
    public ResponseEntity<Map<String, Object>> deleteChatSession(@PathVariable("sessionId") Long sessionId) {
        AiChatSession session = aiChatSessionRepository.findById(sessionId).orElse(null);
        boolean deleted = aiChatSessionService.deleteChatSession(sessionId);
        if (!deleted) {
            return ResponseEntity.status(org.springframework.http.HttpStatus.NOT_FOUND).body(errorBody("会话不存在"));
        }
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.CHAT_SESSION_DELETE, AiAuditLogEventType.STATUS_SUCCESS)
                .operator(LogUtils.resolveUsername())
                .projectId(session.getProjectId())
                .systemId(session.getSystemId())
                .sessionId(String.valueOf(sessionId))
                .scene(session.getScene())
                .detail("messageCleanup", true));
        Map<String, Object> result = new HashMap<>();
        result.put("status", "ok");
        result.put("sessionId", sessionId);
        return ResponseEntity.ok(result);
    }

    /** 会话管理场景白名单：仅主聊天与流式聊天支持多会话 UI；缺陷审计等系统管理会话不开放 */
    private static boolean isChatManageScene(String scene) {
        return AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT.equals(scene)
                || AiAuditRuntimeCacheService.SCENE_STREAM_CHAT.equals(scene);
    }

    private static String normalizeChatManageScene(String scene) {
        return isChatManageScene(scene) ? scene : AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT;
    }

    @GetMapping("/defects/{defectId}/paths")
    public ResponseEntity<Map<String, Object>> getDefectAuditPaths(@PathVariable Long defectId) {
        VulnerabilityDTO vulnerability = vulnerabilityService.getVulnerabilityById(defectId);
        List<VulnerabilityAuditPath> paths = vulnerabilityAuditPathService.materializePaths(vulnerability, false);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("defectId", defectId);
        result.put("projectId", vulnerability.getProjectId());
        result.put("pathCount", paths.size());
        result.put("paths", vulnerabilityAuditPathService.toResponseRows(paths));
        return ResponseEntity.ok(result);
    }

    private void sendMessage(String Type, String Slink, String Stack, String code) {
        try {
            String prompt = buildPrompt(Type, Slink, Stack, code);
            Map<String, Object> inputs = buildChatInputs(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT);
            logAgentInputMeta("test-agent", inputs);
            NativeAgentOutcome response = nativeAgentRuntime.run(NativeAgentRequest.report(prompt), null);
            logger.info("Native agent audit response: answerChars={} error={}",
                    response.getFullAnswer() != null ? response.getFullAnswer().length() : 0,
                    response.getError());
        } catch (Exception e) {
            logger.error("Failed to send message to native agent: {}", e.getMessage());
        }
    }

    private Map<String, Object> buildChatInputs(String scene) {
        Map<String, Object> inputs = new HashMap<>();
        String selectedModel = resolveLlmModelForScene(scene);
        if (selectedModel != null && !selectedModel.isEmpty()) {
            inputs.put(INPUT_KEY_LLM_MODEL, selectedModel);
        }
        return inputs;
    }

    /** 对话技能命中事件（event=skill_hit）：前端据此在回复气泡上展示「已命中技能」。null 静默跳过。 */
    private void sendSkillHitEvent(SseEmitter emitter,
                                   com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillPromptEnricher.ChatSkillHit hit,
                                   String conversationId, Long sessionId) {
        if (hit == null) {
            return;
        }
        try {
            Map<String, Object> skillData = new HashMap<>();
            skillData.put("event", "skill_hit");
            skillData.put("skillIds", hit.getSkillIds());
            skillData.put("skills", hit.getSkillViews());
            skillData.put("matchedKeywords", hit.getMatchedKeywords());
            skillData.put("dataContexts", hit.getDataContexts());
            skillData.put("scriptResult", hit.getScriptResult());
            if (hit.getExportData() != null && !hit.getExportData().isEmpty()) {
                skillData.put("export", com.codeaudit.code_audit_backend.audit.ai.skill.SkillExportCsvRenderer
                        .summarize(hit.getExportData()));
            }
            if (conversationId != null) {
                skillData.put("conversation_id", conversationId);
            }
            skillData.put("session_id", sessionId);
            emitter.send(SseEmitter.event().name("message").data(skillData));
        } catch (Exception e) {
            logger.warn("skill_hit SSE 推送失败（不影响对话主流程）: {}", e.getMessage());
        }
    }

    private String resolveLlmModelForScene(String scene) {
        // 未来可在此扩展场景级显式覆盖，当前采用“场景配置 > 系统默认”策略。
        if (AiAuditRuntimeCacheService.SCENE_RAG_CHAT.equals(scene)
                || AiAuditRuntimeCacheService.SCENE_RAG_BUILD.equals(scene)) {
            return readEnabledEnv("DIFY_LLM_MODEL_RAG");
        }
        // 主聊天、流式聊天、缺陷审计（含 defect_audit:{id}）均走代码审计模型。
        return readEnabledEnv("DIFY_LLM_MODEL_AUDIT");
    }

    /**
     * 对话（chat/stream-chat）模型解析：项目级 RAG 覆盖 > 系统 RAG_LLM 注册表绑定
     * > null（技能引擎复用 AUDIT_LLM 绑定解析）。
     * 聊天场景 resolver 使用 RAG_LLM 绑定的完整配置（端点+密钥+模型一起切换，跨 Provider 生效），
     * 因此仅当 RAG_LLM 存在注册表绑定时才返回模型名；旧 env 回退值不参与覆盖
     * （无绑定时聊天复用 AUDIT_LLM 完整配置，避免模型名/端点错配）。
     */
    private String resolveChatModelOverride(Long projectId) {
        if (projectId != null && projectId > 0) {
            try {
                com.codeaudit.code_audit_backend.dto.ProjectConfigDTO config =
                        projectConfigService.getProjectConfigByProjectId(projectId);
                String override = config != null
                        ? com.codeaudit.code_audit_backend.service.impl.ProjectConfigServiceImpl
                                .normalizeModelOverride(config.getAiRagModel())
                        : null;
                if (override != null) {
                    return override;
                }
            } catch (Exception e) {
                logger.warn("读取项目 RAG 模型覆盖失败，回退系统绑定 projectId={}: {}", projectId, e.getMessage());
            }
        }
        if (aiModelRegistryCompat.boundEndpointOrNull(
                com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose.RAG_LLM) == null) {
            return null;
        }
        String bound = aiModelRegistryCompat.boundModelOrEnv(
                com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose.RAG_LLM, "DIFY_LLM_MODEL_RAG");
        return bound != null && !bound.isEmpty() ? bound : null;
    }

    private String readEnabledEnv(String key) {
        EnvVariable var = envVariableRepository.findByVarName(key).orElse(null);
        if (var == null || !var.isEnabled() || var.getVarValue() == null) {
            return "";
        }
        return var.getVarValue().trim();
    }

    private void logAgentInputMeta(String scene, Map<String, Object> inputs) {
        String llmModel = inputs == null ? null : (String) inputs.get(INPUT_KEY_LLM_MODEL);
        logger.info("Agent 请求参数 scene={} hasLlmModel={} llmModel={}",
                scene, llmModel != null && !llmModel.isEmpty(), llmModel == null ? "" : llmModel);
    }

    private void sendModelErrorAsMessage(SseEmitter emitter, String error) throws Exception {
        String safe = (error == null || error.trim().isEmpty()) ? "模型服务调用失败" : error.trim();
        safe = LlmErrorClassifier.humanize(safe);
        if (safe == null || safe.trim().isEmpty()) {
            safe = "模型服务调用失败";
        }
        logger.error("模型返回错误并回传前端: {}", safe);
        Map<String, Object> eventData = ErrorResponses.toHttpBody(
                ErrorCode.AUDIT_MODEL_REQUEST_FAILED, safe, null);
        eventData.put("event", "error");
        eventData.put("thinking", "");
        eventData.put("answer", safe);
        eventData.put("message", safe);
        eventData.put("fullAnswer", safe);
        emitter.send(SseEmitter.event().name("message").data(eventData));
    }

    /** 助手侧落库：有正文写 response，有错误写 error，均无则写占位 error，避免仅 user 消息悬空。 */
    private void persistAssistantOutcome(AiChatSession session, String answer, String error) {
        persistAssistantOutcome(session, answer, error, null);
    }

    /** skillHitJson：对话技能命中元数据（含结构化脚本结果 + exportData 全量），随 assistant 消息落 contextMetadataJson 供历史回放渲染与产物下载。
     * 返回落库消息 id（SSE complete 事件 message_id 用）；未落库（错误兜底分支）返回 null。 */
    private Long persistAssistantOutcome(AiChatSession session, String answer, String error, String skillHitJson) {
        return persistAssistantOutcome(session, answer, null, error, skillHitJson);
    }

    /** chat Agent 循环版：thinking 落库（流式 thinking + 中间轮正文），metadataJson 含 toolTrace。 */
    private Long persistAssistantOutcome(AiChatSession session, String answer, String thinking,
                                         String error, String metadataJson) {
        if (error != null && !error.trim().isEmpty()) {
            persistChatMessage(session, "assistant", "error",
                    LlmErrorClassifier.humanize(error.trim()), null);
            return null;
        } else if (answer != null && !answer.trim().isEmpty()) {
            if (LlmErrorClassifier.isProviderFailure(answer)) {
                persistChatMessage(session, "assistant", "error",
                        LlmErrorClassifier.humanize(answer.trim()), null);
                return null;
            } else {
                AiChatMessage saved = persistChatMessage(session, "assistant", "response", answer.trim(),
                        thinking != null && !thinking.trim().isEmpty() ? thinking.trim() : null, metadataJson);
                return saved != null ? saved.getId() : null;
            }
        } else {
            persistChatMessage(session, "assistant", "error",
                    "模型未返回有效内容。请确认所选模型供应商可用、模型可正常返回，并在后端日志中查看详情。", null);
            return null;
        }
    }

    private String buildPrompt(String Type, String Slink, String Stack, String code) {
        String template;
        try {
            EnvVariable ev = envVariableRepository.findByVarName("Audit_prompt").orElse(null);
            if (ev != null && ev.isEnabled() && StringUtils.hasText(ev.getVarValue())) {
                template = ev.getVarValue();
            } else {
                logger.warn("Audit_prompt 未配置、未启用或值为空，使用内置默认模板");
                template = AuditPromptDefaults.DEFAULT_TEMPLATE;
            }
        } catch (Exception e) {
            logger.error("读取 Audit_prompt 失败: {}", e.getMessage());
            template = AuditPromptDefaults.DEFAULT_TEMPLATE;
        }
        // 使用 String.replace() 而非 replaceAll()，避免 $ \ 在替换串中被当作正则元字符
        template = template.replace("{Type}", Type != null ? Type : "");
        template = template.replace("{Slink}", Slink != null ? Slink : "");
        template = template.replace("{Stack}", Stack != null ? Stack : "");
        template = template.replace("{Code}", code != null ? code : "");
        return template;
    }

    private Long resolveSystemIdByProject(Long projectId) {
        if (projectId == null || projectId <= 0) {
            return 0L;
        }
        try {
            return projectRepository.findById(projectId)
                    .map(p -> p.getSystemId() == null ? 0L : p.getSystemId())
                    .orElse(0L);
        } catch (Exception e) {
            logger.warn("按项目解析 systemId 失败 projectId={}: {}", projectId, e.getMessage());
            return 0L;
        }
    }

    private List<AiChatSession> resolveHistorySessions(String chatUserId, Long systemId, Long projectId, String resolvedScene) {
        long pid = scopeId(projectId);
        if (pid > 0) {
            if ("all".equals(resolvedScene)) {
                return aiChatSessionRepository.findActiveByProject(pid);
            }
            if (AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT.equals(resolvedScene)) {
                return aiChatSessionRepository.findActiveDefectAuditSessionsByProject(pid);
            }
            if (isDefectLevelScene(resolvedScene)) {
                // 缺陷级聚合视图：审计 prompt/response 落在链路级会话，需连同 defect_audit:{id}:p:* 一并取出
                return aiChatSessionRepository.findActiveByProjectAndSceneInclusive(pid, resolvedScene);
            }
            return aiChatSessionRepository.findActiveByProjectAndScene(pid, resolvedScene);
        }
        if ("all".equals(resolvedScene)) {
            return aiChatSessionRepository.findActiveByScopeAllScenes(
                    chatUserId, scopeId(systemId), 0L);
        }
        return aiChatSessionRepository.findActiveByScope(
                chatUserId, scopeId(systemId), 0L, resolvedScene);
    }

    private String resolvePathHistoryScene(String resolvedScene, Long pathId, String pathKeyHash) {
        if (pathId != null && pathId > 0) {
            VulnerabilityAuditPath path = vulnerabilityAuditPathService.findPath(pathId);
            if (path != null) {
                return AiAuditRuntimeCacheService.defectAuditPathScene(
                        path.getVulnerabilityId(), path.getPathKeyHash());
            }
        }
        if (StringUtils.hasText(pathKeyHash)
                && resolvedScene != null
                && resolvedScene.startsWith(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT_PREFIX)) {
            Long defectId = parseDefectIdFromScene(resolvedScene);
            if (defectId != null) {
                return AiAuditRuntimeCacheService.defectAuditPathScene(defectId, pathKeyHash);
            }
        }
        return resolvedScene;
    }

    /** 缺陷级 scene：defect_audit:{id}（不含 ":p:{hash}" 链路段；链路级 scene 仍走精确匹配）。 */
    static boolean isDefectLevelScene(String scene) {
        return scene != null
                && scene.startsWith(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT_PREFIX)
                && !scene.contains(":p:");
    }

    /**
     * 会话操作归属判定（2026-10 越权收口补全）：按 id 直操作(改名/删除/导出/单读)必须过本判定。
     * 个人会话(user-*)仅本人;项目会话(project-N)保留协作语义;其余(旧客户端随机 id 形态)
     * 无法可靠归属,仅管理员可操作。isNull 传入 repository 查询结果的 session。
     */
    boolean canManageChatSession(AiChatSession session) {
        if (session == null) {
            return false;
        }
        String owner = session.getUserId();
        if (owner != null && owner.startsWith("project-")) {
            return true;
        }
        if (owner != null && owner.equals(resolveChatUserId(null))) {
            return true;
        }
        return isAdminUser();
    }

    private boolean isAdminUser() {
        org.springframework.security.core.Authentication auth =
                org.springframework.security.core.context.SecurityContextHolder
                        .getContext().getAuthentication();
        return auth != null && (auth.getAuthorities().stream()
                .anyMatch(a -> "ROLE_SUPER_ADMIN".equals(a.getAuthority())
                        || "ROLE_ADMIN".equals(a.getAuthority())));
    }

    /**
     * 会话归属键（越权收口 2026-10）：服务端认证身份权威解析，忽略客户端传参 userId——
     * 旧口径按客户端 userId 归属，任意登录用户改参数即可读/删他人会话
     * （prompt 含被审源码、assistant 含审计结论）。
     * 项目级会话（project-N）保留协作共享语义；项目粒度 ACL 为后续独立工作。
     */
    String resolveChatUserId(Long projectId) {
        if (projectId != null && projectId.longValue() > 0) {
            return "project-" + projectId;
        }
        Long uid = currentUserResolver.resolveCurrentUserId();
        if (uid != null) {
            return "user-" + uid;
        }
        String username = LogUtils.resolveUsername();
        return username != null && !username.isEmpty() ? username : "anonymous";
    }

    private Long parseDefectIdFromScene(String scene) {
        if (!StringUtils.hasText(scene)
                || !scene.startsWith(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT_PREFIX)) {
            return null;
        }
        String raw = scene.substring(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT_PREFIX.length());
        int pathSep = raw.indexOf(":p:");
        if (pathSep >= 0) {
            raw = raw.substring(0, pathSep);
        }
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private void evictDefectAuditConversationCache(long projectId) {
        evictDefectConversationCache(projectId, AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT);
    }

    /** 失效 {projectId}+{scene} 及其子 scene（scene + ":..."）的内存 LLM 会话缓存。 */
    private void evictDefectConversationCache(long projectId, String scene) {
        String prefix = AiAuditRuntimeCacheService.projectConvKey(projectId, scene);
        runtimeCache.getConversationIds().entrySet().removeIf(e ->
                e.getKey() != null && (e.getKey().equals(prefix) || e.getKey().startsWith(prefix + ":")));
    }

    private String normalizeScene(String scene) {
        if (scene == null || scene.trim().isEmpty()) return AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT;
        String normalized = scene.trim().toLowerCase(Locale.ROOT);
        if ("all".equals(normalized)) return "all";
        if (AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT.equals(normalized)) return AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT;
        if (AiAuditRuntimeCacheService.SCENE_STREAM_CHAT.equals(normalized)) return AiAuditRuntimeCacheService.SCENE_STREAM_CHAT;
        if (AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT.equals(normalized)) return AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT;
        // 单漏洞会话：defect_audit:{vulnerabilityId}
        if (normalized.startsWith(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT_PREFIX)) {
            return normalized;
        }
        // 批量审计动态过程会话：batch_audit:{jobId}
        if (AiAuditRuntimeCacheService.isBatchAuditScene(normalized)) {
            return normalized;
        }
        if (AiAuditRuntimeCacheService.SCENE_RAG_CHAT.equals(normalized)) return AiAuditRuntimeCacheService.SCENE_RAG_CHAT;
        if (AiAuditRuntimeCacheService.SCENE_RAG_BUILD.equals(normalized)) return AiAuditRuntimeCacheService.SCENE_RAG_BUILD;
        return AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT;
    }

    private AiChatMessage persistChatMessage(AiChatSession session, String role, String category, String content, String thinking) {
        return persistChatMessage(session, role, category, content, thinking, null);
    }

    /** skillHitJson 写入 contextMetadataJson（chat 消息的技能命中元数据：标签/数据域/结构化脚本结果/exportData）。
     * 返回落库实体（含消息 id，供 complete 事件 message_id 回传）；内容为空跳过时返回 null。 */
    private AiChatMessage persistChatMessage(AiChatSession session, String role, String category,
                                             String content, String thinking, String skillHitJson) {
        if (content == null || content.trim().isEmpty()) {
            return null;
        }
        AiChatMessage row = new AiChatMessage();
        row.setSessionId(session.getId());
        row.setRole(role);
        row.setCategory(category);
        row.setContent(content);
        row.setThinking(thinking);
        if (skillHitJson != null && !skillHitJson.trim().isEmpty()) {
            row.setContextMetadataJson(skillHitJson);
        }
        row.setMessageTime(new Date());
        return aiChatMessageRepository.save(row);
    }

    /** ChatSkillHit → 紧凑 JSON（剔除注入段正文，仅保留展示所需摘要 + 结构化脚本结果）。
     * includeExportData=true 时额外附带 exportData 全量（落库供产物下载端点回读）；
     * SSE/历史视图只带 export 摘要（filename/rows），不重复传全量。 */
    private String serializeSkillHit(com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillPromptEnricher.ChatSkillHit hit,
                                     boolean includeExportData) {
        if (hit == null) {
            return null;
        }
        try {
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("skillIds", hit.getSkillIds());
            view.put("skills", hit.getSkillViews());
            view.put("matchedKeywords", hit.getMatchedKeywords());
            view.put("dataContexts", hit.getDataContexts());
            view.put("scriptResult", hit.getScriptResult());
            if (hit.getExportData() != null && !hit.getExportData().isEmpty()) {
                view.put("export", com.codeaudit.code_audit_backend.audit.ai.skill.SkillExportCsvRenderer
                        .summarize(hit.getExportData()));
                if (includeExportData) {
                    view.put("exportData", hit.getExportData());
                }
            }
            return objectMapper.writeValueAsString(view);
        } catch (Exception e) {
            logger.warn("skillHit 序列化失败（不影响消息落库）: {}", e.getMessage());
            return null;
        }
    }

    /** 批量缺陷消息（batch_defect）的 contextMetadataJson.defectId 匹配；非法/缺失返回 false。 */
    private boolean messageMetadataDefectIdEquals(String raw, Long defectId) {
        Long parsed = extractMetadataDefectId(raw);
        return parsed != null && parsed.equals(defectId);
    }

    /** 提取 contextMetadataJson.defectId（Long）；非法/缺失返回 null。 */
    private Long extractMetadataDefectId(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        try {
            Map<String, Object> parsed = objectMapper.readValue(raw,
                    new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
            Object value = parsed.get("defectId");
            if (value instanceof Number) {
                return ((Number) value).longValue();
            }
            if (value instanceof String) {
                try {
                    return Long.parseLong((String) value);
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    /** chat 消息的技能命中元数据（contextMetadataJson）→ Map；非法/缺失返回 null。 */
    private Map<String, Object> readSkillHitMetadata(String raw) {        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        try {
            Map<String, Object> parsed = objectMapper.readValue(raw,
                    new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
            return parsed.containsKey("skillIds") ? parsed : null;
        } catch (Exception e) {
            return null;
        }
    }

    /** chat 消息的 Agent 循环工具轨迹（contextMetadataJson.toolTrace）；无/非法返回 null。 */
    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> readToolTraceMetadata(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        try {
            Map<String, Object> parsed = objectMapper.readValue(raw,
                    new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
            Object trace = parsed.get("toolTrace");
            if (trace instanceof List && !((List<?>) trace).isEmpty()) {
                List<Map<String, Object>> out = new ArrayList<>();
                for (Object item : (List<?>) trace) {
                    if (item instanceof Map) {
                        out.add((Map<String, Object>) item);
                    }
                }
                return out;
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    private HitDefectAuditModelSnapshot readModelSnapshot(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        try {
            return objectMapper.readValue(raw, HitDefectAuditModelSnapshot.class);
        } catch (Exception e) {
            logger.warn("解析消息模型快照失败: {}", e.getMessage());
            return null;
        }
    }

    /** 批量审计收尾总结消息（batch_summary）的 contextMetadataJson.summary → Map；无/非法返回 null。 */
    @SuppressWarnings("unchecked")
    private Map<String, Object> readBatchSummaryMetadata(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        try {
            Map<String, Object> parsed = objectMapper.readValue(raw,
                    new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
            Object summary = parsed.get("summary");
            return summary instanceof Map ? (Map<String, Object>) summary : null;
        } catch (Exception e) {
            return null;
        }
    }

    // Phase 1：原此处的 parseParameterTypesFromSignature / extractClassNameFromFilePath /
    // generateJNISignature / convertTypeToJNI / parseReturnTypeFromSignature 五个私有副本
    // （文件内已无调用点）删除——签名转换统一入口为 callgraph.signature.JvmTypeConverter。

    private boolean isPunctuationChar(char c) {
        return c == '。' || c == '，' || c == '！' || c == '？'
                || c == '；' || c == '：' || c == ',' || c == '.'
                || c == ';' || c == ':' || c == '!' || c == '?'
                || c == '\n';
    }

    @PreDestroy
    public void shutdownExecutors() {
        defectAuditExecutor.shutdown();
        // 订阅在批次结束前会一直等着：停机时直接中断，不等批次
        jobSubscribeExecutor.shutdownNow();
        heartbeatScheduler.shutdown();
    }

}
