package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
@Slf4j
@RequiredArgsConstructor
public class AiAuditBatchJobService {

    private final AiAuditBatchJobRepository jobRepository;
    private final HitDefectAuditOrchestrator hitDefectAuditOrchestrator;
    private final AiAuditLogService aiAuditLogService;
    private final AiChatSessionService aiChatSessionService;

    /**
     * 2026-12 暂停续跑：放弃续跑时把挂起行转人工复核 + 续跑清单兜底解析。
     * required=false 保持既有测试构造零改动（暂停续跑路径未注入时明确报错）。
     */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.repository.VulnerabilityAuditPathRepository auditPathRepository;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private VulnerabilityAuditPathService vulnerabilityAuditPathService;

    private final ConcurrentHashMap<Long, JobHitDefectAuditProgressReporter> activeReporters = new ConcurrentHashMap<>();

    /**
     * 项目级发起互斥锁（按 projectId 取锁对象），仅 {@link #createAndStartOrAttach} 使用：
     * 「查进行中批次」与「落库新批次」必须在同一把锁内——不持锁时双击、或自动派发与手动发起并发，
     * 会各建一批、各带一个会话（2026-11-27 实证：同一项目 0.5s 内出现 2 个批量审计 + 2 个巡检会话）。
     * 进程内锁：批次执行队列本就仅存内存（单实例语义，同 {@link AiAuditBatchJobStartupRecovery}），
     * 多实例部署需改为 DB 级互斥。
     */
    private final ConcurrentHashMap<Long, Object> projectCreateLocks = new ConcurrentHashMap<>();

    private static final List<AiAuditBatchJob.JobStatus> ACTIVE_STATUSES = java.util.Arrays.asList(
            AiAuditBatchJob.JobStatus.running, AiAuditBatchJob.JobStatus.pending);

    private final ExecutorService jobExecutor = new ThreadPoolExecutor(
            1,
            4,
            60L,
            TimeUnit.SECONDS,
            new LinkedBlockingQueue<Runnable>(32),
            new ThreadPoolExecutor.CallerRunsPolicy()
    );

    /**
     * createAndStart 结果：jobId + 动态会话 id（会话创建失败时 chatSessionId 为 null，不影响批次本身）。
     * {@code attached=true} 表示未新建批次：项目已有进行中批次，jobId/chatSessionId 指向该批次
     * （见 {@link AiAuditBatchJobService#createAndStartOrAttach}）。
     */
    public static final class BatchJobStartResult {
        private final Long jobId;
        private final Long chatSessionId;
        private final boolean attached;
        /** 仅 attached=true 时非空：被复用的进行中批次。 */
        private final AiAuditBatchJob existingJob;

        public BatchJobStartResult(Long jobId, Long chatSessionId) {
            this(jobId, chatSessionId, false, null);
        }

        private BatchJobStartResult(Long jobId, Long chatSessionId, boolean attached, AiAuditBatchJob existingJob) {
            this.jobId = jobId;
            this.chatSessionId = chatSessionId;
            this.attached = attached;
            this.existingJob = existingJob;
        }

        public static BatchJobStartResult attached(AiAuditBatchJob job, Long chatSessionId) {
            return new BatchJobStartResult(job.getId(), chatSessionId, true, job);
        }

        public Long getJobId() {
            return jobId;
        }

        public Long getChatSessionId() {
            return chatSessionId;
        }

        public boolean isAttached() {
            return attached;
        }

        public AiAuditBatchJob getExistingJob() {
            return existingJob;
        }

        /** 仅 attached=true 有意义：被复用批次的口径（options_json.force，true=全量重审）；缺省/解析失败按增量。 */
        public boolean isAttachedJobForce() {
            if (existingJob == null || existingJob.getOptionsJson() == null
                    || existingJob.getOptionsJson().trim().isEmpty()) {
                return false;
            }
            try {
                JSONObject opts = JSONObject.parseObject(existingJob.getOptionsJson());
                return opts != null && Boolean.TRUE.equals(opts.getBoolean("force"));
            } catch (Exception e) {
                return false;
            }
        }
    }

    /**
     * 项目级互斥发起——手动发起（{@code attachIfActive=true}）与扫描后自动派发共用。
     * 锁内先查项目进行中批次（pending/running，与自动派发防重同口径）：有则不新建，返回该批次
     * （{@code attached=true}，chatSessionId 为其 batch_audit:{jobId} 会话）；无才新建。
     *
     * <p>自动派发不能只靠监听器入口处的查重：查重后还要加载全部漏洞做候选筛选（大项目数秒），
     * 期间手动发起可趁隙建批，故创建前必须在锁内终判。调用方对 {@code attached} 结果按「已派发、
     * 不重复发起」处理。</p>
     */
    public BatchJobStartResult createAndStartOrAttach(Long projectId, boolean skipAudited, boolean force,
                                                      int concurrency,
                                                      java.util.Set<String> reviewReasonCodes) {
        synchronized (createLock(projectId)) {
            AiAuditBatchJob active = findActiveJob(projectId);
            if (active != null) {
                return attachTo(projectId, active);
            }
            return createAndStart(projectId, skipAudited, force, concurrency, reviewReasonCodes);
        }
    }

    /** 同 {@link #createAndStartOrAttach}，兜底点名批次（候选饥饿兜底，仅自动派发使用）。 */
    public BatchJobStartResult createAndStartOrAttachWithDefectIds(Long projectId,
                                                                   java.util.List<Long> defectIds,
                                                                   int concurrency) {
        if (defectIds == null || defectIds.isEmpty()) {
            throw new IllegalArgumentException("defectIds must not be empty");
        }
        synchronized (createLock(projectId)) {
            AiAuditBatchJob active = findActiveJob(projectId);
            if (active != null) {
                return attachTo(projectId, active);
            }
            return createAndStartWithDefectIds(projectId, defectIds, concurrency);
        }
    }

    private Object createLock(Long projectId) {
        return projectCreateLocks.computeIfAbsent(projectId, k -> new Object());
    }

    /** 项目进行中批次（优先 running，其次 pending）；无则 null。 */
    private AiAuditBatchJob findActiveJob(Long projectId) {
        for (AiAuditBatchJob.JobStatus status : ACTIVE_STATUSES) {
            Optional<AiAuditBatchJob> found = jobRepository
                    .findTopByProjectIdAndStatusOrderByCreatedAtDesc(projectId, status);
            if (found.isPresent()) {
                return found.get();
            }
        }
        return null;
    }

    private BatchJobStartResult attachTo(Long projectId, AiAuditBatchJob active) {
        Long sessionId = null;
        try {
            List<AiChatSession> sessions = aiChatSessionService.listChatSessions(projectId,
                    AiAuditRuntimeCacheService.batchAuditScene(active.getId()));
            if (sessions != null && !sessions.isEmpty()) {
                sessionId = sessions.get(0).getId();
            }
        } catch (Exception e) {
            log.warn("复用进行中批次时会话查找失败 jobId={}: {}", active.getId(), e.getMessage());
        }
        log.warn("项目已有进行中的 AI 审计批次 #{}（{}），不新建 projectId={}",
                active.getId(), active.getStatus(), projectId);
        return BatchJobStartResult.attached(active, sessionId);
    }

    public BatchJobStartResult createAndStart(Long projectId, boolean skipAudited, boolean force,
                                              int concurrency) {
        return createAndStart(projectId, skipAudited, force, concurrency, null);
    }

    /**
     * G9（2026-11-04 复核批量排查）：按复核分桶码定向批量重审。
     * 筛选非空时内部固化为重审语义（force）——复核行都有既有结论，增量语义会把它们全部跳过；
     * force 影响的候选面随即被桶筛选收窄到「需要人工复核且桶码匹配」的行。
     */
    public BatchJobStartResult createAndStart(Long projectId, boolean skipAudited, boolean force,
                                              int concurrency, java.util.Set<String> reviewReasonCodes) {
        boolean effectiveForce = force || (reviewReasonCodes != null && !reviewReasonCodes.isEmpty());
        boolean effectiveSkip = effectiveForce ? false : skipAudited;
        AiAuditBatchJob job = new AiAuditBatchJob();
        job.setProjectId(projectId);
        job.setStatus(AiAuditBatchJob.JobStatus.pending);
        JSONObject opts = new JSONObject();
        opts.put("skipAudited", effectiveSkip);
        opts.put("force", effectiveForce);
        opts.put("concurrency", concurrency);
        if (reviewReasonCodes != null && !reviewReasonCodes.isEmpty()) {
            opts.put("reviewReasonCodes", new com.alibaba.fastjson2.JSONArray(reviewReasonCodes).toString());
        }
        job.setOptionsJson(opts.toJSONString());
        job = jobRepository.save(job);
        return startJobExecution(job, projectId, effectiveSkip, effectiveForce, concurrency, reviewReasonCodes,
                null, null);
    }

    /**
     * 扫描后自动兜底批次（options_json 记 trigger=auto-fallback）：点名 defectIds 审计，
     * orchestrator 对显式点名旁路置信度阈值过滤——用于「按阈值无可审候选、但仍存在未审漏洞」的
     * 场景（典型：快速引擎产物全部为 CANDIDATE@0.45，低于默认阈值 0.5，常规批次永远空转）。
     */
    public BatchJobStartResult createAndStartWithDefectIds(Long projectId, java.util.List<Long> defectIds,
                                                           int concurrency) {
        if (defectIds == null || defectIds.isEmpty()) {
            throw new IllegalArgumentException("defectIds must not be empty");
        }
        AiAuditBatchJob job = new AiAuditBatchJob();
        job.setProjectId(projectId);
        job.setStatus(AiAuditBatchJob.JobStatus.pending);
        JSONObject opts = new JSONObject();
        opts.put("skipAudited", false);
        opts.put("force", false);
        opts.put("concurrency", concurrency);
        opts.put("trigger", "auto-fallback");
        opts.put("defectIds", defectIds);
        job.setOptionsJson(opts.toJSONString());
        job = jobRepository.save(job);
        return startJobExecution(job, projectId, false, false, concurrency, null, defectIds, "auto-fallback");
    }

    /**
     * 2026-12 暂停续跑：续跑预算熔断挂起的批次（对齐巡检 EntryPatrolJob.resume 模型）——
     * 派生新批次点名重派暂停清单（options_json 记 trigger=budget-resume + resumedFromJobId +
     * pausedPathsOnly，编排器只重派挂起路径行，已审终态不重审）；原批次标记 resumedToJobId
     * 防重复续跑。新批次预算窗口重新起算。
     */
    public BatchJobStartResult resumePausedJob(Long pausedJobId) {
        AiAuditBatchJob paused = jobRepository.findById(pausedJobId)
                .orElseThrow(() -> new IllegalArgumentException("job not found: " + pausedJobId));
        if (paused.getStatus() != AiAuditBatchJob.JobStatus.paused) {
            throw new IllegalStateException("JOB_NOT_PAUSED: " + paused.getStatus());
        }
        JSONObject opts = parseOptionsJson(paused);
        if (opts.containsKey("resumedToJobId")) {
            throw new IllegalStateException("JOB_ALREADY_RESUMED: " + opts.get("resumedToJobId"));
        }
        java.util.List<Long> pausedDefectIds = resolvePausedDefectIds(paused);
        if (pausedDefectIds.isEmpty()) {
            throw new IllegalStateException("JOB_NO_PAUSED_TARGETS: 暂停清单为空（可能已被单独重审）");
        }
        Integer concurrency = opts != null ? opts.getInteger("concurrency") : null;
        BatchJobStartResult resumed = startJobExecution(
                buildResumeJob(paused, pausedDefectIds, opts), paused.getProjectId(),
                false, false, concurrency != null ? concurrency : 0, null,
                pausedDefectIds, "budget-resume");
        if (opts != null) {
            opts.put("resumedToJobId", resumed.getJobId());
            paused.setOptionsJson(opts.toJSONString());
            jobRepository.save(paused);
        }
        log.info("[暂停续跑] 挂起批次 {} 续跑为新批次 {}（重派 {} 个缺陷）",
                pausedJobId, resumed.getJobId(), pausedDefectIds.size());
        return resumed;
    }

    /** 续跑派生批次行：继承项目与并发口径，options 显式记录续跑语义（编排器/前端可溯）。 */
    private AiAuditBatchJob buildResumeJob(AiAuditBatchJob paused, java.util.List<Long> pausedDefectIds,
                                           JSONObject opts) {
        AiAuditBatchJob job = new AiAuditBatchJob();
        job.setProjectId(paused.getProjectId());
        job.setStatus(AiAuditBatchJob.JobStatus.pending);
        JSONObject resumeOpts = new JSONObject();
        resumeOpts.put("skipAudited", false);
        resumeOpts.put("force", false);
        resumeOpts.put("concurrency", opts != null && opts.getInteger("concurrency") != null
                ? opts.getInteger("concurrency") : 0);
        resumeOpts.put("trigger", "budget-resume");
        resumeOpts.put("resumedFromJobId", paused.getId());
        resumeOpts.put("pausedPathsOnly", true);
        resumeOpts.put("defectIds", new com.alibaba.fastjson2.JSONArray(pausedDefectIds).toString());
        job.setOptionsJson(resumeOpts.toJSONString());
        return jobRepository.save(job);
    }

    /**
     * 暂停清单解析：优先 resultSummary.pausedDefectIds（挂起收批时持久化）；
     * 缺席（异常路径/历史行）时兜底扫项目内全部活动挂起路径行所属缺陷。
     */
    private java.util.List<Long> resolvePausedDefectIds(AiAuditBatchJob paused) {
        if (paused.getResultSummary() != null && !paused.getResultSummary().trim().isEmpty()) {
            try {
                JSONObject summary = JSONObject.parseObject(paused.getResultSummary());
                com.alibaba.fastjson2.JSONArray ids = summary != null
                        ? summary.getJSONArray("pausedDefectIds") : null;
                if (ids != null && !ids.isEmpty()) {
                    java.util.List<Long> defectIds = new java.util.ArrayList<Long>(ids.size());
                    for (Object id : ids) {
                        if (id instanceof Number) {
                            defectIds.add(Long.valueOf(((Number) id).longValue()));
                        }
                    }
                    if (!defectIds.isEmpty()) {
                        return defectIds;
                    }
                }
            } catch (Exception e) {
                log.warn("暂停清单解析失败 jobId={}：{}", paused.getId(), e.getMessage());
            }
        }
        if (auditPathRepository == null) {
            return java.util.Collections.emptyList();
        }
        java.util.Set<Long> defectIds = new java.util.LinkedHashSet<Long>();
        for (com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath path
                : auditPathRepository.findByProjectIdAndActiveTrue(paused.getProjectId())) {
            if (path != null && VulnerabilityAuditPathService.STATUS_PAUSED.equals(path.getStatus())
                    && path.getVulnerabilityId() != null) {
                defectIds.add(path.getVulnerabilityId());
            }
        }
        return new java.util.ArrayList<>(defectIds);
    }

    private static JSONObject parseOptionsJson(AiAuditBatchJob job) {
        if (job.getOptionsJson() == null || job.getOptionsJson().trim().isEmpty()) {
            return new JSONObject();
        }
        try {
            JSONObject opts = JSONObject.parseObject(job.getOptionsJson());
            return opts != null ? opts : new JSONObject();
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    /** 统一的批次执行段：审计日志、动态会话、进度上报器、异步派发与结果返回。 */
    private BatchJobStartResult startJobExecution(AiAuditBatchJob job, Long projectId, boolean skipAudited,
                                                  boolean force, int concurrency,
                                                  java.util.Set<String> reviewReasonCodes,
                                                  java.util.List<Long> defectIds, String trigger) {
        final Long jobId = job.getId();
        // 发起人在请求线程上解析：整批事件的操作人都取自 LogUtils.resolveUsername()，
        // 执行批次的工作线程上没有登录态，由下面包一层代行
        final String operator = LogUtils.resolveUsername();
        AiAuditLogRecord record = AiAuditLogRecord.of(
                        AiAuditLogEventType.BATCH_JOB_CREATED, AiAuditLogEventType.STATUS_RUNNING)
                .operator(operator)
                .projectId(projectId)
                .jobId(jobId)
                .scene("defect_audit")
                .detail("skipAudited", skipAudited)
                .detail("force", force)
                .detail("concurrency", concurrency);
        if (reviewReasonCodes != null && !reviewReasonCodes.isEmpty()) {
            record.detail("reviewReasonCodes", String.join(",", reviewReasonCodes));
        }
        if (trigger != null) {
            record.detail("trigger", trigger);
        }
        if (defectIds != null && !defectIds.isEmpty()) {
            record.detail("defectCount", String.valueOf(defectIds.size()));
        }
        aiAuditLogService.record(record);
        // 批量审计动态会话：批次即会话（scene=batch_audit:{jobId}），供工作台实时展示与回放；
        // 创建失败仅降级为无会话批次，不阻断审计
        AiChatSession batchSession = null;
        try {
            long systemId = aiChatSessionService.resolveSystemIdByProject(projectId);
            String title = "批量审计 · " + new SimpleDateFormat("MM-dd HH:mm").format(new Date());
            batchSession = aiChatSessionService.createChatSession(systemId, projectId,
                    AiAuditRuntimeCacheService.batchAuditScene(jobId), title, "batch-audit");
        } catch (Exception e) {
            log.warn("批量审计动态会话创建失败 jobId={}: {}", jobId, e.getMessage());
        }
        AtomicBoolean cancelled = new AtomicBoolean(false);
        JobHitDefectAuditProgressReporter jobReporter =
                new JobHitDefectAuditProgressReporter(jobId, jobRepository, cancelled);
        if (batchSession != null) {
            jobReporter.addDelegate(new BatchAuditSessionRecorder(aiChatSessionService, batchSession));
        }
        activeReporters.put(jobId, jobReporter);

        HitDefectAuditOptions options = HitDefectAuditOptions.builder()
                .projectId(projectId)
                .scene("defect_audit")
                .skipAudited(skipAudited)
                .force(force)
                .concurrency(concurrency)
                .reviewReasonCodes(reviewReasonCodes != null ? reviewReasonCodes : java.util.Collections.emptySet())
                .defectIds(defectIds != null ? defectIds : java.util.Collections.emptyList())
                // 2026-12 暂停续跑：budget-resume 派生批次只重派挂起路径行
                .pausedPathsOnly("budget-resume".equals(trigger))
                .cancelFlag(cancelled)
                .build();

        jobExecutor.submit(() -> LogUtils.runAs(operator, () -> {
            try {
                hitDefectAuditOrchestrator.auditBatch(options, jobReporter);
            } catch (Exception e) {
                log.error("AI batch job failed jobId={}: {}", jobId, e.getMessage(), e);
                jobReporter.onError(e.getMessage());
            } finally {
                activeReporters.remove(jobId);
            }
        }));

        return new BatchJobStartResult(jobId, batchSession != null ? batchSession.getId() : null);
    }

    public Map<String, Object> getJobStatus(Long jobId) {
        AiAuditBatchJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalArgumentException("job not found: " + jobId));
        Map<String, Object> m = new HashMap<>();
        m.put("jobId", job.getId());
        m.put("projectId", job.getProjectId());
        m.put("status", job.getStatus() != null ? job.getStatus().name() : null);
        m.put("progressPercent", job.getProgressPercent());
        m.put("totalCount", job.getTotalCount());
        m.put("processedCount", job.getProcessedCount());
        m.put("skippedCount", job.getSkippedCount());
        m.put("failedCount", job.getFailedCount());
        m.put("chainNodesProcessed", job.getChainNodesProcessed());
        m.put("cancelRequested", job.getCancelRequested());
        m.put("errorMessage", job.getErrorMessage());
        m.put("resultSummary", job.getResultSummary());
        m.put("updatedAt", job.getUpdatedAt());
        // 2026-12 暂停续跑：paused 批次透出挂起明细与续跑去向（前端徽标/续跑按钮数据源）
        if (job.getStatus() == AiAuditBatchJob.JobStatus.paused) {
            JSONObject summary;
            try {
                summary = job.getResultSummary() != null && !job.getResultSummary().trim().isEmpty()
                        ? JSONObject.parseObject(job.getResultSummary()) : new JSONObject();
            } catch (Exception e) {
                summary = new JSONObject();
            }
            m.put("pausedCount", summary != null ? summary.getInteger("pausedCount") : null);
            m.put("budgetMaxTokens", summary != null ? summary.getLong("budgetMaxTokens") : null);
            m.put("budgetUsedTokens", summary != null ? summary.getLong("budgetUsedTokens") : null);
        }
        JSONObject opts = parseOptionsJson(job);
        if (opts != null && opts.containsKey("resumedToJobId")) {
            m.put("resumedToJobId", opts.get("resumedToJobId"));
        }
        if (opts != null && opts.containsKey("resumedFromJobId")) {
            m.put("resumedFromJobId", opts.get("resumedFromJobId"));
        }
        return m;
    }

    public void requestCancel(Long jobId) {
        AiAuditBatchJob job = jobRepository.findById(jobId).orElse(null);
        jobRepository.findById(jobId).ifPresent(j -> {
            j.setCancelRequested(true);
            // 2026-12 暂停续跑：取消暂停批次 = 放弃续跑——挂起行显式转人工复核
            // （BUDGET_EXCEEDED 桶），不留 paused 悬死；执行中批次仍走原取消路径
            boolean abandonedPause = j.getStatus() == AiAuditBatchJob.JobStatus.paused;
            if (abandonedPause) {
                j.setStatus(AiAuditBatchJob.JobStatus.cancelled);
            }
            jobRepository.save(j);
            if (abandonedPause) {
                abandonPausedRows(j);
            }
        });
        JobHitDefectAuditProgressReporter reporter = activeReporters.get(jobId);
        if (reporter != null) {
            reporter.requestCancel();
        }
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.BATCH_JOB_CANCELLED, AiAuditLogEventType.STATUS_CANCELLED)
                .operator(LogUtils.resolveUsername())
                .projectId(job != null ? job.getProjectId() : null)
                .jobId(jobId)
                .scene("defect_audit"));
    }

    /** 放弃续跑出口：挂起路径行转人工复核终态并聚合（无执行线程，服务层直接驱动）。 */
    private void abandonPausedRows(AiAuditBatchJob pausedJob) {
        if (vulnerabilityAuditPathService == null) {
            log.warn("放弃续跑转人工失败：路径服务未注入 jobId={}", pausedJob.getId());
            return;
        }
        java.util.List<Long> pausedDefectIds = resolvePausedDefectIds(pausedJob);
        if (pausedDefectIds.isEmpty()) {
            return;
        }
        int flipped = vulnerabilityAuditPathService.finalizePausedAsNeedsReview(
                pausedDefectIds, BatchBudgetBreaker.TRIP_CODE,
                "已放弃续跑，预算熔断挂起的未审目标转人工复核", null);
        log.info("[放弃续跑] jobId={} 挂起转人工 {} 行（{} 个缺陷）",
                pausedJob.getId(), flipped, pausedDefectIds.size());
    }

    public void subscribeProgress(Long jobId, SseEmitter emitter, AtomicBoolean cancelled) throws Exception {
        AiAuditBatchJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalArgumentException("job not found: " + jobId));

        if (job.getStatus() == AiAuditBatchJob.JobStatus.success
                || job.getStatus() == AiAuditBatchJob.JobStatus.failed
                || job.getStatus() == AiAuditBatchJob.JobStatus.cancelled
                // 2026-12 暂停续跑：paused 无执行线程，订阅直接回快照收口
                || job.getStatus() == AiAuditBatchJob.JobStatus.paused) {
            Map<String, Object> snapshot = getJobStatus(jobId);
            emitter.send(SseEmitter.event().name("job_snapshot").data(snapshot));
            if (job.getResultSummary() != null) {
                emitter.send(SseEmitter.event().name("audit_done").data(JSON.parseObject(job.getResultSummary())));
            }
            emitter.complete();
            return;
        }

        JobHitDefectAuditProgressReporter jobReporter = activeReporters.get(jobId);
        if (jobReporter == null) {
            Map<String, Object> snapshot = getJobStatus(jobId);
            emitter.send(SseEmitter.event().name("job_snapshot").data(snapshot));
            Map<String, Object> err = new LinkedHashMap<String, Object>(
                    ErrorResponses.toHttpBody(ErrorCode.CONFLICT,
                            "任务未在运行，请轮询 GET /hit-defects/jobs/" + jobId, null));
            err.put("error", err.get("message"));
            emitter.send(SseEmitter.event().name("error").data(err));
            emitter.complete();
            return;
        }

        SseHitDefectAuditProgressReporter sseReporter =
                new SseHitDefectAuditProgressReporter(emitter, cancelled);
        jobReporter.addDelegate(sseReporter);

        // W3/TODO-168：终态闭锁 + 10s 兜底查库——取代 1.5s 自旋轮询。
        // 闭锁经终态 delegate 立即释放（onDone/onError 即时感知）；
        // 兜底查库防 reporter 丢失（如进程重启后 DB 已终态）造成的永久挂起。
        // 行为保持：客户端断开（cancelled）→ requestCancel。
        final java.util.concurrent.CountDownLatch terminalLatch = new java.util.concurrent.CountDownLatch(1);
        jobReporter.addDelegate(new HitDefectAuditProgressReporter() {
            @Override
            public void onStart(String sessionId, String scene) {
            }

            @Override
            public void onStats(int total, Map<String, Long> byType) {
            }

            @Override
            public void onProcessing(int defectCurrent, int defectTotal, Long defectId, String phase) {
            }

            @Override
            public void onStreamEvent(Long activeDefectId, String event, String thinking, String answer) {
            }

            @Override
            public void onStreamThinkingStart(Long activeDefectId) {
            }

            @Override
            public void onStreamMessageComplete(Long activeDefectId) {
            }

            @Override
            public void onPromptSent(Long activeDefectId, String prompt) {
            }

            @Override
            public void onSaved(HitDefectAuditSavedPayload payload) {
            }

            @Override
            public void onSkipped(HitDefectAuditIssuePayload payload) {
            }

            @Override
            public void onFailed(HitDefectAuditIssuePayload payload) {
            }

            @Override
            public void onDone(HitDefectAuditBatchResult result) {
                terminalLatch.countDown();
            }

            @Override
            public void onError(String message) {
                terminalLatch.countDown();
            }

            @Override
            public boolean isCancelled() {
                return false; // 被动观察者：不参与取消语义
            }
        });
        while (!cancelled.get()) {
            if (terminalLatch.await(10, java.util.concurrent.TimeUnit.SECONDS)) {
                break;
            }
            if (isTerminal(jobId)) {
                break;
            }
        }
        if (cancelled.get()) {
            requestCancel(jobId);
        }
    }

    private boolean isTerminal(Long jobId) {
        return jobRepository.findById(jobId)
                .map(j -> j.getStatus() == AiAuditBatchJob.JobStatus.success
                        || j.getStatus() == AiAuditBatchJob.JobStatus.failed
                        || j.getStatus() == AiAuditBatchJob.JobStatus.cancelled
                        || j.getStatus() == AiAuditBatchJob.JobStatus.paused)
                .orElse(true);
    }
}
