package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditContractMode;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.annotation.PreDestroy;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 入口巡检批次服务（TODO-191 PR-B）——镜像 {@code AiAuditBatchJobService}：
 * 批表落库 + 动态会话（scene=entry_patrol:{jobId}，工作台可见思考过程）+
 * 后台执行 + 进度落库 + 取消（DB cancelRequested 标记 + 内存 flag 双通道）。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class EntryPatrolJobService {

    @org.springframework.beans.factory.annotation.Autowired
    private com.codeaudit.code_audit_backend.audit.ai.evidence.AuditPatrolJobV2ViewService v2ResultViews;

    private final EntryPatrolJobRepository jobRepository;
    private final EntryPatrolResultRepository resultRepository;
    private final EntryPatrolOrchestrator entryPatrolOrchestrator;
    private final EntryPatrolSettingsService entryPatrolSettingsService;
    private final AiChatSessionService aiChatSessionService;
    private final EntryInventoryService entryInventoryService;
    private final com.codeaudit.code_audit_backend.finding.CrossStreamMergeService crossStreamMergeService;
    private final com.codeaudit.code_audit_backend.finding.FindingMergeService findingMergeService;
    private final EntryPatrolDeepAuditService entryPatrolDeepAuditService;
    /** 工作流 D：批末知识蒸馏（可选装配——缺席/开关关=零行为）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeDistillService projectKnowledgeDistillService;

    @org.springframework.beans.factory.annotation.Autowired
    private EntryPatrolV2Coordinator v2Coordinator;

    private final ConcurrentHashMap<Long, AtomicBoolean> activeCancels = new ConcurrentHashMap<Long, AtomicBoolean>();

    /**
     * 批次级并发（2026-11-16 整改）：原 ThreadPoolExecutor(1, 2, queue 64, CallerRuns) 的
     * max=2 从未生效——JDK 语义「队列满才开 core 外线程」，64 容量队列锁死第二根线程，
     * 批次永远串行；且 CallerRuns 会在队列满时把 Spring 事件监听线程焊死在整批巡检上。
     * 现 core=max=jobConcurrency 诚实并发；重叠批次的 LLM 压力由全局 AIMD 调速器
     * （AiAuditConcurrencyGovernor，重叠批次共享并发预算）压制。队列满改 AbortPolicy，
     * 由 submitJobRun 落库 failed（可见可重发），不再连坐提交线程。
     */
    @Value("${ai.audit.entry-patrol.job-concurrency:2}")
    private int jobConcurrency;

    private volatile ExecutorService jobExecutor;

    private static final int JOB_QUEUE_CAPACITY = 64;

    private final java.util.concurrent.atomic.AtomicInteger jobThreadSeq = new java.util.concurrent.atomic.AtomicInteger();

    private ExecutorService jobExecutor() {
        ExecutorService ex = jobExecutor;
        if (ex == null) {
            synchronized (this) {
                if (jobExecutor == null) {
                    int threads = Math.max(1, jobConcurrency);
                    jobExecutor = new ThreadPoolExecutor(threads, threads, 60L, TimeUnit.SECONDS,
                            // 容量 64：自动巡检（扫描成功即派发）峰值 + 启动恢复重入队叠加的缓冲带
                            new LinkedBlockingQueue<Runnable>(JOB_QUEUE_CAPACITY),
                            r -> {
                                Thread t = new Thread(r, "entry-patrol-job-" + jobThreadSeq.incrementAndGet());
                                t.setDaemon(true);
                                return t;
                            },
                            new ThreadPoolExecutor.AbortPolicy());
                }
                ex = jobExecutor;
            }
        }
        return ex;
    }

    @PreDestroy
    public void shutdownJobExecutor() {
        ExecutorService ex = jobExecutor;
        if (ex != null) {
            ex.shutdownNow();
        }
    }

    public static final class PatrolJobStartResult {
        private final Long jobId;
        private final Long chatSessionId;

        PatrolJobStartResult(Long jobId, Long chatSessionId) {
            this.jobId = jobId;
            this.chatSessionId = chatSessionId;
        }

        public Long getJobId() { return jobId; }

        public Long getChatSessionId() { return chatSessionId; }
    }

    public PatrolJobStartResult createAndStart(Long projectId, Integer concurrency,
                                               Integer priorityFloor, Integer maxEntries) {
        // 预算快照（设计 §1/§2.2）：创建时读系统设置——任务中途改设置不影响在跑任务
        Long tokenBudget = null;
        try {
            tokenBudget = entryPatrolSettingsService.resolveTokenBudgetPerJob();
        } catch (Exception e) {
            log.warn("[EntryPatrol] 巡检 Token 预算设置读取失败（按不限量处理）: {}", e.getMessage());
        }
        EntryPatrolJob job = new EntryPatrolJob();
        job.setProjectId(projectId);
        job.setStatus(EntryPatrolJob.JobStatus.pending);
        com.alibaba.fastjson2.JSONObject opts = new com.alibaba.fastjson2.JSONObject();
        opts.put("concurrency", concurrency);
        opts.put("priorityFloor", priorityFloor);
        opts.put("maxEntries", maxEntries);
        opts.put("tokenBudget", tokenBudget);
        if (v2Coordinator != null) opts.put("auditContractState", "PREPARING");
        job.setOptionsJson(opts.toJSONString(com.alibaba.fastjson2.JSONWriter.Feature.WriteNulls));
        job = jobRepository.save(job);
        final Long jobId = job.getId();
        if (v2Coordinator != null) {
            try {
                EntryPatrolV2Coordinator.FrozenJob frozen = v2Coordinator.prepare(projectId, jobId, tokenBudget, maxEntries);
                if (frozen == null || frozen.getContractVersion() != 2) throw new IllegalStateException("FROZEN_CONTRACT_REQUIRED");
                opts.put("auditContract", frozen);
                opts.put("auditContractState", "READY");
                job.setOptionsJson(opts.toJSONString(com.alibaba.fastjson2.JSONWriter.Feature.WriteNulls));
                jobRepository.save(job);
            } catch (Exception exception) {
                job.setStatus(EntryPatrolJob.JobStatus.failed);
                job.setErrorMessage("审计运行契约冻结失败，未派发模型调用");
                jobRepository.save(job);
                v2Coordinator.forget(jobId);
                throw new IllegalStateException("AUDIT_CONTRACT_FREEZE_FAILED", exception);
            }
        }

        AiChatSession batchSession = null;
        try {
            long systemId = aiChatSessionService.resolveSystemIdByProject(projectId);
            String title = "入口巡检 · " + new SimpleDateFormat("MM-dd HH:mm").format(new Date());
            batchSession = aiChatSessionService.createChatSession(systemId, projectId,
                    "entry_patrol:" + jobId, title, "entry-patrol");
        } catch (Exception e) {
            log.warn("[EntryPatrol] 动态会话创建失败 jobId={}: {}", jobId, e.getMessage());
        }
        submitJobRun(jobId, projectId, batchSession, concurrency, priorityFloor, maxEntries, tokenBudget);
        return new PatrolJobStartResult(jobId, batchSession != null ? batchSession.getId() : null);
    }

    private java.util.Set<String> resumeSkipLogicalIds(Long projectId) {
        return java.util.Collections.emptySet();
    }

    /**
     * 提交批次执行（新建与启动恢复共用）：注册取消 flag → 组装 reporter/options → 入内存执行队列。
     * 会话可为 null（恢复路径不重建会话，工作台仅记录恢复后的新生事件）。
     */
    private void submitJobRun(Long jobId, Long projectId, AiChatSession session,
                              Integer concurrency, Integer priorityFloor, Integer maxEntries,
                              Long tokenBudget) {
        EntryPatrolJob persisted = jobRepository.findById(jobId).orElse(null);
        final EntryPatrolV2Coordinator.FrozenJob frozen = persisted == null ? null : frozenContract(persisted);
        final AuditContractMode mode = frozen == null ? AuditContractMode.LEGACY : AuditContractMode.parse(frozen.getMode());
        final String legacyState = persisted == null ? null : parseOptionsJson(persisted).getString("legacyExecutionState");
        if (mode != AuditContractMode.LEGACY && v2Coordinator == null) {
            throw new IllegalStateException("V2_COORDINATOR_UNAVAILABLE");
        }
        AtomicBoolean cancelFlag = new AtomicBoolean(false);
        AtomicBoolean legacyPhaseRan = new AtomicBoolean(false);
        activeCancels.put(jobId, cancelFlag);
        EntryPatrolOrchestrator.ProgressReporter reporter = new JobEntryPatrolProgressReporter(
                jobId, jobRepository, cancelFlag, aiChatSessionService, session);

        EntryPatrolOrchestrator.EntryPatrolOptions options = EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(projectId)
                .jobId(jobId)
                .chatSessionId(session != null ? session.getId() : null)
                .concurrency(concurrency)
                .priorityFloor(priorityFloor)
                .maxEntries(maxEntries)
                .tokenBudget(tokenBudget)
                .cancelFlag(cancelFlag)
                .skipLogicalIds(resumeSkipLogicalIds(projectId))
                .build();

        try {
            jobExecutor().submit(() -> {
                try {
                    if (mode != AuditContractMode.ENFORCE_V2 && !"COMPLETED".equals(legacyState)) {
                        if (mode == AuditContractMode.SHADOW_V2 && "RUNNING".equals(legacyState)) {
                            throw new IllegalStateException("LEGACY_SHADOW_PHASE_INTERRUPTED");
                        }
                        if (mode == AuditContractMode.SHADOW_V2) persistLegacyState(jobId, "RUNNING");
                        legacyPhaseRan.set(true);
                        entryPatrolOrchestrator.patrolBatch(options, reporter);
                        if (mode == AuditContractMode.SHADOW_V2) persistLegacyState(jobId, "COMPLETED");
                    }
                    if (mode != AuditContractMode.LEGACY) {
                        if (mode == AuditContractMode.ENFORCE_V2) reporter.onStart(0);
                        try {
                            Map<String, Object> summary = v2Coordinator.run(frozen, projectId, jobId, cancelFlag,
                                    () -> jobRepository.findById(jobId).map(row -> Boolean.TRUE.equals(row.getCancelRequested())).orElse(true),
                                    (processed, total) -> {
                                        if (mode == AuditContractMode.ENFORCE_V2) reporter.onProgress(processed, total);
                                    });
                            persistV2Summary(jobId, mode, summary);
                        } catch (Exception exception) {
                            if (mode == AuditContractMode.ENFORCE_V2) throw exception;
                            Map<String, Object> failedShadow = new LinkedHashMap<String, Object>();
                            failedShadow.put("status", "FAILED");
                            failedShadow.put("reasonCode", "SHADOW_EXECUTION_FAILED");
                            failedShadow.put("planId", frozen.getContext().getPlanId());
                            persistV2Summary(jobId, mode, failedShadow);
                            log.warn("[EntryPatrol] 影子评估失败，不覆盖 v1 权威结果 jobId={}", jobId, exception);
                        }
                    }
                } catch (Exception e) {
                    log.error("[EntryPatrol] 批次执行失败 jobId={}: {}", jobId, e.getMessage(), e);
                    if (cancelFlag.get() || jobRepository.findById(jobId)
                            .map(row -> Boolean.TRUE.equals(row.getCancelRequested())).orElse(false)) {
                        jobRepository.findById(jobId).ifPresent(row -> {
                            row.setStatus(EntryPatrolJob.JobStatus.cancelled);
                            jobRepository.save(row);
                        });
                    } else reporter.onError(e.getMessage());
                } finally {
                    activeCancels.remove(jobId);
                    if (v2Coordinator != null) v2Coordinator.forget(jobId);
                    if (mode != AuditContractMode.ENFORCE_V2 && legacyPhaseRan.get()) {
                    // TODO-191 PR-D：巡检发现（LLM）与 SAST 命中同 sink 收敛 HYBRID（合并开关尊重全局配置）
                    try {
                        if (crossStreamMergeService.isEnabled()) {
                            crossStreamMergeService.mergeProject(projectId);
                            log.info("[EntryPatrol] 巡检后跨流合并完成 projectId={}", projectId);
                        }
                    } catch (Exception mergeEx) {
                        log.warn("[EntryPatrol] 巡检后跨流合并失败（不阻断批次）projectId={} reason={}",
                                projectId, mergeEx.getMessage());
                    }
                    // TODO-192：巡检行合入 kind='llm' 台账（覆盖视图/看板可见，vuln_no 分配）
                    try {
                        com.codeaudit.code_audit_backend.finding.FindingMergeResult merged =
                                findingMergeService.mergePatrolFindings(projectId);
                        log.info("[EntryPatrol] 巡检后台账合并完成 projectId={} created={} linked={}",
                                projectId, merged.getCreated(), merged.getLinked());
                    } catch (Exception mergeEx) {
                        log.warn("[EntryPatrol] 巡检后台账合并失败（不阻断批次）projectId={} reason={}",
                                projectId, mergeEx.getMessage());
                    }
                    // 两段式深审：confirmed/review 权限类行 → 根因级定向复核。
                    // 异步派发到深审专用线程（triggerAsync）：钩子曾同步跑深审，单项目深审可达
                    // 数小时，会把本执行器线程焊死——后续巡检批次整体排队停摆（2026-11-16
                    // 实证：5 批次 pending 10h+，worker 卡在前批深审的逐行 f.get 上）。
                    try {
                        Map<String, Object> deepAccepted = entryPatrolDeepAuditService.triggerAsync(projectId);
                        Integer accepted = deepAccepted != null ? (Integer) deepAccepted.get("accepted") : null;
                        if (accepted != null && accepted > 0) {
                            log.info("[EntryPatrol] 批次后深审异步受理 projectId={} candidates={}", projectId, accepted);
                        } else {
                            // 未受理决策可观测（开关关闭/无候选/已在跑），对齐原关闭分支 WARN 契约
                            log.warn("[EntryPatrol] 批次后深审未受理 projectId={} message={}",
                                    projectId, deepAccepted != null ? deepAccepted.get("message") : "无返回");
                        }
                    } catch (Exception deepEx) {
                        log.warn("[EntryPatrol] 批次后深审派发失败（不阻断）projectId={} reason={}",
                                projectId, deepEx.getMessage());
                    }
                    // 工作流 D：批末知识蒸馏（巡检产出最结构化——鉴权层级/属主校验形态；
                    // 异步静默，同深审纪律——同步跑会焊死执行器线程）
                    try {
                        if (projectKnowledgeDistillService != null) {
                            projectKnowledgeDistillService.triggerAsync(projectId);
                        }
                    } catch (Exception distillEx) {
                        log.warn("[EntryPatrol] 批次后知识蒸馏派发失败（不阻断）projectId={} reason={}",
                                projectId, distillEx.getMessage());
                    }
                    }
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException rejected) {
            // 队列满（64）：AbortPolicy 拒绝——批次落库 failed（可见可重发），
            // 绝不 CallerRuns：那会让 Spring 事件监听线程同步跑完整批巡检（数小时）
            activeCancels.remove(jobId);
            if (v2Coordinator != null) v2Coordinator.forget(jobId);
            log.error("[EntryPatrol] 巡检执行队列已满（{}），批次落为 failed 可重发 jobId={} projectId={}",
                    JOB_QUEUE_CAPACITY, jobId, projectId);
            jobRepository.findById(jobId).ifPresent(j -> {
                j.setStatus(EntryPatrolJob.JobStatus.failed);
                j.setErrorMessage("巡检执行队列已满（" + JOB_QUEUE_CAPACITY + " 并发积压），请稍后重新发起");
                jobRepository.save(j);
            });
        }
    }

    /**
     * 启动恢复（gold-diff dev1 基准 2026-11-12 踩坑）：巡检批次执行是 POST 时入内存队列的
     * Runnable（无持久调度），后端重启后 running/pending 行成死信。恢复策略：
     * 已请求取消 → cancelled 落定；running（重启即死，无法安全续跑）→ failed 标记可重发；
     * pending 未取消 → 按 optionsJson 快照重入队（会话不重建，工作台仅记录恢复后新生事件）。
     * 单机应用无需分布式锁；恢复单批失败不影响其余批次。
     */
    public Map<String, Integer> recoverInterruptedJobs() {
        List<EntryPatrolJob> interrupted = jobRepository.findByStatusInOrderByIdAsc(
                java.util.Arrays.asList(EntryPatrolJob.JobStatus.pending, EntryPatrolJob.JobStatus.running));
        int failed = 0;
        int cancelled = 0;
        int resubmitted = 0;
        for (EntryPatrolJob job : interrupted) {
            try {
                if (Boolean.TRUE.equals(job.getCancelRequested())) {
                    EntryPatrolV2Coordinator.FrozenJob frozen = frozenContract(job);
                    if (frozen != null && v2Coordinator != null) v2Coordinator.cancel(frozen, job.getProjectId(), job.getId());
                    job.setStatus(EntryPatrolJob.JobStatus.cancelled);
                    job.setErrorMessage("后端重启时已请求取消（启动恢复器落定）");
                    jobRepository.save(job);
                    cancelled++;
                } else if (job.getStatus() == EntryPatrolJob.JobStatus.running
                        && (frozenContract(job) == null || AuditContractMode.parse(frozenContract(job).getMode()) == AuditContractMode.LEGACY)) {
                    job.setStatus(EntryPatrolJob.JobStatus.failed);
                    job.setErrorMessage("后端重启中断（启动恢复器标记，可重新发起）");
                    jobRepository.save(job);
                    failed++;
                } else {
                    // 年龄阈值（生产实战教训 2026-11-12：恢复器无差别捞活，把 10-30 的 legacy
                    // pending 死信也复活重跑烧 token）——pending 超窗（24h）不自动重入队，标 failed 可见
                    java.time.LocalDateTime staleBefore = java.time.LocalDateTime.now().minusHours(24);
                    if (job.getUpdatedAt() != null && job.getUpdatedAt().isBefore(staleBefore)) {
                        job.setStatus(EntryPatrolJob.JobStatus.failed);
                        job.setErrorMessage("pending 批次过期（updated 超 24h 恢复窗，未自动重入队）");
                        jobRepository.save(job);
                        failed++;
                        log.info("[EntryPatrol] 启动恢复：过期 pending 不重入队 jobId={} projectId={} updatedAt={}",
                                job.getId(), job.getProjectId(), job.getUpdatedAt());
                        continue;
                    }
                    com.alibaba.fastjson2.JSONObject opts = parseOptionsJson(job);
                    job.setProgressPercent(0);
                    job.setErrorMessage(null);
                    jobRepository.save(job);
                    submitJobRun(job.getId(), job.getProjectId(), null,
                            opts.getInteger("concurrency"), opts.getInteger("priorityFloor"),
                            opts.getInteger("maxEntries"), opts.getLong("tokenBudget"));
                    resubmitted++;
                    log.info("[EntryPatrol] 启动恢复：重入队 pending 批次 jobId={} projectId={}",
                            job.getId(), job.getProjectId());
                }
            } catch (Exception e) {
                log.warn("[EntryPatrol] 启动恢复单批次失败 jobId={}: {}", job.getId(), e.getMessage());
                job.setStatus(EntryPatrolJob.JobStatus.failed);
                job.setErrorMessage("启动恢复失败: " + e.getMessage());
                jobRepository.save(job);
                failed++;
            }
        }
        Map<String, Integer> out = new LinkedHashMap<String, Integer>();
        out.put("failed", failed);
        out.put("cancelled", cancelled);
        out.put("resubmitted", resubmitted);
        if (failed + cancelled + resubmitted > 0) {
            log.info("[EntryPatrol] 启动恢复完成：重入队={} 标记失败={} 落定取消={}",
                    resubmitted, failed, cancelled);
        }
        return out;
    }

    /** optionsJson 容错解析（空/损坏返回空对象，字段缺省 null=沿用默认）。 */
    private static com.alibaba.fastjson2.JSONObject parseOptionsJson(EntryPatrolJob job) {
        String json = job.getOptionsJson();
        if (json == null || json.trim().isEmpty()) {
            return new com.alibaba.fastjson2.JSONObject();
        }
        try {
            return com.alibaba.fastjson2.JSON.parseObject(json);
        } catch (Exception e) {
            throw new IllegalArgumentException("JOB_OPTIONS_INVALID", e);
        }
    }

    private static EntryPatrolV2Coordinator.FrozenJob frozenContract(EntryPatrolJob job) {
        com.alibaba.fastjson2.JSONObject options = parseOptionsJson(job);
        if ("PREPARING".equals(options.getString("auditContractState"))) {
            throw new IllegalStateException("AUDIT_CONTRACT_FREEZE_INTERRUPTED");
        }
        EntryPatrolV2Coordinator.FrozenJob frozen = options.getObject("auditContract", EntryPatrolV2Coordinator.FrozenJob.class);
        if (frozen == null && options.containsKey("auditContractState") || frozen != null && frozen.getContractVersion() != 2) {
            throw new IllegalArgumentException("FROZEN_JOB_CONTRACT_INVALID");
        }
        if (frozen != null) AuditContractMode.parse(frozen.getMode());
        return frozen;
    }

    private void persistV2Summary(Long jobId, AuditContractMode mode, Map<String, Object> summary) {
        EntryPatrolJob job = jobRepository.findById(jobId).orElseThrow(() -> new IllegalStateException("JOB_NOT_FOUND"));
        if (mode == AuditContractMode.SHADOW_V2) {
            com.alibaba.fastjson2.JSONObject current = job.getResultSummary() == null ? new com.alibaba.fastjson2.JSONObject()
                    : com.alibaba.fastjson2.JSON.parseObject(job.getResultSummary());
            current.put("shadowV2", summary);
            job.setResultSummary(current.toJSONString());
            String previousStatus = parseOptionsJson(job).getString("legacyJobStatus");
            if (Boolean.TRUE.equals(job.getCancelRequested())) job.setStatus(EntryPatrolJob.JobStatus.cancelled);
            else if (previousStatus != null) job.setStatus(EntryPatrolJob.JobStatus.valueOf(previousStatus));
        } else {
            job.setResultSummary(com.alibaba.fastjson2.JSON.toJSONString(summary));
            job.setTotalCount(((Number) summary.getOrDefault("totalUnits", 0)).intValue());
            job.setProgressPercent(100);
            job.setStatus(Boolean.TRUE.equals(job.getCancelRequested()) ? EntryPatrolJob.JobStatus.cancelled : EntryPatrolJob.JobStatus.success);
        }
        jobRepository.save(job);
    }

    private void persistLegacyState(Long jobId, String state) {
        EntryPatrolJob job = jobRepository.findById(jobId).orElseThrow(() -> new IllegalStateException("JOB_NOT_FOUND"));
        com.alibaba.fastjson2.JSONObject options = parseOptionsJson(job);
        options.put("legacyExecutionState", state);
        if ("COMPLETED".equals(state)) {
            options.put("legacyJobStatus", job.getStatus().name());
            job.setStatus(EntryPatrolJob.JobStatus.running);
        }
        job.setOptionsJson(options.toJSONString(com.alibaba.fastjson2.JSONWriter.Feature.WriteNulls));
        jobRepository.save(job);
    }

    public Map<String, Object> getJobStatus(Long jobId) {
        EntryPatrolJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalArgumentException("job not found: " + jobId));
        Map<String, Object> m = new HashMap<String, Object>();
        m.put("jobId", job.getId());
        m.put("projectId", job.getProjectId());
        m.put("status", job.getStatus() != null ? job.getStatus().name() : null);
        m.put("progressPercent", job.getProgressPercent());
        m.put("totalCount", job.getTotalCount());
        m.put("confirmedCount", job.getConfirmedCount());
        m.put("rejectedCount", job.getRejectedCount());
        m.put("reviewCount", job.getReviewCount());
        m.put("skippedCount", job.getSkippedCount());
        m.put("failedCount", job.getFailedCount());
        m.put("cancelRequested", job.getCancelRequested());
        m.put("resultSummary", job.getResultSummary());
        // 预算可解释性（设计 §2.4）：快照阈值（null=不限量）+ 任务累计 token
        m.put("tokenBudget", snapshotTokenBudget(job));
        m.put("tokenUsed", resultRepository.sumTokensByJobId(jobId));
        m.put("errorMessage", job.getErrorMessage());
        m.put("createdAt", job.getCreatedAt());
        m.put("updatedAt", job.getUpdatedAt());
        appendContractMetadata(m, job);
        return m;
    }

    private static void appendContractMetadata(Map<String, Object> body, EntryPatrolJob job) {
        try {
            EntryPatrolV2Coordinator.FrozenJob frozen = frozenContract(job);
            AuditContractMode mode = frozen == null ? AuditContractMode.LEGACY : AuditContractMode.parse(frozen.getMode());
            body.put("contractVersion", mode == AuditContractMode.LEGACY ? 1 : 2);
            body.put("publicationMode", mode.name());
            body.put("contractState", "READY");
            if (mode != AuditContractMode.LEGACY) {
                if (frozen.getContext() == null) throw new IllegalArgumentException("FROZEN_JOB_CONTEXT_REQUIRED");
                body.put("planId", frozen.getContext().getPlanId());
                body.put("snapshotId", frozen.getContext().getSnapshotId());
                body.put("runFingerprint", frozen.getContext().fingerprint());
                body.put("v1ProjectionLossy", true);
                if (mode == AuditContractMode.ENFORCE_V2) {
                    body.put("tokenBudget", frozen.getExecutionPolicy() == null ? null : frozen.getExecutionPolicy().getTokenLimit());
                    body.put("tokenUsed", null);
                    body.put("tokenUsageState", "SEE_V2_BUDGET_LEDGER");
                }
            }
        } catch (RuntimeException exception) {
            body.put("contractVersion", 2);
            body.put("publicationMode", "UNKNOWN");
            body.put("contractState", "INVALID_OR_INCOMPLETE");
        }
    }

    /** 从 optionsJson 快照还原预算（null=不限量；旧批次无该键 → null）。 */
    static Long snapshotTokenBudget(EntryPatrolJob job) {
        String json = job.getOptionsJson();
        if (json == null || json.trim().isEmpty()) {
            return null;
        }
        try {
            return com.alibaba.fastjson2.JSON.parseObject(json).getLong("tokenBudget");
        } catch (Exception e) {
            return null;
        }
    }

    public List<Map<String, Object>> recentJobs(Long projectId, int limit) {
        List<Map<String, Object>> out = new java.util.ArrayList<Map<String, Object>>();
        List<EntryPatrolJob> jobs = jobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(projectId);
        for (EntryPatrolJob job : jobs) {
            if (out.size() >= Math.max(1, limit)) {
                break;
            }
            Map<String, Object> m = new HashMap<String, Object>();
            m.put("jobId", job.getId());
            m.put("status", job.getStatus() != null ? job.getStatus().name() : null);
            m.put("progressPercent", job.getProgressPercent());
            m.put("confirmedCount", job.getConfirmedCount());
            m.put("reviewCount", job.getReviewCount());
            m.put("rejectedCount", job.getRejectedCount());
            m.put("totalCount", job.getTotalCount());
            m.put("resultSummary", job.getResultSummary());
            m.put("tokenBudget", snapshotTokenBudget(job));
            m.put("tokenUsed", resultRepository.sumTokensByJobId(job.getId()));
            m.put("createdAt", job.getCreatedAt());
            appendContractMetadata(m, job);
            out.add(m);
        }
        return out;
    }

    public boolean requestCancel(Long jobId) {
        EntryPatrolJob job = jobRepository.findById(jobId).orElse(null);
        if (job == null) {
            return false;
        }
        job.setCancelRequested(true);
        jobRepository.save(job);
        AtomicBoolean flag = activeCancels.get(jobId);
        if (flag != null) {
            flag.set(true);
        }
        EntryPatrolV2Coordinator.FrozenJob frozen = frozenContract(job);
        if (frozen != null && v2Coordinator != null) v2Coordinator.cancel(frozen, job.getProjectId(), jobId);
        log.info("[EntryPatrol] 取消请求 jobId={} operator={}", jobId, LogUtils.resolveUsername());
        return true;
    }

    /** 巡检入口清单查询（分页前的全量 + 优先级降序，前端/编排消费）。 */
    public List<EntryRecord> listEntries(Long projectId) {
        return entryInventoryService.loadEntries(projectId);
    }

    /**
     * 巡检队列活性（运维监控可见性，2026-11-16 整改）：巡检/深审轨道此前对
     * system-monitor 完全不可见——扫描全终态、平台烧 LLM 干深审时监控页显示"一切空闲"。
     */
    public Map<String, Object> queueMetrics() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("pendingCount", jobRepository.countByStatus(EntryPatrolJob.JobStatus.pending));
        m.put("runningCount", jobRepository.countByStatus(EntryPatrolJob.JobStatus.running));
        m.put("deepAuditActiveProjects", entryPatrolDeepAuditService.activeDeepAuditProjects());
        return m;
    }

    // ── PR-H1：逐入口结果查询（呈现设计 §7.4） ──────────────────────────────────

    /** 批次结果全集：逐入口行 + 同形态跨入口聚类（覆盖视图数据源）。 */
    public Map<String, Object> getJobResults(Long jobId) {
        EntryPatrolJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalArgumentException("job not found: " + jobId));
        EntryPatrolV2Coordinator.FrozenJob frozen = frozenContract(job);
        if (frozen != null && "ENFORCE_V2".equals(frozen.getMode())) {
            if (v2ResultViews == null) throw new IllegalStateException("V2_RESULT_PROJECTION_UNAVAILABLE");
            return v2ResultViews.legacyResults(jobId);
        }
        List<EntryPatrolResult> rows = resultRepository.findLatestRowsByJobId(jobId);
        Map<String, Object> m = new HashMap<String, Object>();
        m.put("jobId", jobId);
        m.put("projectId", job.getProjectId());
        m.put("status", job.getStatus() != null ? job.getStatus().name() : null);
        m.put("summary", job.getResultSummary());
        m.put("results", resultRows(rows));
        m.put("patternGroups", derivePatternGroups(rows));
        appendContractMetadata(m, job);
        return m;
    }

    /** 项目最新批次结果（无 jobId 直达时的覆盖视图兜底）。 */
    public Map<String, Object> getLatestResults(Long projectId) {
        EntryPatrolJob latest = jobRepository.findFirstByProjectIdOrderByCreatedAtDescIdDesc(projectId).orElse(null);
        if (latest != null) {
            EntryPatrolV2Coordinator.FrozenJob frozen = frozenContract(latest);
            if (frozen != null && !"LEGACY".equals(frozen.getMode())) return getJobResults(latest.getId());
        }
        List<EntryPatrolResult> rows = resultRepository.findLatestJobResultsByProject(projectId);
        Map<String, Object> m = new HashMap<String, Object>();
        m.put("projectId", projectId);
        m.put("results", resultRows(rows));
        m.put("patternGroups", derivePatternGroups(rows));
        return m;
    }

    /**
     * 跨页反查（扫描漏洞页 LLM 行论证卡）：按项目 + 文件 + 方法前缀匹配逻辑键
     * 取最新一行（行号以巡检时入口清单为准，用前缀而非全键精确匹配）。
     */
    public Map<String, Object> findResult(Long projectId, String file, String method) {
        if (file == null || file.trim().isEmpty() || method == null || method.trim().isEmpty()) {
            throw new IllegalArgumentException("file 与 method 必填");
        }
        EntryPatrolJob latest = jobRepository.findFirstByProjectIdOrderByCreatedAtDescIdDesc(projectId).orElse(null);
        if (latest != null) {
            EntryPatrolV2Coordinator.FrozenJob frozen = frozenContract(latest);
            if (frozen != null && "ENFORCE_V2".equals(frozen.getMode())) {
                Map<String, Object> projected = getJobResults(latest.getId());
                List<Map<String, Object>> matching = new java.util.ArrayList<>();
                for (Object value : (List<?>) projected.get("results")) {
                    @SuppressWarnings("unchecked") Map<String, Object> row = (Map<String, Object>) value;
                    if (file.trim().equals(row.get("filePath")) && method.trim().equals(row.get("methodName"))) matching.add(row);
                }
                if (matching.isEmpty()) return null;
                matching.sort(java.util.Comparator.comparingInt(row -> "confirmed".equals(row.get("verdict")) ? 0
                        : "review".equals(row.get("verdict")) ? 1 : 2));
                Map<String, Object> selected = new LinkedHashMap<>(matching.get(0));
                selected.put("matchingEntryVariants", matching);
                selected.put("hasUnclosedScope", matching.stream().anyMatch(row -> Boolean.TRUE.equals(row.get("hasUnclosedScope"))));
                return selected;
            }
        }
        String prefix = file.trim() + "#" + method.trim() + "#";
        EntryPatrolResult row = resultRepository.findLatestByProjectAndPrefix(projectId, prefix);
        return row != null ? resultRow(row) : null;
    }

    /** 实体 → 响应行（JSON 列还原为结构）。 */
    private List<Map<String, Object>> resultRows(List<EntryPatrolResult> rows) {
        List<Map<String, Object>> out = new java.util.ArrayList<Map<String, Object>>(rows.size());
        for (EntryPatrolResult r : rows) {
            out.add(resultRow(r));
        }
        return out;
    }

    private Map<String, Object> resultRow(EntryPatrolResult r) {
        Map<String, Object> m = new HashMap<String, Object>();
        m.put("id", r.getId());
        m.put("jobId", r.getJobId());
        m.put("projectId", r.getProjectId());
        m.put("logicalId", r.getLogicalId());
        m.put("filePath", r.getFilePath());
        m.put("className", r.getClassName());
        m.put("methodName", r.getMethodName());
        m.put("line", r.getLineNumber());
        m.put("route", r.getRoute());
        m.put("httpMethod", r.getHttpMethod());
        m.put("framework", r.getFramework());
        m.put("entryKind", r.getEntryKind());
        m.put("takesExternalId", r.getTakesExternalId());
        m.put("takesRoleParam", r.getTakesRoleParam());
        m.put("writeOperation", r.getWriteOperation());
        m.put("adminFlavored", r.getAdminFlavored());
        m.put("priorityScore", r.getPriorityScore());
        m.put("verdict", r.getVerdict());
        m.put("category", r.getCategory());
        // rule_code 列后补——存量行（列增前落库）由 category 兜底还原同一合成码
        m.put("ruleCode", r.getRuleCode() != null ? r.getRuleCode()
                : (r.getCategory() != null && !r.getCategory().trim().isEmpty()
                        ? EntryPatrolOrchestrator.patrolRuleCode(r.getCategory()) : null));
        m.put("severity", r.getSeverity());
        m.put("detail", r.getDetail());
        m.put("authzPresent", r.getAuthzPresent());
        m.put("layers", parseJsonArray(r.getLayersJson()));
        m.put("authzDetail", r.getAuthzDetail());
        m.put("ownershipBinding", r.getOwnershipBinding());
        m.put("clientTrustViolation", r.getClientTrust());
        m.put("controlEffective", r.getControlEffective());
        m.put("riskEvidence", r.getRiskEvidence());
        m.put("fixSuggestions", r.getFixSuggestions());
        m.put("defectComponents", parseJsonArray(r.getComponentsJson()));
        m.put("evidenceRefs", parseJsonArray(r.getEvidenceRefsJson()));
        m.put("vulnerabilityId", r.getVulnerabilityId());
        m.put("tokens", r.getTokens());
        m.put("durationMs", r.getDurationMs());
        // 两段式深审结论（未深审为 null）
        m.put("deepVerdict", r.getDeepVerdict());
        m.put("deepResult", parseJsonObject(r.getDeepResultJson()));
        m.put("deepVulnerabilityId", r.getDeepVulnerabilityId());
        m.put("deepAuditedAt", r.getDeepAuditedAt());
        m.put("createdAt", r.getCreatedAt());
        return m;
    }

    private static Object parseJsonObject(String json) {
        if (json == null || json.trim().isEmpty()) {
            return null;
        }
        try {
            return com.alibaba.fastjson2.JSON.parse(json);
        } catch (Exception e) {
            return null;
        }
    }

    private static List<Object> parseJsonArray(String json) {
        if (json == null || json.trim().isEmpty()) {
            return java.util.Collections.emptyList();
        }
        try {
            return com.alibaba.fastjson2.JSON.parseArray(json);
        } catch (Exception e) {
            return java.util.Collections.emptyList();
        }
    }

    /**
     * 同形态跨入口聚类（呈现设计 §9.3）——由结果行即时派生（patternKey = 类目|层级集合，
     * 确定性函数无需落表；文档落地注记记偏离）。只聚 confirmed/review 行，组内 ≥2 才输出。
     */
    static List<Map<String, Object>> derivePatternGroups(List<EntryPatrolResult> rows) {
        Map<String, List<Map<String, Object>>> groups = new LinkedHashMap<String, List<Map<String, Object>>>();
        for (EntryPatrolResult r : rows) {
            if (!"confirmed".equals(r.getVerdict()) && !"review".equals(r.getVerdict())) {
                continue;
            }
            if (r.getCategory() == null || r.getCategory().trim().isEmpty()) {
                continue;
            }
            String key = r.getCategory() + "|" + (r.getLayersJson() != null ? r.getLayersJson() : "[]");
            List<Map<String, Object>> members = groups.get(key);
            if (members == null) {
                members = new java.util.ArrayList<Map<String, Object>>();
                groups.put(key, members);
            }
            Map<String, Object> member = new LinkedHashMap<String, Object>();
            member.put("logicalId", r.getLogicalId());
            member.put("methodName", r.getMethodName());
            member.put("filePath", r.getFilePath());
            member.put("route", r.getRoute());
            member.put("verdict", r.getVerdict());
            member.put("severity", r.getSeverity());
            members.add(member);
        }
        List<Map<String, Object>> out = new java.util.ArrayList<Map<String, Object>>();
        for (Map.Entry<String, List<Map<String, Object>>> e : groups.entrySet()) {
            if (e.getValue().size() < 2) {
                continue;
            }
            Map<String, Object> g = new LinkedHashMap<String, Object>();
            g.put("patternKey", e.getKey());
            g.put("category", categoryOfPatternKey(e.getKey()));
            g.put("entryCount", e.getValue().size());
            g.put("entries", e.getValue());
            out.add(g);
        }
        out.sort((a, b) -> Integer.compare((Integer) b.get("entryCount"), (Integer) a.get("entryCount")));
        return out;
    }

    private static String categoryOfPatternKey(String patternKey) {
        int sep = patternKey.indexOf('|');
        return sep > 0 ? patternKey.substring(0, sep) : patternKey;
    }
}
