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
     * 项目级发起互斥锁（按 projectId），仅 {@link #createAndStartOrAttach} 使用：查进行中批次与
     * 落库新批次必须同锁——不持锁时双击、或自动派发与手动发起并发，会各建一批、各带一个会话
     * （2026-11-27 实证：同一项目 0.5s 内出现 2 个批量审计 + 2 个巡检会话，巡检同入口重复烧 token）。
     * 进程内锁（单实例语义，同启动恢复「单机应用无需分布式锁」前提），多实例部署需改为 DB 级互斥。
     */
    private final ConcurrentHashMap<Long, Object> projectCreateLocks = new ConcurrentHashMap<Long, Object>();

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

    /**
     * TODO-228 / W4-2（INV-P9）：配额暂停后到点自动续跑——批次因供应商配额耗尽暂停、且供应商给出了
     * 重置时刻时，到点新建作业接续（原批次已有终态结论的入口不重审）。关闭时停在 paused 等手动续跑。
     */
    @Value("${ai.audit.entry-patrol.quota-auto-resume:false}")
    private boolean quotaAutoResume;

    /**
     * TODO-229 / W5（INV-P10）：按入口指纹增量——自动巡检时上一批次已终态（确认 / 否决）且入口
     * 指纹未变的入口不重审（模型调用 0 次）；指纹随作业 optionsJson 落库。默认 false=每轮全量（现状）。
     * 手动发起可显式要求"全量重巡"绕过跳过。
     */
    @Value("${ai.audit.entry-patrol.skip-audited-enabled:false}")
    private boolean skipAuditedEnabled;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    /** 指纹计算需要项目制品定位（fileUuid）；未装配时无法计算指纹 → 不跳过（fail-open 重审）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.service.ProjectConfigService projectConfigService;

    private volatile java.util.concurrent.ScheduledExecutorService autoResumeScheduler;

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
        java.util.concurrent.ScheduledExecutorService scheduler = autoResumeScheduler;
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }

    /**
     * createAndStart 结果：jobId + 动态会话 id（会话创建失败时 chatSessionId 为 null）。
     * {@code attached=true} 表示未新建作业：项目已有进行中批次，jobId/chatSessionId 指向该批次
     * （见 {@link #createAndStartOrAttach}）。
     */
    public static final class PatrolJobStartResult {
        private final Long jobId;
        private final Long chatSessionId;
        private final boolean attached;
        /** 仅 attached=true 时非空：被复用的进行中批次。 */
        private final EntryPatrolJob existingJob;

        public PatrolJobStartResult(Long jobId, Long chatSessionId) {
            this(jobId, chatSessionId, false, null);
        }

        private PatrolJobStartResult(Long jobId, Long chatSessionId, boolean attached, EntryPatrolJob existingJob) {
            this.jobId = jobId;
            this.chatSessionId = chatSessionId;
            this.attached = attached;
            this.existingJob = existingJob;
        }

        public static PatrolJobStartResult attached(EntryPatrolJob job, Long chatSessionId) {
            return new PatrolJobStartResult(job.getId(), chatSessionId, true, job);
        }

        public Long getJobId() { return jobId; }

        public Long getChatSessionId() { return chatSessionId; }

        public boolean isAttached() { return attached; }

        public EntryPatrolJob getExistingJob() { return existingJob; }
    }

    public PatrolJobStartResult createAndStartOrAttach(Long projectId, Integer concurrency,
                                                       Integer priorityFloor, Integer maxEntries) {
        return createAndStartOrAttach(projectId, concurrency, priorityFloor, maxEntries, false);
    }

    /**
     * 项目级互斥发起——手动发起（{@code attachIfActive=true}）与扫描后自动派发共用，口径同
     * {@code AiAuditBatchJobService#createAndStartOrAttach}：锁内先查项目进行中批次（pending/running），
     * 有则不新建、返回该批次（{@code attached=true}，chatSessionId 为其 entry_patrol:{jobId} 会话）；
     * 无才新建。自动派发不能只靠监听器入口处的查重——查重后还要读配置与入口清单才创建，
     * 期间手动发起可趁隙建批，故创建前必须在锁内终判。
     */
    public PatrolJobStartResult createAndStartOrAttach(Long projectId, Integer concurrency,
                                                       Integer priorityFloor, Integer maxEntries,
                                                       boolean fullRecheck) {
        synchronized (projectCreateLocks.computeIfAbsent(projectId, k -> new Object())) {
            EntryPatrolJob active = findActiveJob(projectId);
            if (active != null) {
                return attachTo(projectId, active);
            }
            return createAndStart(projectId, concurrency, priorityFloor, maxEntries, null, null, fullRecheck);
        }
    }

    /** 项目进行中批次（pending/running）中最新的一条；无则 null。 */
    private EntryPatrolJob findActiveJob(Long projectId) {
        java.util.Optional<EntryPatrolJob> found = jobRepository.findTopByProjectIdAndStatusInOrderByIdDesc(
                projectId, java.util.Arrays.asList(
                        EntryPatrolJob.JobStatus.running, EntryPatrolJob.JobStatus.pending));
        return found.isPresent() ? found.get() : null;
    }

    private PatrolJobStartResult attachTo(Long projectId, EntryPatrolJob active) {
        Long sessionId = null;
        try {
            List<AiChatSession> sessions = aiChatSessionService.listChatSessions(projectId,
                    "entry_patrol:" + active.getId());
            if (sessions != null && !sessions.isEmpty()) {
                sessionId = sessions.get(0).getId();
            }
        } catch (Exception e) {
            log.warn("[EntryPatrol] 复用进行中批次时会话查找失败 jobId={}: {}", active.getId(), e.getMessage());
        }
        log.warn("[EntryPatrol] 项目已有进行中的巡检批次 #{}（{}），不新建 projectId={}",
                active.getId(), active.getStatus(), projectId);
        return PatrolJobStartResult.attached(active, sessionId);
    }

    public PatrolJobStartResult createAndStart(Long projectId, Integer concurrency,
                                               Integer priorityFloor, Integer maxEntries) {
        return createAndStart(projectId, concurrency, priorityFloor, maxEntries, false);
    }

    /**
     * 同上；{@code fullRecheck} 为 true 时全量重巡（TODO-229 / W5：忽略上一批次的已终态结论，
     * 已终态且指纹未变的入口也重审）。
     */
    public PatrolJobStartResult createAndStart(Long projectId, Integer concurrency,
                                               Integer priorityFloor, Integer maxEntries,
                                               boolean fullRecheck) {
        return createAndStart(projectId, concurrency, priorityFloor, maxEntries, null, null, fullRecheck);
    }

    /**
     * 续跑已暂停的批次（TODO-228 / W4-2）：新建作业接续——原批次已有终态结论（confirmed / rejected）
     * 的入口进 skipLogicalIds 不重审（名字沿用，里面记的是入口身份键 {@link PatrolEntryKey}：逻辑键 + 文件路径，
     * PHP 的逻辑键只有「类名@方法」，同名不同文件的入口各算各的）；缓审 / 失败 / 复核 / 跳过的入口重审。原批次记下续跑去向，
     * 同一暂停批次只允许续跑一次（自动续跑与手动续跑共用本入口，互斥）。
     */
    public PatrolJobStartResult resume(Long pausedJobId) {
        EntryPatrolJob paused = jobRepository.findById(pausedJobId)
                .orElseThrow(() -> new IllegalArgumentException("JOB_NOT_FOUND: " + pausedJobId));
        if (paused.getStatus() != EntryPatrolJob.JobStatus.paused) {
            throw new IllegalStateException("JOB_NOT_PAUSABLE: " + paused.getStatus());
        }
        com.alibaba.fastjson2.JSONObject opts = parseOptionsJson(paused);
        if (opts.containsKey("resumedToJobId")) {
            throw new IllegalStateException("JOB_ALREADY_RESUMED: " + opts.get("resumedToJobId"));
        }
        java.util.Set<String> terminal = new java.util.HashSet<String>();
        // 续跑跳过集记的是入口身份键（逻辑键 + 文件路径，PatrolEntryKey）：PHP 的逻辑键只有「类名@方法」，
        // 只按逻辑键会把另一个文件里的同名入口也当成「已终态」跳掉
        for (EntryPatrolResult row : resultRepository.findLatestRowsByJobId(pausedJobId)) {
            if (row != null && ("confirmed".equals(row.getVerdict()) || "rejected".equals(row.getVerdict()))
                    && row.getLogicalId() != null) {
                terminal.add(PatrolEntryKey.of(row));
            }
        }
        PatrolJobStartResult resumed = createAndStart(paused.getProjectId(),
                opts.getInteger("concurrency"), opts.getInteger("priorityFloor"), opts.getInteger("maxEntries"),
                pausedJobId, terminal, false);
        opts.put("resumedToJobId", resumed.getJobId());
        paused.setOptionsJson(opts.toJSONString(com.alibaba.fastjson2.JSONWriter.Feature.WriteNulls));
        jobRepository.save(paused);
        return resumed;
    }

    /**
     * 到点自动续跑（TODO-228 / W4-2）：批次因配额耗尽暂停且供应商给出了重置时刻时，到点调用
     * {@link #resume(Long)}。进程内调度（重启后由启动恢复器重新登记）；失败只告警。
     */
    void scheduleAutoResume(Long jobId) {
        if (!quotaAutoResume) {
            return;
        }
        try {
            EntryPatrolJob job = jobRepository.findById(jobId).orElse(null);
            if (job == null || parseOptionsJson(job).containsKey("resumedToJobId")) {
                return;
            }
            com.alibaba.fastjson2.JSONObject summary = job.getResultSummary() == null ? null
                    : com.alibaba.fastjson2.JSON.parseObject(job.getResultSummary());
            // 登记点在批次收尾处统一调用：正常完成 / 已取消的批次不是配额暂停，不做任何事
            if (summary == null || !Boolean.TRUE.equals(summary.getBoolean("paused"))) {
                return;
            }
            Long resumeAt = summary.getLong("resumeAt");
            if (resumeAt == null) {
                log.warn("[EntryPatrol] 批次因配额耗尽暂停，供应商未给出重置时刻——等待手动续跑 jobId={}", jobId);
                return;
            }
            long delay = Math.max(0L, resumeAt - System.currentTimeMillis() + 30_000L);
            autoResumeScheduler().schedule(() -> {
                try {
                    PatrolJobStartResult resumed = resume(jobId);
                    log.info("[EntryPatrol] 配额重置，自动续跑 jobId={} → 新作业 jobId={}", jobId, resumed.getJobId());
                } catch (Exception e) {
                    log.warn("[EntryPatrol] 自动续跑失败（可手动续跑）jobId={} reason={}", jobId, e.getMessage());
                }
            }, delay, TimeUnit.MILLISECONDS);
            log.info("[EntryPatrol] 已登记自动续跑 jobId={} resumeAt={} delayMs={}", jobId, resumeAt, delay);
        } catch (Exception e) {
            log.warn("[EntryPatrol] 自动续跑登记失败（可手动续跑）jobId={} reason={}", jobId, e.getMessage());
        }
    }

    private java.util.concurrent.ScheduledExecutorService autoResumeScheduler() {
        java.util.concurrent.ScheduledExecutorService scheduler = autoResumeScheduler;
        if (scheduler == null) {
            synchronized (this) {
                if (autoResumeScheduler == null) {
                    autoResumeScheduler = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
                        Thread t = new Thread(r, "entry-patrol-auto-resume");
                        t.setDaemon(true);
                        return t;
                    });
                }
                scheduler = autoResumeScheduler;
            }
        }
        return scheduler;
    }

    /** 启动恢复器调用：重启后把"暂停且到点可续跑"的批次重新登记（TODO-228 / W4-2）。 */
    int rearmAutoResume() {
        if (!quotaAutoResume) {
            return 0;
        }
        int armed = 0;
        List<EntryPatrolJob> pausedJobs = jobRepository.findByStatusInOrderByIdAsc(
                java.util.Collections.singletonList(EntryPatrolJob.JobStatus.paused));
        if (pausedJobs != null) {
            for (EntryPatrolJob job : pausedJobs) {
                if (job != null && job.getId() != null) {
                    try {
                        scheduleAutoResume(job.getId());
                        armed++;
                    } catch (Exception e) {
                        log.debug("[EntryPatrol] 暂停批次自动续跑登记跳过 jobId={} reason={}", job.getId(), e.getMessage());
                    }
                }
            }
        }
        return armed;
    }

    private PatrolJobStartResult createAndStart(Long projectId, Integer concurrency,
                                                Integer priorityFloor, Integer maxEntries,
                                                Long resumedFromJobId, java.util.Set<String> skipLogicalIds,
                                                boolean fullRecheck) {
        // 预算快照（设计 §1/§2.2）：创建时读系统设置——任务中途改设置不影响在跑任务
        Long tokenBudget = null;
        // TODO-229 / W5：按入口指纹增量——记录本批入口指纹；上一批次已终态且指纹未变的入口进跳过集
        Map<String, String> entryFingerprints = java.util.Collections.emptyMap();
        if (skipAuditedEnabled && !fullRecheck && resumedFromJobId == null) {
            entryFingerprints = fingerprintCurrentEntries(projectId);
            if (!entryFingerprints.isEmpty() && skipLogicalIds == null) {
                IncrementalPlan plan = skipAuditedFromPrevious(projectId, entryFingerprints);
                if (plan.reusesWholePreviousBatch()) {
                    // 制品未变且入口全部已终态：不新建作业（否则只会得到一个"无可巡入口"的空批次）
                    log.info("[EntryPatrol] 入口全部已终态且未变，沿用批次 #{} projectId={}（不新建作业）",
                            plan.previousJobId, projectId);
                    return new PatrolJobStartResult(plan.previousJobId, null);
                }
                skipLogicalIds = plan.skip;
            }
        }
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
        if (resumedFromJobId != null) {
            opts.put("resumedFromJobId", resumedFromJobId);
        }
        if (!entryFingerprints.isEmpty()) {
            opts.put("entryFingerprints", entryFingerprints);
        }
        if (skipLogicalIds != null && !skipLogicalIds.isEmpty()) {
            opts.put("skipLogicalIds", new com.alibaba.fastjson2.JSONArray(skipLogicalIds));
        }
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

    /** 当前制品的入口指纹（logicalId → 指纹）；制品不可得或无入口时为空表（不跳过，fail-open）。 */
    private Map<String, String> fingerprintCurrentEntries(Long projectId) {
        if (projectConfigService == null || entryInventoryService == null) {
            return java.util.Collections.emptyMap();
        }
        List<EntryRecord> entries;
        String fileUuid;
        try {
            com.codeaudit.code_audit_backend.dto.ProjectConfigDTO config =
                    projectConfigService.getProjectConfigByProjectId(projectId);
            if (config == null || config.getFileUuid() == null || config.getFileUuid().trim().isEmpty()) {
                return java.util.Collections.emptyMap();
            }
            fileUuid = config.getFileUuid();
            entries = entryInventoryService.loadEntries(projectId);
        } catch (Exception e) {
            log.warn("[EntryPatrol] 入口指纹计算跳过（清单/配置不可得，本轮全量）projectId={} reason={}",
                    projectId, e.getMessage());
            return java.util.Collections.emptyMap();
        }
        try (com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession session =
                     com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession.open(uploadFilePath, fileUuid,
                             new com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser())) {
            return PatrolSkipAudited.fingerprintAll(session, entries);
        } catch (Exception e) {
            log.warn("[EntryPatrol] 入口指纹计算跳过（制品不可读，本轮全量）projectId={} reason={}",
                    projectId, e.getMessage());
            return java.util.Collections.emptyMap();
        }
    }

    /** 增量计划（TODO-229 / W5）：相对上一批次可跳过的入口，及是否整批沿用。 */
    private static final class IncrementalPlan {
        private final Long previousJobId;
        private final java.util.Set<String> skip;
        private final int currentEntryCount;

        IncrementalPlan(Long previousJobId, java.util.Set<String> skip, int currentEntryCount) {
            this.previousJobId = previousJobId;
            this.skip = skip;
            this.currentEntryCount = currentEntryCount;
        }

        /** 当前入口全部在跳过集里（制品未变且全部已终态）——不新建作业，沿用上一批次。 */
        boolean reusesWholePreviousBatch() {
            return previousJobId != null && currentEntryCount > 0 && skip.size() >= currentEntryCount;
        }
    }

    /**
     * 相对上一批次可跳过的入口（TODO-229 / W5）：上一批次是最近一个已结束且记录了指纹的作业，
     * 其已终态（确认 / 否决）且指纹未变的入口。没有这样的上一批次 → 空集。
     */
    private IncrementalPlan skipAuditedFromPrevious(Long projectId, Map<String, String> current) {
        try {
            List<EntryPatrolJob> recent = jobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(projectId);
            if (recent == null) {
                return new IncrementalPlan(null, java.util.Collections.<String>emptySet(), 0);
            }
            for (EntryPatrolJob previous : recent) {
                if (previous == null || previous.getId() == null || previous.getStatus() == null) {
                    continue;
                }
                boolean finished = previous.getStatus() == EntryPatrolJob.JobStatus.success
                        || previous.getStatus() == EntryPatrolJob.JobStatus.partial
                        || previous.getStatus() == EntryPatrolJob.JobStatus.paused;
                Map<String, String> recorded = PatrolSkipAudited.toFingerprints(
                        parseOptionsJson(previous).get("entryFingerprints"));
                if (!finished || recorded.isEmpty()) {
                    continue;
                }
                java.util.Set<String> terminal = new java.util.HashSet<String>();
                // 已终态的入口按身份键记（逻辑键 + 文件路径）：同名不同文件的入口各算各的
                for (EntryPatrolResult row : resultRepository.findLatestRowsByJobId(previous.getId())) {
                    if (row != null && row.getLogicalId() != null
                            && ("confirmed".equals(row.getVerdict()) || "rejected".equals(row.getVerdict()))) {
                        terminal.add(PatrolEntryKey.of(row));
                    }
                }
                java.util.Set<String> skip = PatrolSkipAudited.decide(recorded, current, terminal);
                if (!skip.isEmpty()) {
                    log.info("[EntryPatrol] 增量巡检：沿用上一批次 #{} 已终态且未变的入口 {} 个 projectId={}",
                            previous.getId(), skip.size(), projectId);
                }
                return new IncrementalPlan(previous.getId(), skip, current.size());
            }
        } catch (Exception e) {
            log.warn("[EntryPatrol] 增量跳过集计算失败（本轮全量）projectId={} reason={}", projectId, e.getMessage());
        }
        return new IncrementalPlan(null, java.util.Collections.<String>emptySet(), 0);
    }

    /**
     * 作业的跳过集（optionsJson.skipLogicalIds；键名沿用，内容是入口身份键 {@link PatrolEntryKey}——逻辑键 + 文件路径）；
     * 未记录返回 null。
     */
    private static java.util.Set<String> skipLogicalIdsOf(EntryPatrolJob persisted) {
        if (persisted == null) {
            return null;
        }
        com.alibaba.fastjson2.JSONArray skip = parseOptionsJson(persisted).getJSONArray("skipLogicalIds");
        if (skip == null) {
            return null;
        }
        java.util.Set<String> out = new java.util.HashSet<String>();
        for (int i = 0; i < skip.size(); i++) {
            Object logicalId = skip.get(i);
            if (logicalId != null) {
                out.add(String.valueOf(logicalId));
            }
        }
        return out;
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
                // 跳过集（optionsJson.skipLogicalIds）：续跑作业=原批次已有终态结论的入口
                // （TODO-228 / W4-2）；增量作业=上一批次已终态且指纹未变的入口（TODO-229 / W5）；
                // 里面记的是入口身份键（PatrolEntryKey：逻辑键 + 文件路径），PatrolCoverage#select 按同一身份键比对
                .skipLogicalIds(skipLogicalIdsOf(persisted) != null
                        ? skipLogicalIdsOf(persisted) : java.util.Collections.<String>emptySet())
                .build();

        // 操作人在提交线程解析（批次执行线程里没有安全上下文），供批末事件与蒸馏留痕
        final String jobOperator = com.codeaudit.code_audit_backend.utils.LogUtils.resolveUsername();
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
                        // TODO-228 / W4-2：批次因配额耗尽暂停且供应商给出重置时刻 → 登记到点自动续跑
                        scheduleAutoResume(jobId);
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
                    // 工作流 D：批末知识蒸馏（巡检产出最结构化——鉴权层级/属主校验形态）。
                    // 与合并、深审解耦，V2 模式同样触发；只认成功收尾的批次。
                    // 异步静默——同步跑会焊死执行器线程；是否重复由语料签名去重把关
                    triggerKnowledgeDistill(jobId, projectId, jobOperator);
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
     * 批次成功收尾（success / partial）后派发知识蒸馏；失败、取消、暂停的批次行不是终态结论，不触发。
     * 蒸馏是加速器不是依赖：未装配、总开关关闭或派发异常都不影响批次。
     */
    private void triggerKnowledgeDistill(Long jobId, Long projectId, String operator) {
        if (projectKnowledgeDistillService == null) {
            return;
        }
        try {
            EntryPatrolJob.JobStatus status = jobRepository.findById(jobId)
                    .map(EntryPatrolJob::getStatus).orElse(null);
            if (status != EntryPatrolJob.JobStatus.success && status != EntryPatrolJob.JobStatus.partial) {
                return;
            }
            projectKnowledgeDistillService.triggerAsync(projectId, operator);
        } catch (Exception distillEx) {
            log.warn("[EntryPatrol] 批次后知识蒸馏派发失败（不阻断）projectId={} reason={}",
                    projectId, distillEx.getMessage());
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
        // TODO-228 / W4-2：重启后把"暂停且到点可续跑"的批次重新登记自动续跑
        int resumeArmed = 0;
        try {
            resumeArmed = rearmAutoResume();
        } catch (Exception e) {
            log.warn("[EntryPatrol] 暂停批次的自动续跑登记失败（不影响恢复结果）: {}", e.getMessage());
        }
        Map<String, Integer> out = new LinkedHashMap<String, Integer>();
        out.put("failed", failed);
        out.put("cancelled", cancelled);
        out.put("resubmitted", resubmitted);
        out.put("resumeArmed", resumeArmed);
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
            // 列表带最后更新时间：终态即结束时刻，算用时不必再取一次详情
            m.put("updatedAt", job.getUpdatedAt());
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
        List<EntryPatrolResult> rows = latestRowPerEntry(resultRepository.findByJobIdOrderByIdAsc(jobId));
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
        // 批次取法与原查询一致（最近一个有结果行的批次）；行按物理入口去重，与 getJobResults 同一口径
        Long latestJobId = resultRepository.findLatestJobIdWithResults(projectId);
        List<EntryPatrolResult> rows = latestJobId == null
                ? java.util.Collections.<EntryPatrolResult>emptyList()
                : latestRowPerEntry(resultRepository.findByJobIdOrderByIdAsc(latestJobId));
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
        // PHP 的逻辑键是「类名@方法」，下面的前缀匹配永远对不上：先按「文件 + 方法名」精确找一行
        EntryPatrolResult exact = resultRepository.findLatestByProjectFileAndMethod(
                projectId, file.trim(), method.trim());
        if (exact != null) {
            return resultRow(exact);
        }
        String prefix = file.trim() + "#" + method.trim() + "#";
        EntryPatrolResult row = resultRepository.findLatestByProjectAndPrefix(projectId, prefix);
        return row != null ? resultRow(row) : null;
    }

    /**
     * 展示用去重：同一物理入口只留最新一行（首轮 failed 旧行 + 补跑后的结论行）。物理入口 = 逻辑键 +
     * 文件 + 路由 + HTTP 方法 + 行号——不能只按逻辑键：PHP 入口的逻辑键是「类名@方法名」，不同模块里的
     * 同名类共用一个键（作业 127：admin/controller/Useraddress.php 与 api/controller/Useraddress.php 都是
     * UserAddress@Save），只按逻辑键去重会留下 1 条、藏掉另 1 条。入参顺序不限，输出按行号升序。
     */
    static List<EntryPatrolResult> latestRowPerEntry(List<EntryPatrolResult> rows) {
        List<EntryPatrolResult> out = new java.util.ArrayList<EntryPatrolResult>();
        if (rows == null || rows.isEmpty()) {
            return out;
        }
        List<EntryPatrolResult> ordered = new java.util.ArrayList<EntryPatrolResult>(rows);
        ordered.sort(java.util.Comparator.comparing(EntryPatrolResult::getId));
        java.util.Map<String, EntryPatrolResult> latest = new java.util.HashMap<String, EntryPatrolResult>();
        for (EntryPatrolResult row : ordered) {
            latest.put(entryKey(row), row);
        }
        out.addAll(latest.values());
        // 顶掉旧行的那一行排在旧行原来的位置之后：最后再按行号排一次，输出顺序才稳定
        out.sort(java.util.Comparator.comparing(EntryPatrolResult::getId));
        return out;
    }

    private static String entryKey(EntryPatrolResult row) {
        return String.valueOf(row.getLogicalId()) + '\u0001' + row.getFilePath() + '\u0001' + row.getRoute()
                + '\u0001' + row.getHttpMethod() + '\u0001' + row.getLineNumber();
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
