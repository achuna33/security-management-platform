package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;

/**
 * 启动恢复：清理后端重启遗留的孤儿批次。
 *
 * <p>批次执行队列（AiAuditBatchJobService.jobExecutor 及其 LinkedBlockingQueue）仅存内存，
 * 后端重启后遗留的 pending/running 批次永远不会被推进——前端弹窗会一直显示「排队中/执行中」，
 * 且「取消批次」依赖内存中的 reporter 翻转状态，对这类孤儿同样无效（只能改 cancel_requested 标志）。
 *
 * <p>启动时机是干净边界：本进程尚未派发任何批次，凡 createdAt 早于本次启动时刻的
 * pending/running 批次必为重启遗留。bootTime 在 bean 构造时取样（早于 Web 容器对外提供服务），
 * 避免把启动窗口内新建的批次误判为孤儿。
 *
 * <p>W3/TODO-168（旗标 {@code ai.audit.batch-resume-on-startup}，默认 false=现状）：
 * 开启时孤儿批次不再一律标 failed——未被用户取消的批次以 {@code skipAudited=true}
 * 自动重新入队（已落库结论的目标跳过，只补审未处置部分），原批次标记 failed 并记录
 * 续跑去向（resumedToJobId）。用户已请求取消（cancel_requested）的批次不自动续跑。
 */
@Component
@Order(2)
@RequiredArgsConstructor
@Slf4j
public class AiAuditBatchJobStartupRecovery implements ApplicationRunner {

    static final String INTERRUPTED_MESSAGE =
            "后端重启导致批次中断：执行队列仅存内存、重启后不可恢复，请重新发起批量审计";

    static final String RESUMED_MESSAGE =
            "后端重启导致批次中断：已自动转续跑批次（skipAudited=true，仅补审未处置目标）";

    private final LocalDateTime bootTime = LocalDateTime.now();

    private final AiAuditBatchJobRepository jobRepository;
    private final AiAuditLogService aiAuditLogService;

    /** W3/TODO-168：续跑开关（默认 false=现状：孤儿一律标 failed）。 */
    @Value("${ai.audit.batch-resume-on-startup:false}")
    private boolean batchResumeOnStartup;

    /** 续跑需引用批次服务创建新 job；required=false 保持既有测试构造零改动。 */
    @Autowired(required = false)
    private AiAuditBatchJobService batchJobService;

    @Override
    public void run(ApplicationArguments args) {
        List<AiAuditBatchJob> orphans = jobRepository.findByStatusInAndCreatedAtBefore(
                Arrays.asList(AiAuditBatchJob.JobStatus.pending, AiAuditBatchJob.JobStatus.running),
                bootTime);
        int resumed = 0;
        for (AiAuditBatchJob job : orphans) {
            String originalStatus = job.getStatus() != null ? job.getStatus().name() : null;
            Long resumedToJobId = batchResumeOnStartup && batchJobService != null
                    && !Boolean.TRUE.equals(job.getCancelRequested())
                    ? tryResume(job)
                    : null;
            job.setStatus(AiAuditBatchJob.JobStatus.failed);
            job.setErrorMessage(resumedToJobId != null ? RESUMED_MESSAGE : INTERRUPTED_MESSAGE);
            jobRepository.save(job);
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.BATCH_JOB_INTERRUPTED, AiAuditLogEventType.STATUS_FAILED)
                    .operator(LogUtils.resolveUsername())
                    .projectId(job.getProjectId())
                    .jobId(job.getId())
                    .scene("defect_audit")
                    .detail("originalStatus", originalStatus)
                    .detail("resumedToJobId", resumedToJobId));
            if (resumedToJobId != null) {
                resumed++;
            }
        }
        if (!orphans.isEmpty()) {
            log.warn("启动恢复：{} 个重启遗留的未完成批次处理完毕（创建于 {} 之前；自动续跑 {} 个）",
                    orphans.size(), bootTime, resumed);
        }
    }

    /** 以原批次参数转续跑（skipAudited 强制 true：已落库结论不重审）；失败回落标 failed。 */
    private Long tryResume(AiAuditBatchJob job) {
        try {
            boolean force = false;
            int concurrency = 0;
            if (job.getOptionsJson() != null && !job.getOptionsJson().trim().isEmpty()) {
                JSONObject opts = JSONObject.parseObject(job.getOptionsJson());
                force = opts != null && Boolean.TRUE.equals(opts.getBoolean("force"));
                Integer c = opts != null ? opts.getInteger("concurrency") : null;
                concurrency = c != null ? c : 0;
            }
            AiAuditBatchJobService.BatchJobStartResult started =
                    batchJobService.createAndStart(job.getProjectId(), true, force, concurrency);
            log.info("启动恢复：孤儿批次 {} 已转续跑批次 {}（skipAudited=true）", job.getId(), started.getJobId());
            return started.getJobId();
        } catch (Exception e) {
            log.warn("启动恢复：批次 {} 自动续跑失败，回落标 failed：{}", job.getId(), e.getMessage());
            return null;
        }
    }
}
