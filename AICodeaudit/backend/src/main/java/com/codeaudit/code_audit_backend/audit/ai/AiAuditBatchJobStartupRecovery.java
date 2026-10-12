package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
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
 * pending/running 批次必为重启遗留，统一标记为 failed 并在错误信息中提示重新发起。
 * bootTime 在 bean 构造时取样（早于 Web 容器对外提供服务），避免把启动窗口内新建的批次误判为孤儿。
 */
@Component
@Order(2)
@RequiredArgsConstructor
@Slf4j
public class AiAuditBatchJobStartupRecovery implements ApplicationRunner {

    static final String INTERRUPTED_MESSAGE =
            "后端重启导致批次中断：执行队列仅存内存、重启后不可恢复，请重新发起批量审计";

    private final LocalDateTime bootTime = LocalDateTime.now();

    private final AiAuditBatchJobRepository jobRepository;
    private final AiAuditLogService aiAuditLogService;

    @Override
    public void run(ApplicationArguments args) {
        List<AiAuditBatchJob> orphans = jobRepository.findByStatusInAndCreatedAtBefore(
                Arrays.asList(AiAuditBatchJob.JobStatus.pending, AiAuditBatchJob.JobStatus.running),
                bootTime);
        for (AiAuditBatchJob job : orphans) {
            String originalStatus = job.getStatus() != null ? job.getStatus().name() : null;
            job.setStatus(AiAuditBatchJob.JobStatus.failed);
            job.setErrorMessage(INTERRUPTED_MESSAGE);
            jobRepository.save(job);
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.BATCH_JOB_INTERRUPTED, AiAuditLogEventType.STATUS_FAILED)
                    .operator(LogUtils.resolveUsername())
                    .projectId(job.getProjectId())
                    .jobId(job.getId())
                    .scene("defect_audit")
                    .detail("originalStatus", originalStatus));
        }
        if (!orphans.isEmpty()) {
            log.warn("启动恢复：{} 个重启遗留的未完成批次已标记为 failed（创建于 {} 之前的 pending/running）",
                    orphans.size(), bootTime);
        }
    }
}
