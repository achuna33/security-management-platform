package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;

/**
 * 服务启动时将遗留的 pending/running 任务标记为 failed，避免脏状态。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ScanTaskRecoveryRunner implements ApplicationRunner {

    private static final String RECOVERY_MESSAGE = "服务重启，任务已终止，请重新触发扫描";

    private final AuditTaskRepository auditTaskRepository;

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        List<AuditTask.TaskStatus> active = Arrays.asList(
                AuditTask.TaskStatus.pending,
                AuditTask.TaskStatus.running
        );
        List<AuditTask> staleTasks = auditTaskRepository.findByStatusIn(active);
        if (staleTasks.isEmpty()) {
            return;
        }
        for (AuditTask task : staleTasks) {
            task.setStatus(AuditTask.TaskStatus.failed);
            task.setEndTime(LocalDateTime.now());
            task.setProgressStage(ScanStage.FAILED.name());
            task.setErrorMessage(RECOVERY_MESSAGE);
            task.setResultSummary("{\"error\":\"" + RECOVERY_MESSAGE + "\"}");
        }
        auditTaskRepository.saveAll(staleTasks);
        log.warn("Scan task recovery: marked {} stale pending/running tasks as failed", staleTasks.size());
    }
}
