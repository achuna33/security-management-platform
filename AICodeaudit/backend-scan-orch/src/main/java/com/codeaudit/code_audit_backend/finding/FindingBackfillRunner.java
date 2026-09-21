package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskIdProjection;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
@Order(100)
@RequiredArgsConstructor
@Slf4j
public class FindingBackfillRunner implements ApplicationRunner {

    private final FindingRegistryProperties properties;
    private final FindingBackfillService findingBackfillService;
    private final AuditTaskRepository auditTaskRepository;

    @Override
    public void run(ApplicationArguments args) {
        if (!properties.isRegistryEnabled() || !properties.isBackfillOnStartup()) {
            return;
        }
        log.info("Starting project findings backfill...");
        List<AuditTaskIdProjection> tasks = auditTaskRepository.findIdsByStatusIn(
                java.util.Collections.singletonList(AuditTask.TaskStatus.success));
        int count = 0;
        for (AuditTaskIdProjection task : tasks) {
            if (task.getProjectId() == null) {
                continue;
            }
            try {
                findingBackfillService.backfillProject(task.getProjectId(), task.getId());
                count++;
            } catch (Exception ex) {
                log.warn("Backfill failed projectId={} taskId={}: {}",
                        task.getProjectId(), task.getId(), ex.getMessage());
            }
        }
        log.info("Project findings backfill completed for {} tasks", count);
    }
}
