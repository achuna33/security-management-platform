package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
@Order(110)
@RequiredArgsConstructor
@Slf4j
public class SbomBackfillRunner implements ApplicationRunner {

    private final SbomProperties properties;
    private final SbomBuildService sbomBuildService;
    private final ProjectComponentRepository projectComponentRepository;

    @Override
    public void run(ApplicationArguments args) {
        if (!properties.isEnabled() || !properties.isBackfillOnStartup()) {
            return;
        }
        List<Long> taskIds = projectComponentRepository.findLatestSuccessfulComponentTaskIds(
                AuditTask.TaskStatus.success);
        int published = 0;
        for (Long taskId : taskIds) {
            try {
                if (sbomBuildService.publishTask(taskId) != null) {
                    published++;
                }
            } catch (Exception ex) {
                log.warn("SBOM backfill failed taskId={}: {}", taskId, ex.getMessage());
            }
        }
        log.info("SBOM backfill completed tasks={} published={}", taskIds.size(), published);
    }
}
