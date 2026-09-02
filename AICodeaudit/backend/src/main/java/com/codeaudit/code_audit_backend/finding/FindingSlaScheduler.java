package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class FindingSlaScheduler {

    private final FindingRegistryProperties properties;
    private final ProjectFindingRepository projectFindingRepository;
    private final FindingEventPublisher findingEventPublisher;

    @Scheduled(cron = "${finding.sla-scan-cron:0 0 8 * * ?}")
    public void scanOverdueFindings() {
        if (!properties.isRegistryEnabled()) {
            return;
        }
        List<String> activeStatuses = Arrays.asList(
                FindingStatus.OPEN.getValue(),
                FindingStatus.CONFIRMED.getValue());
        List<ProjectFinding> overdue = projectFindingRepository.findOverdue(activeStatuses);
        Set<Long> notified = new HashSet<Long>();
        for (ProjectFinding finding : overdue) {
            if (finding.getId() == null || notified.contains(finding.getId())) {
                continue;
            }
            try {
                findingEventPublisher.slaOverdue(finding);
                notified.add(finding.getId());
            } catch (Exception ex) {
                log.warn("SLA overdue notify failed findingId={}: {}", finding.getId(), ex.getMessage());
            }
        }
        if (!overdue.isEmpty()) {
            log.info("SLA scan completed overdueCount={}", overdue.size());
        }
    }
}
