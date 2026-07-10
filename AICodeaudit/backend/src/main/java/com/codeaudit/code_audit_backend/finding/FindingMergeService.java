package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncStatus;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class FindingMergeService {

    private final FindingRegistryProperties properties;
    private final FindingFingerprintService fingerprintService;
    private final ProjectFindingRepository projectFindingRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final ProjectService projectService;
    private final AuditTaskRepository auditTaskRepository;
    private final FindingEventPublisher findingEventPublisher;
    private final FindingActivityService findingActivityService;
    private final FindingSnapshotSyncService findingSnapshotSyncService;
    private final VulnNumberAssignService vulnNumberAssignService;

    @Transactional
    public FindingMergeResult mergeTask(Long projectId, Long auditTaskId) {
        if (!properties.isRegistryEnabled() || !properties.isMergeOnPersist()) {
            return FindingMergeResult.builder().build();
        }

        Project project = projectService.getProjectEntityById(projectId);
        LocalDateTime now = LocalDateTime.now();
        int created = 0;
        int linked = 0;
        int regressed = 0;
        Set<Long> seenFindingIds = new HashSet<Long>();

        List<Vulnerability> sastRows = vulnerabilityRepository.findByAuditTaskId(auditTaskId);
        for (Vulnerability row : sastRows) {
            String fp = fingerprintService.sastFingerprint(projectId, row);
            MergeOutcome outcome = mergeRow(project, "sast", fp, row.getSeverity(), row.getName(),
                    auditTaskId, now, row.getStatus());
            if (outcome.created) {
                created++;
            } else {
                linked++;
            }
            if (outcome.regressed) {
                regressed++;
            }
            row.setFindingId(outcome.finding.getId());
            row.setStatus(outcome.finding.getStatus());
            row.setDiffStatus(outcome.diffStatus);
            vulnerabilityRepository.save(row);
            seenFindingIds.add(outcome.finding.getId());
        }

        List<ComponentVulnerability> scaRows = componentVulnerabilityRepository.findByAuditTaskId(auditTaskId);
        for (ComponentVulnerability row : scaRows) {
            String fp = fingerprintService.scaFingerprint(projectId, row);
            String title = FindingScaTitleHelper.buildTitle(row);
            MergeOutcome outcome = mergeRow(project, "sca", fp, row.getSeverity(), title,
                    auditTaskId, now, row.getStatus());
            if (outcome.created) {
                created++;
            } else {
                linked++;
            }
            if (outcome.regressed) {
                regressed++;
            }
            row.setFindingId(outcome.finding.getId());
            row.setStatus(outcome.finding.getStatus());
            row.setDiffStatus(outcome.diffStatus);
            componentVulnerabilityRepository.save(row);
            seenFindingIds.add(outcome.finding.getId());
        }

        if (properties.isAutoCloseEnabled()) {
            autoCloseAbsentFindings(projectId, auditTaskId, seenFindingIds, now);
        }

        log.info("Finding merge completed projectId={} taskId={} created={} linked={} regressed={} sast={} sca={}",
                projectId, auditTaskId, created, linked, regressed, sastRows.size(), scaRows.size());

        return FindingMergeResult.builder()
                .created(created)
                .linked(linked)
                .regressed(regressed)
                .sastCount(sastRows.size())
                .scaCount(scaRows.size())
                .build();
    }

    /**
     * 将项目最新一次成功扫描的快照合并进台账（用于历史数据回填，不触发自动关闭）。
     */
    @Transactional
    public FindingMergeResult mergeProject(Long projectId) {
        if (!properties.isRegistryEnabled() || !properties.isMergeOnPersist()) {
            return FindingMergeResult.builder().build();
        }

        Project project = projectService.getProjectEntityById(projectId);
        Long latestTaskId = auditTaskRepository
                .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(projectId, AuditTask.TaskStatus.success)
                .map(AuditTask::getId)
                .orElse(null);
        if (latestTaskId == null) {
            return FindingMergeResult.builder().build();
        }
        LocalDateTime now = LocalDateTime.now();
        int created = 0;
        int linked = 0;
        int regressed = 0;

        List<Vulnerability> sastRows = vulnerabilityRepository.findByAuditTaskId(latestTaskId);
        int sastMerged = 0;
        for (Vulnerability row : sastRows) {
            if (row == null || "SCA".equalsIgnoreCase(row.getType())) {
                continue;
            }
            String fp = fingerprintService.sastFingerprint(projectId, row);
            MergeOutcome outcome = mergeRow(project, "sast", fp, row.getSeverity(), row.getName(),
                    latestTaskId, now, row.getStatus());
            if (outcome.created) {
                created++;
            } else {
                linked++;
            }
            if (outcome.regressed) {
                regressed++;
            }
            row.setFindingId(outcome.finding.getId());
            row.setStatus(outcome.finding.getStatus());
            if (!StringUtils.hasText(row.getDiffStatus())) {
                row.setDiffStatus(outcome.diffStatus);
            }
            vulnerabilityRepository.save(row);
            sastMerged++;
        }

        List<ComponentVulnerability> scaRows = componentVulnerabilityRepository.findByAuditTaskId(latestTaskId);
        for (ComponentVulnerability row : scaRows) {
            String fp = fingerprintService.scaFingerprint(projectId, row);
            String title = FindingScaTitleHelper.buildTitle(row);
            MergeOutcome outcome = mergeRow(project, "sca", fp, row.getSeverity(), title,
                    latestTaskId, now, row.getStatus());
            if (outcome.created) {
                created++;
            } else {
                linked++;
            }
            if (outcome.regressed) {
                regressed++;
            }
            row.setFindingId(outcome.finding.getId());
            row.setStatus(outcome.finding.getStatus());
            if (!StringUtils.hasText(row.getDiffStatus())) {
                row.setDiffStatus(outcome.diffStatus);
            }
            componentVulnerabilityRepository.save(row);
        }

        log.info("Finding project merge completed projectId={} created={} linked={} regressed={} sast={} sca={}",
                projectId, created, linked, regressed, sastMerged, scaRows.size());

        return FindingMergeResult.builder()
                .created(created)
                .linked(linked)
                .regressed(regressed)
                .sastCount(sastMerged)
                .scaCount(scaRows.size())
                .build();
    }

    private MergeOutcome mergeRow(Project project,
                                  String kind,
                                  String fingerprint,
                                  String severity,
                                  String title,
                                  Long auditTaskId,
                                  LocalDateTime now,
                                  String snapshotStatus) {
        ProjectFinding finding = projectFindingRepository
                .findByProject_IdAndFingerprint(project.getId(), fingerprint)
                .orElse(null);
        boolean created = finding == null;
        boolean regressed = false;
        String diffStatus = created ? "added" : "unchanged";

        if (created) {
            finding = new ProjectFinding();
            finding.setProject(project);
            finding.setKind(kind);
            finding.setFingerprint(fingerprint);
            finding.setStatus(FindingStatus.OPEN.getValue());
            finding.setSeverity(severity);
            finding.setTitle(title);
            finding.setFirstSeenTaskId(auditTaskId);
            finding.setFirstSeenAt(now);
            finding.setOccurrenceCount(1);
            finding.setCreatedAt(now);
            finding.setUpdatedAt(now);
        } else {
            finding.setOccurrenceCount(finding.getOccurrenceCount() + 1);
            finding.setUpdatedAt(now);
            if (!StringUtils.hasText(finding.getSeverity()) && StringUtils.hasText(severity)) {
                finding.setSeverity(severity);
            }
            if (!StringUtils.hasText(finding.getTitle()) && StringUtils.hasText(title)) {
                finding.setTitle(title);
            } else if ("sca".equals(kind) && StringUtils.hasText(title)) {
                finding.setTitle(title);
            }
            if (FindingStatus.isClosedStatus(finding.getStatus())) {
                String previousStatus = finding.getStatus();
                regressed = handleRegression(finding, auditTaskId, now);
                if (regressed) {
                    diffStatus = "regressed";
                    findingEventPublisher.regressed(finding, auditTaskId, previousStatus);
                    findingActivityService.log(finding, "scan_merge",
                            singleFieldMap("status", previousStatus),
                            findingActivityService.snapshotFinding(finding),
                            "scan_merge", auditTaskId);
                } else if (FindingStatus.FALSE_POSITIVE.getValue().equals(previousStatus)) {
                    diffStatus = "regressed";
                }
            }
        }

        finding.setLastSeenTaskId(auditTaskId);
        finding.setLastSeenAt(now);
        markVulnOpsSyncPending(finding);
        ProjectFinding saved = projectFindingRepository.save(finding);
        saved = vulnNumberAssignService.ensureAssigned(saved);
        return new MergeOutcome(saved, created, regressed, diffStatus);
    }

    private void markVulnOpsSyncPending(ProjectFinding finding) {
        finding.setVulnOpsSyncStatus(VulnOpsFindingSyncStatus.PENDING);
        finding.setVulnOpsLastSyncError(null);
    }

    private boolean handleRegression(ProjectFinding finding, Long auditTaskId, LocalDateTime now) {
        String status = finding.getStatus();
        if (FindingStatus.FIXED.getValue().equals(status)) {
            if (properties.isRegressionReopenOnFixed()) {
                finding.setStatus(FindingStatus.OPEN.getValue());
                finding.setResolutionType(null);
                finding.setRegressionCount(finding.getRegressionCount() + 1);
                finding.setLastStatusChangedAt(now);
                finding.setLastStatusChangedBy("scan_merge");
                return true;
            }
            return false;
        }
        if (FindingStatus.FALSE_POSITIVE.getValue().equals(status)) {
            if (properties.isRegressionReopenFalsePositive()) {
                finding.setStatus(FindingStatus.OPEN.getValue());
                finding.setRegressionCount(finding.getRegressionCount() + 1);
                finding.setLastStatusChangedAt(now);
                finding.setLastStatusChangedBy("scan_merge");
                return true;
            }
            return true;
        }
        if (FindingStatus.RISK_ACCEPTED.getValue().equals(status)) {
            if (finding.getStatusExpiresAt() != null && finding.getStatusExpiresAt().isBefore(now)) {
                finding.setStatus(FindingStatus.OPEN.getValue());
                finding.setRegressionCount(finding.getRegressionCount() + 1);
                finding.setLastStatusChangedAt(now);
                finding.setLastStatusChangedBy("scan_merge");
                return true;
            }
            return false;
        }
        return false;
    }

    private Map<String, Object> singleFieldMap(String key, Object value) {
        Map<String, Object> map = new HashMap<String, Object>();
        map.put(key, value);
        return map;
    }

    private void autoCloseAbsentFindings(Long projectId,
                                         Long auditTaskId,
                                         Set<Long> seenFindingIds,
                                         LocalDateTime now) {
        AuditTask previous = auditTaskRepository
                .findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
                        projectId, AuditTask.TaskStatus.success, auditTaskId)
                .orElse(null);
        if (previous == null) {
            return;
        }
        Set<String> currentFingerprints = new HashSet<String>();
        for (Vulnerability v : vulnerabilityRepository.findByAuditTaskId(auditTaskId)) {
            currentFingerprints.add(fingerprintService.sastFingerprint(projectId, v));
        }
        for (ComponentVulnerability cv : componentVulnerabilityRepository.findByAuditTaskId(auditTaskId)) {
            currentFingerprints.add(fingerprintService.scaFingerprint(projectId, cv));
        }

        List<ProjectFinding> findings = projectFindingRepository.findByProject_Id(projectId);
        for (ProjectFinding finding : findings) {
            if (seenFindingIds.contains(finding.getId())) {
                continue;
            }
            String status = finding.getStatus();
            if (!FindingStatus.OPEN.getValue().equals(status)
                    && !FindingStatus.CONFIRMED.getValue().equals(status)) {
                continue;
            }
            if (currentFingerprints.contains(finding.getFingerprint())) {
                continue;
            }
            String oldStatus = finding.getStatus();
            finding.setStatus(FindingStatus.FIXED.getValue());
            if (properties.isAutoCloseReviewRequired()) {
                finding.setResolutionType(FindingResolutionTypes.PENDING_CODE_FIXED);
            } else {
                finding.setResolutionType(FindingResolutionTypes.CODE_FIXED);
            }
            finding.setLastStatusChangedAt(now);
            finding.setLastStatusChangedBy("scan_merge");
            finding.setUpdatedAt(now);
            projectFindingRepository.save(finding);
            findingActivityService.log(finding, "auto_close",
                    singleFieldMap("status", oldStatus),
                    findingActivityService.snapshotFinding(finding),
                    "scan_merge", auditTaskId);
            findingSnapshotSyncService.syncFindingStatusToLatestSnapshots(
                    projectId, finding.getId(), finding.getStatus());
        }
    }

    private static class MergeOutcome {
        private final ProjectFinding finding;
        private final boolean created;
        private final boolean regressed;
        private final String diffStatus;

        private MergeOutcome(ProjectFinding finding, boolean created, boolean regressed, String diffStatus) {
            this.finding = finding;
            this.created = created;
            this.regressed = regressed;
            this.diffStatus = diffStatus;
        }
    }
}
