package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@RequiredArgsConstructor
public class FindingSnapshotSyncService {

    private final AuditTaskRepository auditTaskRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final FindingDiffResultCache findingDiffResultCache;

    @Transactional
    public void syncFindingStatusToLatestSnapshots(Long projectId, Long findingId, String status) {
        if (projectId == null || findingId == null || status == null) {
            return;
        }
        findingDiffResultCache.invalidateProjectAfterCommit(projectId);
        AuditTask latest = auditTaskRepository
                .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(projectId, AuditTask.TaskStatus.success)
                .orElse(null);
        if (latest == null) {
            return;
        }
        List<Vulnerability> sastRows = vulnerabilityRepository.findByAuditTaskId(latest.getId());
        for (Vulnerability row : sastRows) {
            if (findingId.equals(row.getFindingId())) {
                row.setStatus(status);
                vulnerabilityRepository.save(row);
            }
        }
        List<ComponentVulnerability> scaRows = componentVulnerabilityRepository.findByAuditTaskId(latest.getId());
        for (ComponentVulnerability row : scaRows) {
            if (findingId.equals(row.getFindingId())) {
                row.setStatus(status);
                componentVulnerabilityRepository.save(row);
            }
        }
    }

    @Transactional
    public void syncFindingSeverityToLatestSnapshots(Long projectId, Long findingId, String severity) {
        if (projectId == null || findingId == null || severity == null) {
            return;
        }
        findingDiffResultCache.invalidateProjectAfterCommit(projectId);
        AuditTask latest = auditTaskRepository
                .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(projectId, AuditTask.TaskStatus.success)
                .orElse(null);
        if (latest == null) {
            return;
        }
        List<Vulnerability> sastRows = vulnerabilityRepository.findByAuditTaskId(latest.getId());
        for (Vulnerability row : sastRows) {
            if (findingId.equals(row.getFindingId())) {
                row.setSeverity(severity);
                vulnerabilityRepository.save(row);
            }
        }
        List<ComponentVulnerability> scaRows = componentVulnerabilityRepository.findByAuditTaskId(latest.getId());
        for (ComponentVulnerability row : scaRows) {
            if (findingId.equals(row.getFindingId())) {
                row.setSeverity(severity);
                componentVulnerabilityRepository.save(row);
            }
        }
    }
}
