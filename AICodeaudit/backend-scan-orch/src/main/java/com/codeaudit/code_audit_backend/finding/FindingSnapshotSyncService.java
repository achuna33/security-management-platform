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
        // 双口径（TODO-114）：SAST 行同步到最新正式扫描任务，SCA 行同步到组件口径最新任务
        // （含对话快照）——快照任务 endTime 更新时不得让 SAST 行同步落空
        AuditTask latestScan = latestScanTask(projectId);
        AuditTask latestAny = latestSuccessTask(projectId);
        if (latestScan != null) {
            List<Vulnerability> sastRows = vulnerabilityRepository.findByAuditTaskId(latestScan.getId());
            for (Vulnerability row : sastRows) {
                if (findingId.equals(row.getFindingId())) {
                    row.setStatus(status);
                    vulnerabilityRepository.save(row);
                }
            }
        }
        if (latestAny != null) {
            List<ComponentVulnerability> scaRows =
                    componentVulnerabilityRepository.findByAuditTaskId(latestAny.getId());
            for (ComponentVulnerability row : scaRows) {
                if (findingId.equals(row.getFindingId())) {
                    row.setStatus(status);
                    componentVulnerabilityRepository.save(row);
                }
            }
        }
    }

    @Transactional
    public void syncFindingSeverityToLatestSnapshots(Long projectId, Long findingId, String severity) {
        if (projectId == null || findingId == null || severity == null) {
            return;
        }
        findingDiffResultCache.invalidateProjectAfterCommit(projectId);
        AuditTask latestScan = latestScanTask(projectId);
        AuditTask latestAny = latestSuccessTask(projectId);
        if (latestScan != null) {
            List<Vulnerability> sastRows = vulnerabilityRepository.findByAuditTaskId(latestScan.getId());
            for (Vulnerability row : sastRows) {
                if (findingId.equals(row.getFindingId())) {
                    row.setSeverity(severity);
                    vulnerabilityRepository.save(row);
                }
            }
        }
        if (latestAny != null) {
            List<ComponentVulnerability> scaRows =
                    componentVulnerabilityRepository.findByAuditTaskId(latestAny.getId());
            for (ComponentVulnerability row : scaRows) {
                if (findingId.equals(row.getFindingId())) {
                    row.setSeverity(severity);
                    componentVulnerabilityRepository.save(row);
                }
            }
        }
    }

    private AuditTask latestScanTask(Long projectId) {
        return auditTaskRepository
                .findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                        projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN)
                .orElse(null);
    }

    private AuditTask latestSuccessTask(Long projectId) {
        return auditTaskRepository
                .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(projectId, AuditTask.TaskStatus.success)
                .orElse(null);
    }
}
