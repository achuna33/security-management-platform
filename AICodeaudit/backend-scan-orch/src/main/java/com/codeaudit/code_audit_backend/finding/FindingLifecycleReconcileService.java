package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 存量台账巡检与纠正（TODO-235）。修复前有两类缺陷会把仍然存在的漏洞留在「疑似已修复」：
 * 疑似已修复再现时不重开；对历史任务回填时用不可信的快照做缺席推断。
 *
 * <p>只处理有把握的一类——<b>最新正式扫描仍在报出</b>的疑似已修复（resolution=pending_code_fixed）。
 * 缺省预演只出报告；纠正由管理接口显式放弃预演后触发，不在扫描流程里自动运行。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class FindingLifecycleReconcileService {

    public static final String OPERATOR = "lifecycle_reconcile";

    private final ProjectFindingRepository projectFindingRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final FindingFingerprintService fingerprintService;
    private final FindingMergeService findingMergeService;

    @Data
    @Builder
    public static class SuspiciousItem {
        private Long findingId;
        private String kind;
        private String title;
        private String severity;
        private String fingerprint;
        private Long lastAbsentTaskId;
        private int absentCount;
    }

    @Data
    @Builder
    public static class ReconcileReport {
        private boolean dryRun;
        private Long projectId;
        private Long latestTaskId;
        /** 项目里全部疑似已修复条目数（含引擎切换退役的） */
        private int pendingCandidates;
        @Builder.Default
        private List<SuspiciousItem> suspicious = new ArrayList<SuspiciousItem>();
        /** 实际重开的条数（预演恒为 0） */
        private int withdrawn;
        /** 没有可巡检的最新正式扫描时的原因 */
        private String skippedReason;
    }

    public ReconcileReport reconcile(Long projectId, boolean dryRun) {
        AuditTask latest = auditTaskRepository
                .findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                        projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN)
                .orElse(null);
        if (latest == null || latest.getId() == null) {
            return ReconcileReport.builder()
                    .dryRun(dryRun).projectId(projectId).skippedReason("no_formal_scan").build();
        }

        Set<Long> reportedFindingIds = new HashSet<Long>();
        Set<String> reportedFingerprints = new HashSet<String>();
        for (Vulnerability row : vulnerabilityRepository.findByAuditTaskId(latest.getId())) {
            if (row.getFindingId() != null) {
                reportedFindingIds.add(row.getFindingId());
            }
            reportedFingerprints.add(fingerprintService.sastFingerprintV3(projectId, row));
        }
        for (ComponentVulnerability row : componentVulnerabilityRepository.findByAuditTaskId(latest.getId())) {
            if (row.getFindingId() != null) {
                reportedFindingIds.add(row.getFindingId());
            }
            reportedFingerprints.add(fingerprintService.scaFingerprint(projectId, row));
        }

        List<ProjectFinding> suspicious = new ArrayList<ProjectFinding>();
        int pending = 0;
        for (ProjectFinding finding : projectFindingRepository
                .findByProject_IdAndStatus(projectId, FindingStatus.FIXED_CANDIDATE.getValue())) {
            pending++;
            // 引擎切换退役的条目：新引擎重新报出时由扫描流程按再现重开，不在这里处理
            if (!FindingResolutionTypes.PENDING_CODE_FIXED.equals(finding.getResolutionType())) {
                continue;
            }
            if (reportedFindingIds.contains(finding.getId())
                    || reportedFingerprints.contains(finding.getFingerprint())) {
                suspicious.add(finding);
            }
        }

        int withdrawn = 0;
        if (!dryRun && !suspicious.isEmpty()) {
            withdrawn = findingMergeService.withdrawCandidatesStillReported(
                    projectId, suspicious, latest.getId(), OPERATOR);
        }

        List<SuspiciousItem> items = new ArrayList<SuspiciousItem>();
        for (ProjectFinding finding : suspicious) {
            items.add(SuspiciousItem.builder()
                    .findingId(finding.getId())
                    .kind(finding.getKind())
                    .title(finding.getTitle())
                    .severity(finding.getSeverity())
                    .fingerprint(finding.getFingerprint())
                    .lastAbsentTaskId(finding.getLastAbsentTaskId())
                    .absentCount(finding.getAbsentCount())
                    .build());
        }
        log.info("Finding lifecycle reconcile projectId={} latestTaskId={} dryRun={} pending={} suspicious={} withdrawn={}",
                projectId, latest.getId(), dryRun, pending, suspicious.size(), withdrawn);
        return ReconcileReport.builder()
                .dryRun(dryRun)
                .projectId(projectId)
                .latestTaskId(latest.getId())
                .pendingCandidates(pending)
                .suspicious(items)
                .withdrawn(withdrawn)
                .build();
    }
}
