package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.AddFindingCommentRequest;
import com.codeaudit.code_audit_backend.dto.AssignFindingRequest;
import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingResult;
import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.dto.FindingCommentDTO;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.dto.UpdateFindingSeverityRequest;
import com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncStatus;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.FindingComment;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.FindingCommentRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class FindingTriageService {

    private final FindingRegistryProperties properties;
    private final FindingFingerprintService fingerprintService;
    private final ProjectFindingRepository projectFindingRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final FindingCommentRepository findingCommentRepository;
    private final ProjectService projectService;
    private final FindingActivityService findingActivityService;
    private final FindingSnapshotSyncService findingSnapshotSyncService;
    private final FindingEventPublisher findingEventPublisher;
    private final FindingQueryService findingQueryService;
    private final FindingDiffResultCache findingDiffResultCache;
    private final VulnNumberAssignService vulnNumberAssignService;
    private final ObjectProvider<VulnOpsFindingSyncService> vulnOpsFindingSyncServiceProvider;
    private final FindingConfirmedDualPublisher findingConfirmedDualPublisher;

    @Transactional
    public VulnerabilityDTO updateSastStatus(Long vulnerabilityId, String status, String operator) {
        Vulnerability vulnerability = vulnerabilityRepository.findById(vulnerabilityId)
                .orElseThrow(() -> new FindingTriageException(404, "漏洞不存在: " + vulnerabilityId));
        String normalized = FindingStatus.normalize(status);
        if (!properties.isRegistryEnabled()) {
            vulnerability.setStatus(normalized);
            VulnerabilityDTO dto = toDto(vulnerabilityRepository.save(vulnerability));
            invalidateDiffCache(vulnerability.getProject());
            return dto;
        }

        ProjectFinding finding = resolveOrCreateSastFinding(vulnerability, normalized, operator);
        vulnerability.setFindingId(finding.getId());
        vulnerability.setStatus(finding.getStatus());
        VulnerabilityDTO dto = toDto(vulnerabilityRepository.save(vulnerability));
        scheduleVulnOpsSyncAfterCommit(finding.getId(), true);
        return dto;
    }

    @Transactional
    public Map<String, Object> updateScaStatus(Long projectId, Long componentVulnId, String status, String operator) {
        ComponentVulnerability row = componentVulnerabilityRepository.findById(componentVulnId)
                .orElseThrow(() -> new FindingTriageException(404, "组件漏洞不存在: " + componentVulnId));
        if (row.getProject() == null || !projectId.equals(row.getProject().getId())) {
            throw new FindingTriageException(404, "组件漏洞不属于该项目");
        }
        String normalized = FindingStatus.normalize(status);
        if (!properties.isRegistryEnabled()) {
            row.setStatus(normalized);
            componentVulnerabilityRepository.save(row);
            findingDiffResultCache.invalidateProjectAfterCommit(projectId);
            return toScaResult(row, projectId);
        }

        ProjectFinding finding = resolveOrCreateScaFinding(row, normalized, operator);
        row.setFindingId(finding.getId());
        row.setStatus(finding.getStatus());
        componentVulnerabilityRepository.save(row);
        scheduleVulnOpsSyncAfterCommit(finding.getId(), true);
        return toScaResult(row, projectId);
    }

    @Transactional
    public ProjectFindingDTO updateFindingStatus(Long projectId,
                                                 Long findingId,
                                                 UpdateFindingStatusRequest request,
                                                 String operator) {
        ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
        String normalized = FindingStatus.normalize(request.getStatus());
        applyStatusChange(finding, normalized, operator, request.getRemark(), request.getResolutionType());
        syncSnapshots(finding);
        scheduleVulnOpsSyncAfterCommit(finding.getId(), true);
        return findingQueryService.toDto(finding);
    }

    @Transactional
    public ProjectFindingDTO updateFindingSeverity(Long projectId,
                                                   Long findingId,
                                                   UpdateFindingSeverityRequest request,
                                                   String operator) {
        ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
        String normalized;
        try {
            normalized = FindingSeverity.normalize(request.getSeverity());
        } catch (IllegalArgumentException ex) {
            throw new FindingTriageException(400, ex.getMessage());
        }
        String oldSeverity = finding.getSeverity();
        if (normalized.equals(oldSeverity)) {
            return findingQueryService.toDto(finding);
        }
        Map<String, Object> before = findingActivityService.snapshotFinding(finding);
        finding.setSeverity(normalized);
        finding.setUpdatedAt(LocalDateTime.now());
        markVulnOpsSyncPending(finding);
        projectFindingRepository.save(finding);
        findingActivityService.log(finding, "severity_change", before,
                findingActivityService.snapshotFinding(finding), operator, finding.getLastSeenTaskId());
        if (finding.getProject() != null) {
            findingSnapshotSyncService.syncFindingSeverityToLatestSnapshots(
                    finding.getProject().getId(), finding.getId(), normalized);
        }
        scheduleVulnOpsSyncAfterCommit(finding.getId(), true);
        return findingQueryService.toDto(finding);
    }

    @Transactional
    public ProjectFindingDTO assign(Long projectId, Long findingId, AssignFindingRequest request, String operator) {
        ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
        Map<String, Object> before = findingActivityService.snapshotFinding(finding);
        if (request.getAssigneeUserId() != null) {
            finding.setAssigneeUserId(request.getAssigneeUserId());
        }
        if (request.getDueDate() != null) {
            finding.setDueDate(request.getDueDate());
        }
        if (StringUtils.hasText(request.getRemark())) {
            finding.setRemark(request.getRemark().trim());
        }
        finding.setUpdatedAt(LocalDateTime.now());
        boolean remoteRelevantChanged = StringUtils.hasText(request.getRemark());
        if (remoteRelevantChanged) {
            markVulnOpsSyncPending(finding);
        }
        projectFindingRepository.save(finding);
        findingActivityService.log(finding, "assign", before, findingActivityService.snapshotFinding(finding),
                operator, finding.getLastSeenTaskId());
        findingEventPublisher.assigned(finding, finding.getAssigneeUserId(), operator);
        scheduleVulnOpsSyncAfterCommit(finding.getId(), remoteRelevantChanged);
        return findingQueryService.toDto(finding);
    }

    @Transactional
    public FindingCommentDTO addComment(Long projectId,
                                        Long findingId,
                                        AddFindingCommentRequest request,
                                        String operator,
                                        Long authorUserId) {
        if (!StringUtils.hasText(request.getContent())) {
            throw new FindingTriageException(400, "备注内容不能为空");
        }
        ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
        FindingComment comment = new FindingComment();
        comment.setFinding(finding);
        comment.setAuthorUserId(authorUserId);
        comment.setAuthorUsername(operator != null ? operator : "unknown");
        comment.setContent(request.getContent().trim());
        comment.setCreatedAt(LocalDateTime.now());
        FindingComment saved = findingCommentRepository.save(comment);
        findingActivityService.log(finding, "comment", null,
                singleFieldMap("content", saved.getContent()), operator, finding.getLastSeenTaskId());
        return toCommentDto(saved);
    }

    @Transactional
    public ProjectFindingDTO acceptAiSuggestion(Long projectId, Long findingId, String operator) {
        ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
        if (!StringUtils.hasText(finding.getAiSuggestedStatus())) {
            throw new FindingTriageException(400, "当前无 AI 建议状态");
        }
        String suggested = FindingStatus.normalize(finding.getAiSuggestedStatus());
        applyStatusChange(finding, suggested, operator, "接受 AI 建议", null);
        finding.setAiSuggestedStatus(null);
        finding.setUpdatedAt(LocalDateTime.now());
        projectFindingRepository.save(finding);
        findingActivityService.log(finding, "ai_suggest_accepted",
                null, findingActivityService.snapshotFinding(finding), operator, finding.getLastSeenTaskId());
        syncSnapshots(finding);
        scheduleVulnOpsSyncAfterCommit(finding.getId(), true);
        return findingQueryService.toDto(finding);
    }

    @Transactional
    public BatchUpdateFindingResult batchUpdateStatus(Long projectId,
                                                      BatchUpdateFindingStatusRequest request,
                                                      String operator) {
        if (request.getFindingIds() == null || request.getFindingIds().isEmpty()) {
            throw new FindingTriageException(400, "findingIds 不能为空");
        }
        String normalized = FindingStatus.normalize(request.getStatus());
        int updated = 0;
        int failed = 0;
        for (Long findingId : request.getFindingIds()) {
            try {
                UpdateFindingStatusRequest one = new UpdateFindingStatusRequest();
                one.setStatus(normalized);
                one.setRemark(request.getRemark());
                updateFindingStatus(projectId, findingId, one, operator);
                updated++;
            } catch (Exception ex) {
                failed++;
            }
        }
        BatchUpdateFindingResult result = new BatchUpdateFindingResult();
        result.setUpdated(updated);
        result.setFailed(failed);
        return result;
    }

    @Transactional
    public ProjectFindingDTO confirmAutoClose(Long projectId, Long findingId, String operator) {
        ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
        if (!FindingResolutionTypes.PENDING_CODE_FIXED.equals(finding.getResolutionType())) {
            throw new FindingTriageException(400, "该台账不在自动关闭复核队列中");
        }
        Map<String, Object> before = findingActivityService.snapshotFinding(finding);
        LocalDateTime now = LocalDateTime.now();
        finding.setStatus(FindingStatus.FIXED.getValue());
        finding.setResolutionType(FindingResolutionTypes.CODE_FIXED);
        finding.setVerifiedFixedAt(now);
        finding.setUpdatedAt(now);
        finding.setLastStatusChangedAt(now);
        finding.setLastStatusChangedBy(operator);
        markVulnOpsSyncPending(finding);
        projectFindingRepository.save(finding);
        findingActivityService.log(finding, "auto_close_confirm", before,
                findingActivityService.snapshotFinding(finding), operator, finding.getLastSeenTaskId());
        scheduleVulnOpsSyncAfterCommit(finding.getId(), true);
        return findingQueryService.toDto(finding);
    }

    @Transactional
    public ProjectFindingDTO rejectAutoClose(Long projectId, Long findingId, String operator) {
        ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
        if (!FindingResolutionTypes.PENDING_CODE_FIXED.equals(finding.getResolutionType())) {
            throw new FindingTriageException(400, "该台账不在自动关闭复核队列中");
        }
        applyStatusChange(finding, FindingStatus.OPEN.getValue(), operator, "驳回自动关闭", null);
        finding.setResolutionType(null);
        finding.setFixedCandidateAt(null);
        finding.setLastAbsentTaskId(null);
        finding.setLastAbsentAt(null);
        finding.setAbsentCount(0);
        finding.setUpdatedAt(LocalDateTime.now());
        projectFindingRepository.save(finding);
        syncSnapshots(finding);
        scheduleVulnOpsSyncAfterCommit(finding.getId(), true);
        return findingQueryService.toDto(finding);
    }

    public String resolveEffectiveStatus(Long findingId, String snapshotStatus) {
        if (!properties.isRegistryEnabled() || findingId == null) {
            return snapshotStatus;
        }
        return projectFindingRepository.findById(findingId)
                .map(ProjectFinding::getStatus)
                .orElse(snapshotStatus);
    }

    public ProjectFindingDTO resolveFindingDto(Long findingId) {
        if (findingId == null) {
            return null;
        }
        return projectFindingRepository.findById(findingId)
                .map(findingQueryService::toDto)
                .orElse(null);
    }

    private ProjectFinding resolveOrCreateSastFinding(Vulnerability vulnerability, String status, String operator) {
        if (vulnerability.getFindingId() != null) {
            return changeFindingStatus(vulnerability.getFindingId(), status, operator, null);
        }
        Long projectId = vulnerability.getProject() != null ? vulnerability.getProject().getId() : null;
        if (projectId == null) {
            throw new FindingTriageException(400, "漏洞缺少项目信息");
        }
        String fp = fingerprintService.sastFingerprintV3(projectId, vulnerability);
        ProjectFinding existing = resolveExistingSastFinding(projectId, vulnerability);
        if (existing != null) {
            return changeFindingStatus(existing.getId(), status, operator, null);
        }
        ProjectFinding finding = createFinding(vulnerability.getProject(), "sast", fp,
                vulnerability.getSeverity(), vulnerability.getName(), status, operator);
        return vulnNumberAssignService.ensureAssigned(finding);
    }

    private ProjectFinding resolveExistingSastFinding(Long projectId, Vulnerability vulnerability) {
        for (String candidate : fingerprintService.sastFingerprintCandidates(projectId, vulnerability)) {
            ProjectFinding exact = projectFindingRepository
                    .findByProject_IdAndFingerprint(projectId, candidate)
                    .orElse(null);
            if (exact != null) {
                return exact;
            }
        }
        if (!StringUtils.hasText(vulnerability.getFile())
                || !StringUtils.hasText(vulnerability.getMethodName())
                || !StringUtils.hasText(vulnerability.getType())) {
            return null;
        }
        List<Vulnerability> history = vulnerabilityRepository.findSastIdentityHistory(
                projectId,
                vulnerability.getFile(),
                vulnerability.getMethodName(),
                vulnerability.getType(),
                vulnerability.getSlink());
        Set<Long> findingIds = new LinkedHashSet<Long>();
        for (Vulnerability previous : history) {
            if (previous.getFindingId() != null) {
                findingIds.add(previous.getFindingId());
            }
        }
        if (findingIds.size() != 1) {
            return null;
        }
        return projectFindingRepository.findById(findingIds.iterator().next()).orElse(null);
    }

    private ProjectFinding resolveOrCreateScaFinding(ComponentVulnerability row, String status, String operator) {
        if (row.getFindingId() != null) {
            return changeFindingStatus(row.getFindingId(), status, operator, null);
        }
        Long projectId = row.getProject().getId();
        String fp = fingerprintService.scaFingerprint(projectId, row);
        String title = FindingScaTitleHelper.buildTitle(row);
        ProjectFinding existing = projectFindingRepository.findByProject_IdAndFingerprint(projectId, fp).orElse(null);
        if (existing != null) {
            return changeFindingStatus(existing.getId(), status, operator, null);
        }
        ProjectFinding finding = createFinding(row.getProject(), "sca", fp, row.getSeverity(), title, status, operator);
        return vulnNumberAssignService.ensureAssigned(finding);
    }

    private ProjectFinding changeFindingStatus(Long findingId, String status, String operator, String remark) {
        ProjectFinding finding = projectFindingRepository.findById(findingId)
                .orElseThrow(() -> new FindingTriageException(404, "台账不存在: " + findingId));
        applyStatusChange(finding, status, operator, remark);
        syncSnapshots(finding);
        return finding;
    }

    private void applyStatusChange(ProjectFinding finding, String status, String operator, String remark) {
        applyStatusChange(finding, status, operator, remark, null);
    }

    /**
     * 带处置归因的状态变更（呈现设计 §4.4 处置三选）：resolutionType 透传
     * control_added / upstream_covered / risk_accepted 时覆盖默认归因（其余值忽略走默认），
     * 与 status 联动校验——control_added/upstream_covered 要求 fixed，risk_accepted 要求
     * risk_accepted 状态，防归因与状态错配。
     */
    private void applyStatusChange(ProjectFinding finding, String status, String operator,
                                   String remark, String resolutionType) {
        String oldStatus = finding.getStatus();
        if (status.equals(oldStatus) && !StringUtils.hasText(remark)) {
            return;
        }
        Map<String, Object> before = findingActivityService.snapshotFinding(finding);
        finding.setStatus(status);
        finding.setLastStatusChangedAt(LocalDateTime.now());
        finding.setLastStatusChangedBy(operator);
        finding.setUpdatedAt(LocalDateTime.now());
        if (FindingStatus.FIXED.getValue().equals(status)) {
            finding.setResolutionType(FindingResolutionTypes.MANUAL_CLOSED);
            finding.setVerifiedFixedAt(LocalDateTime.now());
        } else if (FindingStatus.FIXED_CANDIDATE.getValue().equals(status)) {
            finding.setResolutionType(FindingResolutionTypes.PENDING_CODE_FIXED);
            if (finding.getFixedCandidateAt() == null) {
                finding.setFixedCandidateAt(LocalDateTime.now());
            }
        } else {
            finding.setResolutionType(null);
            finding.setFixedCandidateAt(null);
            if (FindingStatus.OPEN.getValue().equals(status) || FindingStatus.CONFIRMED.getValue().equals(status)) {
                finding.setVerifiedFixedAt(null);
            }
        }
        applyResolutionType(finding, status, resolutionType);
        if (StringUtils.hasText(remark)) {
            finding.setRemark(remark.trim());
        }
        markVulnOpsSyncPending(finding);
        projectFindingRepository.save(finding);
        findingActivityService.log(finding, "status_change", before,
                findingActivityService.snapshotFinding(finding), operator, finding.getLastSeenTaskId());
        if (!status.equals(oldStatus)) {
            findingEventPublisher.statusChanged(finding, oldStatus, status, operator);
            scheduleFindingConfirmedEventAfterCommit(finding.getId(), oldStatus, status);
        }
    }

    /** 处置三选归因覆盖（§4.4）：仅接受与 status 联动的白名单值，其余走默认归因不报错。 */
    private void applyResolutionType(ProjectFinding finding, String status, String resolutionType) {
        if (!StringUtils.hasText(resolutionType)) {
            return;
        }
        String normalized = resolutionType.trim().toLowerCase(java.util.Locale.ROOT);
        if (FindingResolutionTypes.CONTROL_ADDED.equals(normalized)
                || FindingResolutionTypes.UPSTREAM_COVERED.equals(normalized)) {
            if (!FindingStatus.FIXED.getValue().equals(status)) {
                return;
            }
            finding.setResolutionType(normalized);
        } else if (FindingResolutionTypes.RISK_ACCEPTED.equals(normalized)) {
            if (!FindingStatus.RISK_ACCEPTED.getValue().equals(status)) {
                return;
            }
            finding.setResolutionType(normalized);
        }
    }

    private void syncSnapshots(ProjectFinding finding) {
        if (finding.getProject() == null) {
            return;
        }
        findingSnapshotSyncService.syncFindingStatusToLatestSnapshots(
                finding.getProject().getId(), finding.getId(), finding.getStatus());
    }

    private void invalidateDiffCache(Project project) {
        if (project != null) {
            findingDiffResultCache.invalidateProjectAfterCommit(project.getId());
        }
    }

    private ProjectFinding createFinding(Project project,
                                         String kind,
                                         String fingerprint,
                                         String severity,
                                         String title,
                                         String status,
                                         String operator) {
        LocalDateTime now = LocalDateTime.now();
        ProjectFinding finding = new ProjectFinding();
        finding.setProject(project);
        finding.setKind(kind);
        finding.setFingerprint(fingerprint);
        finding.setStatus(status);
        finding.setSeverity(severity);
        finding.setTitle(title);
        finding.setFirstSeenAt(now);
        finding.setLastSeenAt(now);
        finding.setLastStatusChangedAt(now);
        finding.setLastStatusChangedBy(operator);
        finding.setCreatedAt(now);
        finding.setUpdatedAt(now);
        markVulnOpsSyncPending(finding);
        return finding;
    }

    private Map<String, Object> singleFieldMap(String key, Object value) {
        Map<String, Object> map = new HashMap<String, Object>();
        map.put(key, value);
        return map;
    }

    private void markVulnOpsSyncPending(ProjectFinding finding) {
        finding.setVulnOpsSyncStatus(VulnOpsFindingSyncStatus.PENDING);
        finding.setVulnOpsLastSyncError(null);
    }

    private void scheduleFindingConfirmedEventAfterCommit(Long findingId, String oldStatus, String newStatus) {
        if (!FindingStatus.CONFIRMED.getValue().equals(newStatus) || findingId == null) {
            return;
        }
        // 与 scheduleVulnOpsSyncAfterCommit 同款：事务提交后再双写，避免回滚产生幻影事件。
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    findingConfirmedDualPublisher.publishIfConfirmed(findingId, oldStatus, newStatus);
                }
            });
            return;
        }
        findingConfirmedDualPublisher.publishIfConfirmed(findingId, oldStatus, newStatus);
    }

    private void scheduleVulnOpsSyncAfterCommit(Long findingId, boolean shouldSync) {
        if (!shouldSync || findingId == null) {
            return;
        }
        final VulnOpsFindingSyncService syncService = vulnOpsFindingSyncServiceProvider.getIfAvailable();
        if (syncService == null) {
            return;
        }
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    syncService.syncFindingOnChangeIfNeeded(findingId);
                }
            });
            return;
        }
        syncService.syncFindingOnChangeIfNeeded(findingId);
    }

    private VulnerabilityDTO toDto(Vulnerability vulnerability) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setId(vulnerability.getId());
        dto.setProjectId(vulnerability.getProject() != null ? vulnerability.getProject().getId() : null);
        dto.setFile(vulnerability.getFile());
        dto.setType(vulnerability.getType());
        dto.setSeverity(vulnerability.getSeverity());
        dto.setName(vulnerability.getName());
        dto.setDescription(vulnerability.getDescription());
        dto.setRecommendation(vulnerability.getRecommendation());
        dto.setStatus(vulnerability.getStatus());
        dto.setDetectedTime(vulnerability.getDetectedTime());
        dto.setSourceLink(vulnerability.getSourceLink());
        dto.setCallGraph(vulnerability.getCallGraph());
        dto.setLine(vulnerability.getLine());
        dto.setMethodName(vulnerability.getMethodName());
        dto.setHit(vulnerability.getHit());
        dto.setSlink(vulnerability.getSlink());
        dto.setAiAuditResult(vulnerability.getAiAuditResult());
        dto.setAiAuditConclusion(vulnerability.getAiAuditConclusion());
        dto.setFindingId(vulnerability.getFindingId());
        dto.setDiffStatus(vulnerability.getDiffStatus());
        if (vulnerability.getFindingId() != null) {
            ProjectFindingDTO findingDto = resolveFindingDto(vulnerability.getFindingId());
            if (findingDto != null) {
                dto.setAiSuggestedStatus(findingDto.getAiSuggestedStatus());
                dto.setFingerprint(findingDto.getFingerprint());
                dto.setResolutionType(findingDto.getResolutionType());
            }
        }
        return dto;
    }

    private Map<String, Object> toScaResult(ComponentVulnerability row, Long projectId) {
        Map<String, Object> result = new HashMap<String, Object>();
        result.put("id", row.getId());
        result.put("projectId", projectId);
        result.put("vulnId", row.getVulnId());
        result.put("status", row.getStatus());
        result.put("severity", row.getSeverity());
        result.put("findingId", row.getFindingId());
        if (row.getFindingId() != null) {
            ProjectFindingDTO findingDto = resolveFindingDto(row.getFindingId());
            if (findingDto != null) {
                result.put("aiSuggestedStatus", findingDto.getAiSuggestedStatus());
            }
        }
        if (row.getComponent() != null) {
            result.put("packageName", row.getComponent().getPackageName());
            result.put("version", row.getComponent().getVersion());
        }
        return result;
    }

    private FindingCommentDTO toCommentDto(FindingComment comment) {
        FindingCommentDTO dto = new FindingCommentDTO();
        dto.setId(comment.getId());
        dto.setFindingId(comment.getFinding() != null ? comment.getFinding().getId() : null);
        dto.setAuthorUserId(comment.getAuthorUserId());
        dto.setAuthorUsername(comment.getAuthorUsername());
        dto.setContent(comment.getContent());
        dto.setCreatedAt(comment.getCreatedAt());
        return dto;
    }

    public static class FindingTriageException extends RuntimeException {
        private final int status;

        public FindingTriageException(int status, String message) {
            super(message);
            this.status = status;
        }

        public int getStatus() {
            return status;
        }
    }
}
