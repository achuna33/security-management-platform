package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.FindingActivityLogDTO;
import com.codeaudit.code_audit_backend.dto.FindingCommentDTO;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.model.FindingActivityLog;
import com.codeaudit.code_audit_backend.model.FindingComment;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.FindingCommentRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class FindingQueryService {

    private final ProjectFindingRepository projectFindingRepository;
    private final FindingCommentRepository findingCommentRepository;
    private final FindingActivityLogRepository findingActivityLogRepository;
    private final ProjectService projectService;
    private final FindingTaskPresenceService presenceService;

    public Map<String, Object> listFindings(Long projectId,
                                            String kind,
                                            String status,
                                            String severity,
                                            int page,
                                            int size) {
        projectService.getProjectEntityById(projectId);
        Pageable pageable = PageRequest.of(Math.max(page, 0), Math.max(size, 1),
                Sort.by(Sort.Direction.DESC, "lastSeenAt"));
        Page<ProjectFinding> result = projectFindingRepository.findByProjectFilters(
                projectId,
                emptyToNull(kind),
                emptyToNull(status),
                emptyToNull(severity),
                pageable);
        Map<String, Object> response = new HashMap<String, Object>();
        response.put("projectId", projectId);
        response.put("page", page);
        response.put("size", size);
        response.put("total", result.getTotalElements());
        response.put("items", result.getContent().stream().map(this::toDto).collect(Collectors.toList()));
        return response;
    }

    public ProjectFindingDTO getFinding(Long projectId, Long findingId) {
        ProjectFinding finding = loadFinding(projectId, findingId);
        return toDto(finding);
    }

    public List<FindingCommentDTO> listComments(Long projectId, Long findingId) {
        loadFinding(projectId, findingId);
        return findingCommentRepository.findByFinding_IdOrderByCreatedAtDesc(findingId).stream()
                .map(this::toCommentDto)
                .collect(Collectors.toList());
    }

    public List<FindingActivityLogDTO> listActivity(Long projectId, Long findingId) {
        loadFinding(projectId, findingId);
        return findingActivityLogRepository.findByFinding_IdOrderByCreatedAtDesc(findingId).stream()
                .map(this::toActivityDto)
                .collect(Collectors.toList());
    }

    public List<ProjectFindingDTO> listPendingAutoClose(Long projectId) {
        projectService.getProjectEntityById(projectId);
        return projectFindingRepository
                .findByProject_IdAndResolutionType(projectId, FindingResolutionTypes.PENDING_CODE_FIXED)
                .stream()
                .map(this::toDto)
                .collect(java.util.stream.Collectors.toList());
    }

    public long countPendingAutoClose(Long projectId) {
        return projectFindingRepository.countByProject_IdAndResolutionType(
                projectId, FindingResolutionTypes.PENDING_CODE_FIXED);
    }

    public ProjectFinding loadFinding(Long projectId, Long findingId) {
        ProjectFinding finding = projectFindingRepository.findById(findingId)
                .orElseThrow(() -> new FindingTriageService.FindingTriageException(404, "台账不存在: " + findingId));
        if (finding.getProject() == null || !projectId.equals(finding.getProject().getId())) {
            throw new FindingTriageService.FindingTriageException(404, "台账不属于该项目");
        }
        return finding;
    }

    public ProjectFindingDTO toDto(ProjectFinding finding) {
        ProjectFindingDTO dto = new ProjectFindingDTO();
        dto.setId(finding.getId());
        dto.setProjectId(finding.getProject() != null ? finding.getProject().getId() : null);
        dto.setKind(finding.getKind());
        dto.setFingerprint(finding.getFingerprint());
        dto.setStatus(finding.getStatus());
        dto.setResolutionType(finding.getResolutionType());
        dto.setSeverity(finding.getSeverity());
        dto.setTitle(finding.getTitle());
        dto.setAssigneeUserId(finding.getAssigneeUserId());
        dto.setDueDate(finding.getDueDate());
        dto.setRemark(finding.getRemark());
        dto.setAiAuditResult(finding.getAiAuditResult());
        dto.setAiAuditConclusion(finding.getAiAuditConclusion());
        // 实体列透出（结果体验重做）：复核码、最近处置元数据、到期时间
        dto.setReviewReasonCode(finding.getReviewReasonCode());
        dto.setLastStatusChangedAt(finding.getLastStatusChangedAt());
        dto.setLastStatusChangedBy(finding.getLastStatusChangedBy());
        dto.setStatusExpiresAt(finding.getStatusExpiresAt());
        // AI 结论所基于的任务：解析已加载的 aiAuditResult，不产生额外查询
        dto.setAiAuditedTaskId(FindingAuditTaskRef.latestAuditedTaskId(finding.getAiAuditResult()));
        dto.setAiSuggestedStatus(finding.getAiSuggestedStatus());
        dto.setFirstSeenTaskId(finding.getFirstSeenTaskId());
        dto.setFirstSeenAt(finding.getFirstSeenAt());
        dto.setLastSeenTaskId(finding.getLastSeenTaskId());
        dto.setLastSeenAt(finding.getLastSeenAt());
        dto.setLastSeenEngine(finding.getLastSeenEngine());
        dto.setLastSeenBranch(finding.getLastSeenBranch());
        dto.setLastAbsentTaskId(finding.getLastAbsentTaskId());
        dto.setLastAbsentAt(finding.getLastAbsentAt());
        dto.setAbsentCount(finding.getAbsentCount());
        dto.setFixedCandidateAt(finding.getFixedCandidateAt());
        dto.setVerifiedFixedAt(finding.getVerifiedFixedAt());
        dto.setAbsenceDismissedAt(finding.getAbsenceDismissedAt());
        dto.setAbsenceDismissedBy(finding.getAbsenceDismissedBy());
        if (presenceService != null) {
            // 待复核列表据此展示「为什么认为它可能已修复」
            String evidenceCode = FindingTaskPresenceService.text(
                    presenceService.readMap(finding.getAbsenceEvidence()), "code");
            dto.setAbsenceEvidenceCode(evidenceCode);
            dto.setAbsenceEvidenceLabel(FindingAbsenceEvidenceService.Evidence.fromCode(evidenceCode).getLabel());
        }
        if (presenceService != null) {
            // 待复核列表据此显示落点；SCA 行与巡检行的位置快照里没有源码位置，三者为 null
            Map<String, Object> lastSeenLocation = presenceService.readMap(finding.getLastSeenLocation());
            dto.setLastSeenFile(FindingTaskPresenceService.text(lastSeenLocation, "file"));
            dto.setLastSeenLine(FindingTaskPresenceService.text(lastSeenLocation, "line"));
            dto.setLastSeenMethod(FindingTaskPresenceService.text(lastSeenLocation, "methodName"));
        }
        dto.setOccurrenceCount(finding.getOccurrenceCount());
        dto.setRegressionCount(finding.getRegressionCount());
        dto.setVulnNo(finding.getVulnNo());
        dto.setVulnOpsSyncStatus(finding.getVulnOpsSyncStatus());
        dto.setVulnOpsLastSyncAt(finding.getVulnOpsLastSyncAt());
        dto.setVulnOpsLastSyncError(finding.getVulnOpsLastSyncError());
        return dto;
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

    private FindingActivityLogDTO toActivityDto(FindingActivityLog log) {
        FindingActivityLogDTO dto = new FindingActivityLogDTO();
        dto.setId(log.getId());
        dto.setFindingId(log.getFinding() != null ? log.getFinding().getId() : null);
        dto.setAction(log.getAction());
        dto.setBeforeJson(log.getBeforeJson());
        dto.setAfterJson(log.getAfterJson());
        dto.setOperatorUsername(log.getOperatorUsername());
        dto.setAuditTaskId(log.getAuditTaskId());
        dto.setCreatedAt(log.getCreatedAt());
        return dto;
    }

    private String emptyToNull(String value) {
        return StringUtils.hasText(value) ? value.trim() : null;
    }
}
