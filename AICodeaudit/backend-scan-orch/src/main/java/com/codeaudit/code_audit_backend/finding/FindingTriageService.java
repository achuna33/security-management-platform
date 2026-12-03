package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.AddFindingCommentRequest;
import com.codeaudit.code_audit_backend.dto.AssignFindingRequest;
import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingResult;
import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.dto.FindingActivityLogDTO;
import com.codeaudit.code_audit_backend.dto.FindingCommentDTO;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.dto.UpdateFindingSeverityRequest;
import com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncStatus;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.FindingActivityLog;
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
import java.util.LinkedHashMap;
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
    private final FindingTaskPresenceService presenceService;
    private final VulnNumberAssignService vulnNumberAssignService;
    private final ObjectProvider<VulnOpsFindingSyncService> vulnOpsFindingSyncServiceProvider;
    private final FindingConfirmedDualPublisher findingConfirmedDualPublisher;

    @Transactional
    public VulnerabilityDTO updateSastStatus(Long vulnerabilityId, String status, String operator) {
        return updateSastStatus(vulnerabilityId, status, operator, null, null);
    }

    /**
     * 快照行状态流转的完整形态（结果体验重做）：备注与处置归因透传到台账流转——未关联台账的行退回快照接口时，
     * 用户填的理由不再丢。旧三参签名保持原行为（无备注、无归因），其它调用方与测试不受影响。
     */
    @Transactional
    public VulnerabilityDTO updateSastStatus(Long vulnerabilityId,
                                             String status,
                                             String operator,
                                             String remark,
                                             String resolutionType) {
        Vulnerability vulnerability = vulnerabilityRepository.findById(vulnerabilityId)
                .orElseThrow(() -> new FindingTriageException(404, "漏洞不存在: " + vulnerabilityId));
        String normalized = FindingStatus.normalize(status);
        if (!properties.isRegistryEnabled()) {
            vulnerability.setStatus(normalized);
            VulnerabilityDTO dto = toDto(vulnerabilityRepository.save(vulnerability));
            invalidateDiffCache(vulnerability.getProject());
            return dto;
        }

        ProjectFinding finding = resolveOrCreateSastFinding(vulnerability, normalized, operator, remark, resolutionType);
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
        LocalDateTime statusExpiresAt = resolveRequestedStatusExpiresAt(
                finding, normalized, request.getStatusExpiresAt());
        applyStatusChange(finding, normalized, operator, request.getRemark(), request.getResolutionType(),
                statusExpiresAt);
        syncSnapshots(finding);
        scheduleVulnOpsSyncAfterCommit(finding.getId(), true);
        return findingQueryService.toDto(finding);
    }

    /** 允许带到期时间的处置状态：风险接受、已忽略。其余状态一律清空到期时间。 */
    static boolean statusSupportsExpiry(String status) {
        return FindingStatus.RISK_ACCEPTED.getValue().equals(status)
                || FindingStatus.IGNORED.getValue().equals(status);
    }

    /**
     * 解析请求里的到期时间（结果体验重做 §8.1 Q4）。只有 risk_accepted / ignored 才读取该字段，其它状态忽略；
     * 未填返回 null（= 不改动现有到期时间，与备注「没填就不改」同款局部更新语义）。
     * 接受 ISO 日期时间（2026-12-31T00:00:00）与纯日期（2026-12-31，按当天 23:59:59 到期——
     * 「到期日」当天仍有效）；新填的到期时间早于当前时间时拒绝（否则下一次到期扫描会立刻把它重开）。
     */
    private LocalDateTime resolveRequestedStatusExpiresAt(ProjectFinding finding,
                                                          String status,
                                                          String rawStatusExpiresAt) {
        if (!statusSupportsExpiry(status) || !StringUtils.hasText(rawStatusExpiresAt)) {
            return null;
        }
        LocalDateTime parsed = parseStatusExpiresAt(rawStatusExpiresAt.trim());
        if (parsed == null) {
            throw new FindingTriageException(400, "statusExpiresAt 格式不正确，应为 ISO 日期时间（yyyy-MM-ddTHH:mm:ss）或日期（yyyy-MM-dd）");
        }
        if (!parsed.equals(finding.getStatusExpiresAt()) && !parsed.isAfter(LocalDateTime.now())) {
            throw new FindingTriageException(400, "statusExpiresAt 不能早于当前时间");
        }
        return parsed;
    }

    static LocalDateTime parseStatusExpiresAt(String text) {
        if (text == null || text.trim().isEmpty()) {
            return null;
        }
        String value = text.trim();
        // 末尾带时区偏移的 ISO 串（前端 Date.toISOString() 会给 Z）：先按带偏移解析，再换算到系统时区
        if (value.endsWith("Z") || value.matches(".*[+-]\\d{2}:?\\d{2}$")) {
            try {
                java.time.OffsetDateTime offset = java.time.OffsetDateTime.parse(value);
                return offset.atZoneSameInstant(java.time.ZoneId.systemDefault()).toLocalDateTime();
            } catch (java.time.format.DateTimeParseException ignored) {
                // 落到下面的本地格式再试
            }
        }
        try {
            return java.time.LocalDateTime.parse(value);
        } catch (java.time.format.DateTimeParseException ignored) {
            // 继续尝试其它写法
        }
        try {
            return java.time.LocalDateTime.parse(value.replace(' ', 'T'));
        } catch (java.time.format.DateTimeParseException ignored) {
            // 继续尝试纯日期
        }
        try {
            return java.time.LocalDate.parse(value).atTime(23, 59, 59);
        } catch (java.time.format.DateTimeParseException ignored) {
            return null;
        }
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
        // 失败明细（结果体验重做）：前端据此提示「已更新 N 条，M 条失败」并保留失败行待重试
        List<Long> failedIds = new java.util.ArrayList<Long>();
        for (Long findingId : request.getFindingIds()) {
            try {
                UpdateFindingStatusRequest one = new UpdateFindingStatusRequest();
                one.setStatus(normalized);
                one.setRemark(request.getRemark());
                updateFindingStatus(projectId, findingId, one, operator);
                updated++;
            } catch (Exception ex) {
                failed++;
                if (findingId != null) {
                    failedIds.add(findingId);
                }
            }
        }
        BatchUpdateFindingResult result = new BatchUpdateFindingResult();
        result.setUpdated(updated);
        result.setFailed(failed);
        result.setFailedIds(failedIds);
        return result;
    }

    /* ───────────────────────── 只记流水的处置动作（不改状态） ───────────────────────── */

    /** 「不认同 AI」理由的长度上限（字）。 */
    static final int AI_DISSENT_REASON_MAX_LENGTH = 500;

    /**
     * 不认同 AI 结论：只记一条流水（action=ai_dissent），不改状态、不改 AI 结论——
     * 「AI 是证词，不是判决」，人工的异议同样只是并排的一条证词。理由必填（≤500 字）。
     */
    @Transactional
    public FindingActivityLogDTO dissentAi(Long projectId, Long findingId, String reason, String operator) {
        if (!StringUtils.hasText(reason)) {
            throw new FindingTriageException(400, "不认同 AI 的理由不能为空");
        }
        String trimmedReason = reason.trim();
        if (trimmedReason.length() > AI_DISSENT_REASON_MAX_LENGTH) {
            throw new FindingTriageException(400, "不认同 AI 的理由不能超过 " + AI_DISSENT_REASON_MAX_LENGTH + " 字");
        }
        ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
        Map<String, Object> after = new LinkedHashMap<String, Object>();
        after.put("reason", trimmedReason);
        after.put("aiAuditConclusion", finding.getAiAuditConclusion());
        return toActivityDto(findingActivityService.logAndReturn(finding, "ai_dissent", null, after,
                operator, finding.getLastSeenTaskId()));
    }

    /** 提交复测：只记一条流水（action=retest_request），不改状态；备注可选。 */
    @Transactional
    public FindingActivityLogDTO requestRetest(Long projectId, Long findingId, String remark, String operator) {
        ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
        Map<String, Object> after = new LinkedHashMap<String, Object>();
        after.put("remark", StringUtils.hasText(remark) ? remark.trim() : null);
        return toActivityDto(findingActivityService.logAndReturn(finding, "retest_request", null, after,
                operator, finding.getLastSeenTaskId()));
    }

    /** 批量提交复测的单批上限（TODO-240）：复测以「修好的一批」为单位，200 已经远超一次整改批次。 */
    public static final int BATCH_RETEST_MAX = 200;

    /**
     * 批量提交复测（TODO-240）：对每条调用既有 {@link #requestRetest} 语义——只记流水、不改状态；
     * 非已确认（confirmed）的计失败（复测是对「已确认待整改」的动作，误报 / 已修复再发起没有意义）。
     * 返回与 batch-status 同形的 {@link BatchUpdateFindingResult}（updated / failed / failedIds）。
     */
    @Transactional
    public BatchUpdateFindingResult batchRequestRetest(Long projectId, List<Long> findingIds,
                                                       String remark, String operator) {
        if (findingIds == null || findingIds.isEmpty()) {
            throw new FindingTriageException(400, "findingIds 不能为空");
        }
        if (findingIds.size() > BATCH_RETEST_MAX) {
            throw new FindingTriageException(400, "一次最多提交 " + BATCH_RETEST_MAX + " 条复测");
        }
        int updated = 0;
        int failed = 0;
        List<Long> failedIds = new java.util.ArrayList<Long>();
        for (Long findingId : findingIds) {
            try {
                ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
                if (!FindingStatus.CONFIRMED.getValue()
                        .equals(finding.getStatus() == null ? null : finding.getStatus().trim().toLowerCase(java.util.Locale.ROOT))) {
                    throw new FindingTriageException(409, "只有已确认的台账能提交复测");
                }
                requestRetest(projectId, findingId, remark, operator);
                updated++;
            } catch (Exception ex) {
                failed++;
                if (findingId != null) {
                    failedIds.add(findingId);
                }
            }
        }
        BatchUpdateFindingResult result = new BatchUpdateFindingResult();
        result.setUpdated(updated);
        result.setFailed(failed);
        result.setFailedIds(failedIds);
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
        return rejectAutoClose(projectId, findingId, operator, null);
    }

    /**
     * 驳回「疑似已修复」。驳回会留下记忆（TODO-235）：记下当时的证据等级，之后的扫描里证据没有升级
     * 就不再重提——此前每次扫描都会原样再进一次待复核。
     */
    @Transactional
    public ProjectFindingDTO rejectAutoClose(Long projectId, Long findingId, String operator, String reason) {
        ProjectFinding finding = findingQueryService.loadFinding(projectId, findingId);
        if (!FindingResolutionTypes.PENDING_CODE_FIXED.equals(finding.getResolutionType())) {
            throw new FindingTriageException(400, "该台账不在自动关闭复核队列中");
        }
        Map<String, Object> before = findingActivityService.snapshotFinding(finding);
        Long rejectedAbsentTaskId = finding.getLastAbsentTaskId();
        String dismissedEvidence = FindingTaskPresenceService.text(
                presenceService.readMap(finding.getAbsenceEvidence()), "code");
        LocalDateTime now = LocalDateTime.now();
        String remark = StringUtils.hasText(reason) ? reason.trim() : "驳回自动关闭";
        applyStatusChange(finding, FindingStatus.OPEN.getValue(), operator, remark, null);
        finding.setResolutionType(null);
        finding.setFixedCandidateAt(null);
        finding.setLastAbsentTaskId(null);
        finding.setLastAbsentAt(null);
        finding.setAbsentCount(0);
        finding.setAbsenceDismissedAt(now);
        finding.setAbsenceDismissedBy(operator);
        finding.setAbsenceDismissedEvidence(dismissedEvidence);
        finding.setUpdatedAt(now);
        projectFindingRepository.save(finding);
        Map<String, Object> after = findingActivityService.snapshotFinding(finding);
        if (after != null) {
            after.put("dismissedEvidence", dismissedEvidence);
            after.put("reason", StringUtils.hasText(reason) ? reason.trim() : null);
        }
        findingActivityService.log(finding, "auto_close_reject", before, after, operator, rejectedAbsentTaskId);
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
        return resolveOrCreateSastFinding(vulnerability, status, operator, null, null);
    }

    /** 带备注与处置归因的变体：已关联/命中的台账走同一条带归因的流转；新建的台账只在有备注时落备注。 */
    private ProjectFinding resolveOrCreateSastFinding(Vulnerability vulnerability, String status, String operator,
                                                      String remark, String resolutionType) {
        if (vulnerability.getFindingId() != null) {
            return changeFindingStatus(vulnerability.getFindingId(), status, operator, remark, resolutionType);
        }
        Long projectId = vulnerability.getProject() != null ? vulnerability.getProject().getId() : null;
        if (projectId == null) {
            throw new FindingTriageException(400, "漏洞缺少项目信息");
        }
        String fp = fingerprintService.sastFingerprintV3(projectId, vulnerability);
        ProjectFinding existing = resolveExistingSastFinding(projectId, vulnerability);
        if (existing != null) {
            return changeFindingStatus(existing.getId(), status, operator, remark, resolutionType);
        }
        ProjectFinding finding = createFinding(vulnerability.getProject(), "sast", fp,
                vulnerability.getSeverity(), vulnerability.getName(), status, operator);
        if (StringUtils.hasText(remark)) {
            finding.setRemark(remark.trim());
        }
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
        return changeFindingStatus(findingId, status, operator, remark, null);
    }

    private ProjectFinding changeFindingStatus(Long findingId, String status, String operator,
                                               String remark, String resolutionType) {
        ProjectFinding finding = projectFindingRepository.findById(findingId)
                .orElseThrow(() -> new FindingTriageException(404, "台账不存在: " + findingId));
        applyStatusChange(finding, status, operator, remark, resolutionType);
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
        applyStatusChange(finding, status, operator, remark, resolutionType, null);
    }

    /**
     * 状态变更的完整形态：另带处置到期时间（结果体验重做 §8.1 Q4）。
     * 到期时间只在 risk_accepted / ignored 下保留——这两个状态下传入即覆盖、未传保持原值；
     * 其余任何状态都清空（含 open/confirmed/fixed），不留过期的处置痕迹。
     */
    private void applyStatusChange(ProjectFinding finding, String status, String operator,
                                   String remark, String resolutionType, LocalDateTime statusExpiresAt) {
        String oldStatus = finding.getStatus();
        LocalDateTime nextExpiresAt = statusSupportsExpiry(status)
                ? (statusExpiresAt != null ? statusExpiresAt : finding.getStatusExpiresAt())
                : null;
        boolean expiryChanged = !java.util.Objects.equals(nextExpiresAt, finding.getStatusExpiresAt());
        if (status.equals(oldStatus) && !StringUtils.hasText(remark) && !expiryChanged) {
            return;
        }
        Map<String, Object> before = findingActivityService.snapshotFinding(finding);
        before.put("statusExpiresAt", toText(finding.getStatusExpiresAt()));
        finding.setStatus(status);
        finding.setLastStatusChangedAt(LocalDateTime.now());
        finding.setLastStatusChangedBy(operator);
        finding.setUpdatedAt(LocalDateTime.now());
        finding.setStatusExpiresAt(nextExpiresAt);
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
        Map<String, Object> after = findingActivityService.snapshotFinding(finding);
        after.put("statusExpiresAt", toText(finding.getStatusExpiresAt()));
        findingActivityService.log(finding, "status_change", before, after, operator, finding.getLastSeenTaskId());
        if (!status.equals(oldStatus)) {
            findingEventPublisher.statusChanged(finding, oldStatus, status, operator);
            scheduleFindingConfirmedEventAfterCommit(finding.getId(), oldStatus, status);
        }
    }

    private static String toText(LocalDateTime value) {
        return value != null ? value.toString() : null;
    }

    private FindingActivityLogDTO toActivityDto(FindingActivityLog log) {
        FindingActivityLogDTO dto = new FindingActivityLogDTO();
        if (log == null) {
            return dto;
        }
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

    /** fixed 状态下允许显式指定的归因：代码修复（扫描已验证）与人工关闭（未经复测）。 */
    private static final java.util.Set<String> FIXED_EXPLICIT_RESOLUTIONS = java.util.Collections.unmodifiableSet(
            new java.util.HashSet<String>(java.util.Arrays.asList(
                    FindingResolutionTypes.CODE_FIXED, FindingResolutionTypes.MANUAL_CLOSED)));

    /**
     * 处置归因覆盖（§4.4 处置三选 + 结果体验重做）：仅接受与 status 联动的白名单值，其余走默认归因不报错。
     *
     * <p>fixed 下另允许显式传 code_fixed / manual_closed：「确认已修复」是扫描已验证的修复，必须落 code_fixed——
     * 此前它被忽略、一律落默认的 manual_closed，界面会把已验证的修复错标成「未经复测」
     * （下一步判定以 resolutionType === manual_closed 作为「未经复测」徽标）。不传仍是默认的 manual_closed。</p>
     */
    private void applyResolutionType(ProjectFinding finding, String status, String resolutionType) {
        if (!StringUtils.hasText(resolutionType)) {
            return;
        }
        String normalized = resolutionType.trim().toLowerCase(java.util.Locale.ROOT);
        if (FindingResolutionTypes.CONTROL_ADDED.equals(normalized)
                || FindingResolutionTypes.UPSTREAM_COVERED.equals(normalized)
                || FIXED_EXPLICIT_RESOLUTIONS.contains(normalized)) {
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
