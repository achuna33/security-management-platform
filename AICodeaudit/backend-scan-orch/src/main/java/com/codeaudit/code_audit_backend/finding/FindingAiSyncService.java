package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class FindingAiSyncService {

    private final FindingRegistryProperties properties;
    private final FindingAiSuggestionMapper suggestionMapper;
    private final ProjectFindingRepository projectFindingRepository;
    private final FindingActivityService findingActivityService;
    private final FindingDiffResultCache findingDiffResultCache;

    @Transactional
    public void syncAiAuditResult(ProjectFinding finding,
                                  String aiAuditResult,
                                  String aiAuditConclusion,
                                  String operator) {
        if (finding == null) {
            return;
        }
        finding.setAiAuditResult(aiAuditResult);
        finding.setAiAuditConclusion(aiAuditConclusion);
        String suggested = suggestionMapper.suggestStatus(aiAuditConclusion, aiAuditResult);
        finding.setAiSuggestedStatus(suggested);
        finding.setUpdatedAt(LocalDateTime.now());

        if (properties.isAiAutoApplySuggestion() && StringUtils.hasText(suggested)) {
            String oldStatus = finding.getStatus();
            finding.setStatus(suggested);
            finding.setLastStatusChangedAt(LocalDateTime.now());
            finding.setLastStatusChangedBy(operator != null ? operator : "ai_auto");
            findingActivityService.log(finding, "ai_auto_apply",
                    findingActivityService.snapshotFinding(finding),
                    findingActivityService.snapshotFinding(finding),
                    operator != null ? operator : "ai_auto",
                    finding.getLastSeenTaskId());
            if (!suggested.equals(oldStatus)) {
                // status already updated above; snapshot in log may be after - acceptable
            }
        } else if (StringUtils.hasText(suggested)) {
            findingActivityService.log(finding, "ai_suggest",
                    null,
                    findingActivityService.snapshotFinding(finding),
                    operator != null ? operator : "ai_audit",
                    finding.getLastSeenTaskId());
        }
        projectFindingRepository.save(finding);
        if (finding.getProject() != null) {
            findingDiffResultCache.invalidateProjectAfterCommit(finding.getProject().getId());
        }
    }

    @Transactional
    public void syncAiAuditByFindingId(Long findingId, String aiAuditResult, String aiAuditConclusion, String operator) {
        if (!properties.isRegistryEnabled() || findingId == null) {
            return;
        }
        if (!properties.isAiAutoApplySuggestion()) {
            String suggested = suggestionMapper.suggestStatus(aiAuditConclusion, aiAuditResult);
            projectFindingRepository.updateAiAuditById(
                    findingId, aiAuditResult, aiAuditConclusion, suggested, LocalDateTime.now());
            return;
        }
        projectFindingRepository.findById(findingId).ifPresent(finding ->
                syncAiAuditResult(finding, aiAuditResult, aiAuditConclusion, operator));
    }
}
