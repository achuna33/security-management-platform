package com.codeaudit.code_audit_backend.agent;

import com.codeaudit.code_audit_backend.finding.FindingStatus;
import com.codeaudit.code_audit_backend.finding.FindingDiffResultCache;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentRun;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class SecurityAgentFindingPersistenceService {

    private final ProjectService projectService;
    private final ProjectFindingRepository projectFindingRepository;
    private final SecurityAgentFindingRepository securityAgentFindingRepository;
    private final FindingDiffResultCache findingDiffResultCache;

    @Transactional
    public List<SecurityAgentFinding> persist(SecurityAgentRun run,
                                              List<SecurityAgentCandidate> candidates) {
        return persist(run, candidates, Collections.<SecurityAgentReviewDecision>emptyList());
    }

    @Transactional
    public List<SecurityAgentFinding> persist(SecurityAgentRun run,
                                              List<SecurityAgentCandidate> candidates,
                                              List<SecurityAgentReviewDecision> reviewDecisions) {
        List<SecurityAgentFinding> saved = new ArrayList<SecurityAgentFinding>();
        if (run == null || candidates == null || candidates.isEmpty()) {
            return saved;
        }
        Project project = projectService.getProjectEntityById(run.getProjectId());
        LocalDateTime now = LocalDateTime.now();
        Map<String, SecurityAgentReviewDecision> decisions = indexDecisions(reviewDecisions);
        for (SecurityAgentCandidate candidate : candidates) {
            SecurityAgentReviewDecision decision = decisions.get(candidate.getFingerprint());
        boolean rejected = decision != null
                    && SecurityAgentReviewStatus.REJECTED.value().equals(
                    SecurityAgentReviewStatus.normalize(decision.getStatus()));
            if (!rejected) {
                String verificationStatus = SecurityAgentVerificationStatus.normalize(
                        candidate.getVerificationStatus());
                rejected = SecurityAgentVerificationStatus.DISPROVED.value().equals(verificationStatus);
            }
            ProjectFinding ledger = rejected ? null : upsertLedger(project, run, candidate, now);
            SecurityAgentFinding snapshot = toSnapshot(
                    run, candidate, ledger != null ? ledger.getId() : null, decision);
            saved.add(securityAgentFindingRepository.save(snapshot));
        }
        findingDiffResultCache.invalidateProjectAfterCommit(run.getProjectId());
        return saved;
    }

    private Map<String, SecurityAgentReviewDecision> indexDecisions(
            List<SecurityAgentReviewDecision> reviewDecisions) {
        Map<String, SecurityAgentReviewDecision> indexed =
                new LinkedHashMap<String, SecurityAgentReviewDecision>();
        if (reviewDecisions == null) {
            return indexed;
        }
        for (SecurityAgentReviewDecision decision : reviewDecisions) {
            if (decision != null && StringUtils.hasText(decision.getFingerprint())) {
                indexed.put(decision.getFingerprint(), decision);
            }
        }
        return indexed;
    }

    private ProjectFinding upsertLedger(Project project,
                                        SecurityAgentRun run,
                                        SecurityAgentCandidate candidate,
                                        LocalDateTime now) {
        ProjectFinding finding = projectFindingRepository
                .findByProject_IdAndFingerprint(run.getProjectId(), candidate.getFingerprint())
                .orElse(null);
        if (finding == null) {
            finding = new ProjectFinding();
            finding.setProject(project);
            finding.setKind("agent");
            finding.setFingerprint(candidate.getFingerprint());
            finding.setStatus(FindingStatus.OPEN.getValue());
            finding.setSeverity(candidate.getSeverity());
            finding.setTitle(candidate.getTitle());
            finding.setRemark("Security Agent: " + candidate.getRuleKey());
            finding.setFirstSeenTaskId(run.getAuditTaskId());
            finding.setFirstSeenAt(now);
            finding.setLastSeenTaskId(run.getAuditTaskId());
            finding.setLastSeenAt(now);
            finding.setOccurrenceCount(1);
            finding.setCreatedAt(now);
            finding.setUpdatedAt(now);
            finding.setVulnOpsSyncStatus("pending");
            return projectFindingRepository.save(finding);
        }

        boolean newOccurrence = finding.getLastSeenTaskId() == null
                || !finding.getLastSeenTaskId().equals(run.getAuditTaskId());
        if (newOccurrence) {
            finding.setOccurrenceCount(finding.getOccurrenceCount() + 1);
        }
        if (FindingStatus.FIXED.getValue().equalsIgnoreCase(finding.getStatus())) {
            finding.setStatus(FindingStatus.OPEN.getValue());
            finding.setRegressionCount(finding.getRegressionCount() + 1);
            finding.setLastStatusChangedAt(now);
            finding.setLastStatusChangedBy("security_agent");
        }
        finding.setLastSeenTaskId(run.getAuditTaskId());
        finding.setLastSeenAt(now);
        finding.setUpdatedAt(now);
        finding.setVulnOpsSyncStatus("pending");
        if (StringUtils.hasText(candidate.getSeverity())) {
            finding.setSeverity(candidate.getSeverity());
        }
        if (StringUtils.hasText(candidate.getTitle())) {
            finding.setTitle(candidate.getTitle());
        }
        return projectFindingRepository.save(finding);
    }

    private SecurityAgentFinding toSnapshot(SecurityAgentRun run,
                                            SecurityAgentCandidate candidate,
                                            Long findingId,
                                            SecurityAgentReviewDecision decision) {
        SecurityAgentFinding row = new SecurityAgentFinding();
        row.setRunId(run.getId());
        row.setProjectId(run.getProjectId());
        row.setAuditTaskId(run.getAuditTaskId());
        row.setFindingId(findingId);
        row.setModule(candidate.getModule());
        row.setRuleKey(candidate.getRuleKey());
        row.setRuleVersion(candidate.getRuleVersion());
        row.setFingerprint(candidate.getFingerprint());
        row.setTitle(candidate.getTitle());
        row.setSeverity(candidate.getSeverity());
        row.setFilePath(candidate.getFilePath());
        row.setLineNumber(candidate.getLineNumber());
        row.setConfidence(candidate.getConfidence());
        row.setEvidenceLevel(SecurityAgentEvidenceLevel.normalize(candidate.getEvidenceLevel()));
        String reviewStatus = decision != null
                ? SecurityAgentReviewStatus.normalize(decision.getStatus())
                : SecurityAgentReviewStatus.UNREVIEWED.value();
        row.setReviewStatus(reviewStatus);
        row.setReviewReason(reviewReason(decision));
        row.setVerificationStatus(verificationStatus(candidate, reviewStatus));
        row.setDescription(candidate.getDescription());
        row.setRecommendation(candidate.getRecommendation());
        row.setEvidenceJson(candidate.getEvidenceJson());
        return row;
    }

    private String verificationStatus(SecurityAgentCandidate candidate, String reviewStatus) {
        String candidateStatus = SecurityAgentVerificationStatus.normalize(candidate.getVerificationStatus());
        if (!SecurityAgentVerificationStatus.STATIC_DETECTED.value().equals(candidateStatus)
                && !SecurityAgentVerificationStatus.AI_ACCEPTED.value().equals(candidateStatus)
                && !SecurityAgentVerificationStatus.AI_REJECTED.value().equals(candidateStatus)) {
            return candidateStatus;
        }
        if (SecurityAgentReviewStatus.ACCEPTED.value().equals(reviewStatus)) {
            return SecurityAgentVerificationStatus.AI_ACCEPTED.value();
        }
        if (SecurityAgentReviewStatus.REJECTED.value().equals(reviewStatus)) {
            return SecurityAgentVerificationStatus.AI_REJECTED.value();
        }
        return SecurityAgentVerificationStatus.normalize(candidate.getVerificationStatus());
    }

    private String reviewReason(SecurityAgentReviewDecision decision) {
        if (decision == null) {
            return null;
        }
        String code = decision.getReasonCode();
        String reason = decision.getReason();
        if (StringUtils.hasText(code) && StringUtils.hasText(reason)) {
            return code.trim() + ": " + reason.trim();
        }
        if (StringUtils.hasText(reason)) {
            return reason.trim();
        }
        return StringUtils.hasText(code) ? code.trim() : null;
    }
}
