package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;

public final class AuditAssessmentContinuationPolicy {
    public static final String VERSION = "targeted-evidence-continuation/3.1";
    private final ObjectMapper mapper;

    public AuditAssessmentContinuationPolicy(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    public List<Claim> targets(AuditUnitAssessment assessment, List<Claim> required) {
        Map<String, Claim> candidates = new LinkedHashMap<String, Claim>();
        for (Claim claim : required) candidates.put(claim.getClaimId(), neutral(claim));
        Set<String> unresolved = new LinkedHashSet<String>(candidates.keySet());
        if (assessment != null) {
            for (Claim claim : assessment.getClaims()) {
                if (!candidates.containsKey(claim.getClaimId())) continue;
                if (claim.getResult() == ClaimResult.UNKNOWN || claim.getResult() == null) {
                    unresolved.add(claim.getClaimId());
                } else unresolved.remove(claim.getClaimId());
            }
            if (assessment.getReview() != null) {
                unresolved.addAll(assessment.getReview().getConflictingClaimIds());
                if (assessment.getReview().isSelected()
                        && "NOT_EXECUTED".equals(assessment.getReview().getState())) unresolved.addAll(candidates.keySet());
            }
            for (Debt debt : assessment.getDebts()) {
                if ("CONTINUATION_CLAIM_CONFLICT".equals(debt.getKind())
                        || debt.getKind() != null && debt.getKind().startsWith("CLAIM_SOURCE_")) unresolved.add(debt.getClaimId());
            }
            if (AuditEvidenceGapPlanner.pending(assessment)) unresolved.addAll(candidates.keySet());
        }
        List<Claim> result = new ArrayList<Claim>();
        for (String claimId : unresolved) if (candidates.containsKey(claimId)) result.add(candidates.get(claimId));
        return result;
    }

    public boolean eligible(AuditUnitAssessment assessment, int maxRounds) {
        if (assessment == null || assessment.getSemanticCoverage() != SemanticCoverage.OPEN
                || assessment.getExecutionState() != ExecutionState.COMPLETED
                || !AssessmentValidator.VERSION.equals(assessment.getValidatorVersion())) return false;
        Continuation continuation = assessment.getContinuation();
        return continuation == null || (VERSION.equals(continuation.getPolicyVersion())
                && continuation.getRoundsUsed() < maxRounds
                && !Arrays.asList("NO_PROGRESS", "DEADLINE_REACHED", "CANCELLED", "NO_TARGETABLE_CLAIMS")
                .contains(continuation.getDisposition()));
    }

    public AuditUnitAssessment merge(AuditUnitAssessment previous, AuditUnitAssessment delta, List<Claim> targets) {
        if (previous == null) return copy(delta);
        if (!Objects.equals(previous.getScope(), delta.getScope())
                || !Objects.equals(previous.getPlanUnitId(), delta.getPlanUnitId())
                || !Objects.equals(previous.getRunFingerprint(), delta.getRunFingerprint())
                || previous.getAttemptNo() > delta.getAttemptNo()
                || !AssessmentValidator.VERSION.equals(previous.getValidatorVersion())
                || !AssessmentValidator.VERSION.equals(delta.getValidatorVersion())) {
            throw new IllegalArgumentException("CONTINUATION_CONTEXT_CHANGED");
        }
        AuditUnitAssessment result = copy(previous);
        if (delta.getScope() != null && delta.getScope().startsWith("authz:")) {
            AuditAuthorizationAnalysis oldAnalysis = previous.getAuthorizationAnalysis();
            AuditAuthorizationAnalysis newAnalysis = delta.getAuthorizationAnalysis();
            if (oldAnalysis != null && (newAnalysis == null
                    || !Objects.equals(oldAnalysis.getInputDigest(), newAnalysis.getInputDigest())
                    || !Objects.equals(oldAnalysis.getPolicyContextDigest(), newAnalysis.getPolicyContextDigest()))) {
                throw new IllegalArgumentException("CONTINUATION_AUTHORIZATION_CONTEXT_CHANGED");
            }
            result.setCodeObservation(delta.getCodeObservation());
            result.setAuthorizationAnalysis(newAnalysis == null ? null
                    : mapper.convertValue(newAnalysis, AuditAuthorizationAnalysis.class));
        }
        result.setAssessmentId(null);
        result.setAttemptNo(delta.getAttemptNo());
        result.setExecutionState(delta.getExecutionState());
        result.setReview(null);
        Set<String> selected = ids(targets);
        Map<String, Claim> combined = new LinkedHashMap<String, Claim>();
        for (Claim claim : result.getClaims()) combined.put(claim.getClaimId(), claim);
        Set<String> resolved = new HashSet<String>();
        for (Claim fresh : delta.getClaims()) {
            if (!selected.contains(fresh.getClaimId())) continue;
            Claim old = combined.get(fresh.getClaimId());
            if (old != null && old.getResult() != ClaimResult.UNKNOWN && fresh.getResult() == ClaimResult.UNKNOWN
                    && delta.getEvidenceGapTargets().isEmpty()) continue;
            if (old != null && old.getResult() != ClaimResult.UNKNOWN && fresh.getResult() != ClaimResult.UNKNOWN && fresh.getResult() != old.getResult()) {
                Claim retained = mapper.convertValue(fresh.getResult() == ClaimResult.VIOLATED ? fresh : old, Claim.class);
                Set<String> refs = new LinkedHashSet<String>(old.getEvidenceRefs());
                refs.addAll(fresh.getEvidenceRefs()); retained.setEvidenceRefs(new ArrayList<String>(refs));
                combined.put(fresh.getClaimId(), retained);
                debt(result, "CONTINUATION_CLAIM_CONFLICT", fresh.getClaimId());
            } else {
                combined.put(fresh.getClaimId(), mapper.convertValue(fresh, Claim.class));
                if (fresh.getResult() != ClaimResult.UNKNOWN) resolved.add(fresh.getClaimId());
            }
        }
        result.setClaims(new ArrayList<Claim>(combined.values()));
        Set<String> invalidated = new HashSet<String>();
        if (result.getScope() != null && result.getScope().startsWith("authz:")) {
            for (Claim claim : result.getClaims()) {
                if (claim.getResult() == ClaimResult.UNKNOWN) continue;
                AuditAuthorizationAnalysis analysis = result.getAuthorizationAnalysis();
                if (analysis == null || !claim.getResult().name().equals(analysis.verifiedResult(claim.getDimension()))) {
                    claim.setResult(ClaimResult.UNKNOWN);
                    claim.setReasonCode("AUTHORIZATION_SEMANTIC_EVIDENCE_GAP");
                    resolved.remove(claim.getClaimId());
                    invalidated.add(claim.getClaimId());
                    debt(result, "AUTHORIZATION_SEMANTIC_EVIDENCE_GAP", claim.getClaimId());
                }
            }
        }
        result.getDebts().removeIf(debt -> isReviewDebt(debt.getKind())
                || (resolved.contains(debt.getClaimId()) && Arrays.asList("CLAIM_EVIDENCE_GAP",
                "MISSING_VIOLATION_WITNESS", "CLAIM_SOURCE_SCOPE_GAP", "CLAIM_SOURCE_TARGET_UNRESOLVED",
                "CLAIM_SOURCE_REQUIREMENTS_MISSING", "AUTHORIZATION_SEMANTIC_EVIDENCE_GAP").contains(debt.getKind()))
                || (delta.getExecutionState() == ExecutionState.COMPLETED
                && selected.containsAll(ids(previous.getClaims())) && Arrays.asList("CONTRACT_INVALID", "CONTRACT_LIMIT",
                "INVALID_CLAIM_ID", "EXECUTION_ERROR", "EXECUTION_START_FAILED", "INDEPENDENT_EXECUTION_FAILED")
                .contains(debt.getKind())));
        Map<String, Debt> debts = new LinkedHashMap<String, Debt>();
        for (Debt debt : result.getDebts()) debts.put(debt.getDebtId(), debt);
        for (Debt debt : delta.getDebts()) {
            if (debt.getClaimId() == null || selected.contains(debt.getClaimId())) {
                debts.put(debt.getDebtId(), mapper.convertValue(debt, Debt.class));
            }
        }
        result.setDebts(new ArrayList<Debt>(debts.values()));
        Map<String, Finding> findings = new LinkedHashMap<String, Finding>();
        for (Finding finding : result.getFindings()) findings.put(finding.getFindingKey(), finding);
        for (Finding finding : delta.getFindings()) {
            if (selected.containsAll(finding.getViolatedClaims())) findings.putIfAbsent(finding.getFindingKey(),
                    mapper.convertValue(finding, Finding.class));
        }
        result.setFindings(new ArrayList<Finding>(findings.values()));
        Map<String, AuditEvidenceGapTarget> gaps = gapMap(previous);
        for (AuditEvidenceGapTarget target : delta.getEvidenceGapTargets()) {
            AuditEvidenceGapTarget old = gaps.get(target.getTargetId());
            if (old != null && !sameGap(old, target)) throw new IllegalArgumentException("CONTINUATION_GAP_TARGET_CHANGED");
            gaps.put(target.getTargetId(), mapper.convertValue(target, AuditEvidenceGapTarget.class));
        }
        if (gaps.size() > 32) throw new IllegalArgumentException("EVIDENCE_GAP_TARGET_LIMIT");
        result.setEvidenceGapTargets(new ArrayList<AuditEvidenceGapTarget>(gaps.values()));
        Set<String> gapSources = new HashSet<String>();
        for (AuditEvidenceGapTarget target : delta.getEvidenceGapTargets()) {
            if (target.getSourceRequirement() != null) gapSources.add(target.getSourceRequirement().getTargetId());
        }
        for (Map.Entry<String, SourceEvidenceRequirement> requirement : delta.getSourceRequirements().entrySet()) {
            SourceEvidenceRequirement old = result.getSourceRequirements().get(requirement.getKey());
            if (old != null && !AuditRunContext.digest(old).equals(AuditRunContext.digest(requirement.getValue())))
                throw new IllegalArgumentException("CONTINUATION_SOURCE_TARGET_CHANGED");
            result.getSourceRequirements().put(requirement.getKey(), mapper.convertValue(requirement.getValue(), SourceEvidenceRequirement.class));
        }
        for (Map.Entry<String, List<String>> binding : delta.getClaimSourceRequirements().entrySet()) {
            String claimId = binding.getKey();
            if (!combined.containsKey(claimId)) continue;
            List<String> requirements = binding.getValue();
            List<String> previousRequirements = result.getClaimSourceRequirements().get(claimId);
            if (previousRequirements != null && requirements != null) {
                if (!requirements.containsAll(previousRequirements)) throw new IllegalArgumentException("CONTINUATION_SOURCE_SCOPE_CHANGED");
                Set<String> added = new HashSet<String>(requirements); added.removeAll(previousRequirements);
                if (!gapSources.containsAll(added)) throw new IllegalArgumentException("CONTINUATION_SOURCE_SCOPE_CHANGED");
                if (!added.isEmpty() && !selected.contains(claimId)) {
                    Claim claim = combined.get(claimId); claim.setResult(ClaimResult.UNKNOWN); claim.setReason(null);
                    claim.setReasonCode("SOURCE_OBLIGATIONS_EXTENDED"); claim.setEvidenceRefs(new ArrayList<String>());
                    debt(result, "CLAIM_SOURCE_SCOPE_GAP", claimId); invalidated.add(claimId);
                }
                if (!added.isEmpty() && combined.get(claimId).getResult() == ClaimResult.UNKNOWN) invalidated.add(claimId);
            }
            if (requirements != null) result.getClaimSourceRequirements().put(claimId, new ArrayList<String>(requirements));
        }
        result.getFindings().removeIf(finding -> !Collections.disjoint(finding.getViolatedClaims(), invalidated));
        for (Map.Entry<String, SourceEvidenceBundle> receipt : delta.getEvidenceMetadata().entrySet()) {
            SourceEvidenceBundle old = result.getEvidenceMetadata().get(receipt.getKey());
            if (old != null && !AuditRunContext.digest(old).equals(AuditRunContext.digest(receipt.getValue()))) {
                throw new IllegalArgumentException("CONTINUATION_RECEIPT_CONFLICT");
            }
            result.getEvidenceMetadata().put(receipt.getKey(), receipt.getValue());
        }
        Set<String> receipts = new LinkedHashSet<String>(result.getReceipts());
        receipts.addAll(delta.getReceipts()); result.setReceipts(new ArrayList<String>(receipts));
        result.setTokensIn(delta.getTokensIn()); result.setTokensOut(delta.getTokensOut());
        result.setLlmCalls(delta.getLlmCalls()); result.setToolCalls(delta.getToolCalls());
        result.setDurationMs(delta.getDurationMs());
        AuditEvidenceGapPlanner.reconcile(result);
        result.setSemanticCoverage(result.getDebts().isEmpty() && !result.getClaims().isEmpty()
                && result.getClaims().stream().noneMatch(claim -> claim.getResult() == ClaimResult.UNKNOWN)
                && result.getExecutionState() == ExecutionState.COMPLETED ? SemanticCoverage.CLOSED : SemanticCoverage.OPEN);
        return result;
    }

    public boolean onlyReviewPending(AuditUnitAssessment assessment) {
        return assessment != null && !AuditEvidenceGapPlanner.pending(assessment) && !assessment.getClaims().isEmpty()
                && assessment.getClaims().stream().allMatch(claim -> claim.getResult() != ClaimResult.UNKNOWN)
                && assessment.getReview() != null && assessment.getReview().isSelected()
                && "NOT_EXECUTED".equals(assessment.getReview().getState())
                && assessment.getDebts().stream().allMatch(debt -> isReviewDebt(debt.getKind()));
    }

    public AuditUnitAssessment prepareReviewOnly(AuditUnitAssessment assessment, int attemptNo) {
        if (!onlyReviewPending(assessment)) throw new IllegalArgumentException("REVIEW_ONLY_SCOPE_REQUIRED");
        AuditUnitAssessment result = copy(assessment); result.setAssessmentId(null); result.setAttemptNo(attemptNo);
        result.setReview(null); result.getDebts().removeIf(debt -> isReviewDebt(debt.getKind()));
        result.setSemanticCoverage(SemanticCoverage.CLOSED);
        return result;
    }

    public ContinuationStep progress(int round, AuditUnitAssessment before, AuditUnitAssessment after,
            List<Claim> targets, List<Claim> required) {
        ContinuationStep step = new ContinuationStep();
        step.setRound(round); step.setTargetClaimIds(new ArrayList<String>(ids(targets)));
        Set<String> remaining = ids(targets(after, required));
        for (Claim claim : targets) if (!remaining.contains(claim.getClaimId())) {
            step.setResolvedClaims(step.getResolvedClaims() + 1);
        }
        Set<String> ranges = ranges(after); ranges.removeAll(ranges(before));
        step.setNewEvidenceRanges(ranges.size());
        Map<String, AuditEvidenceGapTarget> previousGaps = gapMap(before);
        for (AuditEvidenceGapTarget target : gapMap(after).values()) {
            step.getTargetGapIds().add(target.getTargetId());
            AuditEvidenceGapTarget previous = previousGaps.get(target.getTargetId());
            if ("DELIVERED".equals(target.getDisposition()) && (previous == null || !"DELIVERED".equals(previous.getDisposition()))) {
                step.setDeliveredGapTargets(step.getDeliveredGapTargets() + 1);
            }
        }
        return step;
    }

    public List<AuditEvidenceGapTarget> inheritedGaps(AuditUnitAssessment primary, AuditUnitAssessment independent) {
        Map<String, AuditEvidenceGapTarget> result = gapMap(primary);
        for (AuditEvidenceGapTarget target : gapMap(independent).values()) {
            AuditEvidenceGapTarget previous = result.get(target.getTargetId());
            if (previous != null && !sameGap(previous, target)) throw new IllegalArgumentException("CONTINUATION_GAP_TARGET_CHANGED");
            result.putIfAbsent(target.getTargetId(), target);
        }
        if (result.size() > 32) throw new IllegalArgumentException("EVIDENCE_GAP_TARGET_LIMIT");
        return new ArrayList<AuditEvidenceGapTarget>(result.values());
    }

    private Map<String, AuditEvidenceGapTarget> gapMap(AuditUnitAssessment assessment) {
        Map<String, AuditEvidenceGapTarget> result = new LinkedHashMap<String, AuditEvidenceGapTarget>();
        if (assessment != null) for (AuditEvidenceGapTarget target : assessment.getEvidenceGapTargets()) result.put(target.getTargetId(), target);
        return result;
    }

    private boolean sameGap(AuditEvidenceGapTarget first, AuditEvidenceGapTarget second) {
        return Objects.equals(first.getVersion(), second.getVersion()) && Objects.equals(first.getRunFingerprint(), second.getRunFingerprint())
                && Objects.equals(first.getScope(), second.getScope()) && Objects.equals(first.getSourceRef(), second.getSourceRef())
                && Objects.equals(first.getReasonCode(), second.getReasonCode()) && Objects.equals(first.getRequestedAction(), second.getRequestedAction())
                && Objects.equals(AuditRunContext.digest(first.getSourceRequirement()), AuditRunContext.digest(second.getSourceRequirement()));
    }

    public void retainIndependentFindings(AuditUnitAssessment before, AuditUnitAssessment after, List<Claim> targets) {
        if (before == null || before.getReview() == null || after.getReview() == null
                || !AuditReviewPolicy.VERSION.equals(before.getReview().getPolicyVersion())) return;
        Set<String> selected = ids(targets);
        for (Finding finding : before.getFindings()) {
            if (!before.getReview().getPublishableFindingKeys().contains(finding.getFindingKey())
                    || !Collections.disjoint(finding.getViolatedClaims(), selected)
                    || !Collections.disjoint(finding.getViolatedClaims(), after.getReview().getConflictingClaimIds())
                    || after.getFindings().stream().noneMatch(item -> finding.getFindingKey().equals(item.getFindingKey()))) continue;
            FindingReviewEvidence proof = before.getReview().getInheritedFindingReviews().get(finding.getFindingKey());
            AuditUnitAssessment reviewer = before.getReview().getIndependentAssessment();
            if (proof == null && reviewer != null && AssessmentValidator.VERSION.equals(reviewer.getValidatorVersion())
                    && reviewer.getExecutionState() == ExecutionState.COMPLETED) {
                Finding agreed = reviewer.getFindings().stream()
                        .filter(item -> finding.getFindingKey().equals(item.getFindingKey())).findFirst().orElse(null);
                if (agreed != null) {
                    proof = new FindingReviewEvidence(); proof.setRunFingerprint(reviewer.getRunFingerprint());
                    proof.setScope(reviewer.getScope()); proof.setReviewedAttemptNo(reviewer.getAttemptNo());
                    proof.setValidatorVersion(reviewer.getValidatorVersion()); proof.setFinding(agreed);
                    Set<String> refs = new LinkedHashSet<String>(agreed.getEvidenceRefs());
                    for (Claim claim : reviewer.getClaims()) if (agreed.getViolatedClaims().contains(claim.getClaimId())) {
                        proof.getClaims().add(claim); refs.addAll(claim.getEvidenceRefs());
                    }
                    for (String ref : refs) if (reviewer.getEvidenceMetadata().containsKey(ref)) {
                        proof.getEvidenceMetadata().put(ref, reviewer.getEvidenceMetadata().get(ref));
                    }
                }
            }
            if (proof != null && Objects.equals(proof.getRunFingerprint(), after.getRunFingerprint())
                    && Objects.equals(proof.getScope(), after.getScope())) {
                after.getReview().getInheritedFindingReviews().put(finding.getFindingKey(),
                        mapper.convertValue(proof, FindingReviewEvidence.class));
                if (!after.getReview().getPublishableFindingKeys().contains(finding.getFindingKey())) {
                    after.getReview().getPublishableFindingKeys().add(finding.getFindingKey());
                }
            }
        }
    }

    private Set<String> ranges(AuditUnitAssessment assessment) {
        Set<String> result = new LinkedHashSet<String>();
        for (SourceEvidenceBundle evidence : assessment.getEvidenceMetadata().values()) {
            result.add(AuditRunContext.digest(Arrays.asList(evidence.getFile(), evidence.getSourceSha256(),
                    evidence.getDeliveredSha256(), evidence.getDeliveredRange())));
        }
        return result;
    }

    private static boolean isReviewDebt(String kind) {
        return kind != null && (kind.startsWith("INDEPENDENT_REVIEW_") || "INDEPENDENT_FINDING_CONFLICT".equals(kind));
    }

    private Claim neutral(Claim claim) {
        Claim target = new Claim();
        target.setClaimId(claim.getClaimId()); target.setDimension(claim.getDimension());
        target.setSubjectRef(claim.getSubjectRef()); target.setActionRef(claim.getActionRef());
        target.setResourceRef(claim.getResourceRef()); target.setApplicableScope(claim.getApplicableScope());
        return target;
    }

    private static Set<String> ids(List<Claim> claims) {
        Set<String> result = new LinkedHashSet<String>();
        for (Claim claim : claims) result.add(claim.getClaimId());
        return result;
    }

    private AuditUnitAssessment copy(AuditUnitAssessment assessment) {
        return mapper.convertValue(assessment, AuditUnitAssessment.class);
    }

    private static void debt(AuditUnitAssessment assessment, String kind, String claimId) {
        Debt debt = new Debt(); debt.setClaimId(claimId); debt.setKind(kind); debt.setTargetRef(assessment.getScope());
        debt.setDebtId(AuditRunContext.digest(Arrays.asList(assessment.getScope(), kind, claimId)));
        assessment.getDebts().add(debt);
    }
}
