package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.Claim;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.ClaimResult;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.Debt;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.Finding;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

@Component
public class AssessmentValidator {
    public static final String VERSION = "assessment-validator/2.4";

    @Data
    public static class ValidationContext {
        private AuditRunContext runContext;
        private Long planUnitId;
        private int attemptNo;
        private String scope;
        private String stableScopeAnchor;
        private List<Claim> requiredClaims = new ArrayList<Claim>();
        private Map<String, SourceEvidenceBundle> trustedReceipts = new LinkedHashMap<String, SourceEvidenceBundle>();
        private Set<String> finalInputReceiptIds = new LinkedHashSet<String>();
        private Map<String, SourceEvidenceRequirement> sourceRequirements = new LinkedHashMap<String, SourceEvidenceRequirement>();
        private Map<String, List<String>> claimSourceRequirements = new LinkedHashMap<String, List<String>>();
        private AuditAuthorizationAnalysis authorizationAnalysis;
    }

    public AuditUnitAssessment validate(AuditUnitAssessment proposal, ValidationContext context) {
        if (context == null || context.getRunContext() == null || !hasText(context.getScope())
                || !hasText(context.getStableScopeAnchor()) || context.getPlanUnitId() == null || context.getAttemptNo() < 1) {
            throw new IllegalArgumentException("INVALID_VALIDATION_CONTEXT");
        }
        String fingerprint = context.getRunContext().fingerprint();
        AuditUnitAssessment result = new AuditUnitAssessment();
        result.setPlanUnitId(context.getPlanUnitId());
        result.setAttemptNo(context.getAttemptNo());
        result.setScope(context.getScope());
        result.setRunFingerprint(fingerprint);
        result.setValidatorVersion(VERSION);
        if (context.getSourceRequirements() == null || context.getSourceRequirements().size() > 128
                || context.getClaimSourceRequirements() == null || context.getClaimSourceRequirements().size() > 500) {
            throw new IllegalArgumentException("INVALID_SOURCE_REQUIREMENTS");
        }
        for (Map.Entry<String, SourceEvidenceRequirement> entry : context.getSourceRequirements().entrySet()) {
            if (entry.getValue() == null || !entry.getKey().equals(entry.getValue().getTargetId()))
                throw new IllegalArgumentException("INVALID_SOURCE_REQUIREMENT_ID");
            result.getSourceRequirements().put(entry.getKey(), copy(entry.getValue(), SourceEvidenceRequirement.class));
        }
        for (Map.Entry<String, List<String>> entry : context.getClaimSourceRequirements().entrySet()) {
            if (entry.getValue() == null || entry.getValue().size() > 128)
                throw new IllegalArgumentException("INVALID_CLAIM_SOURCE_REQUIREMENTS");
            result.getClaimSourceRequirements().put(entry.getKey(), new ArrayList<String>(entry.getValue()));
        }
        result.setExecutionState(AuditUnitAssessment.ExecutionState.COMPLETED);
        if (proposal == null || proposal.getContractVersion() != 2 || !fingerprint.equals(proposal.getRunFingerprint())
                || !context.getScope().equals(proposal.getScope())) {
            result.setExecutionState(AuditUnitAssessment.ExecutionState.FAILED);
            addDebt(result, null, "CONTRACT_INVALID", context.getScope());
            return result;
        }
        if (proposal.getClaims() == null || proposal.getClaims().size() > 500
                || proposal.getFindings() == null || proposal.getFindings().size() > 100
                || proposal.getDebts() == null || proposal.getDebts().size() > 500) {
            result.setExecutionState(AuditUnitAssessment.ExecutionState.FAILED);
            addDebt(result, null, "CONTRACT_LIMIT", context.getScope());
            return result;
        }
        // §9.2：服务端分析证据扩展由服务端构建；模型提交该字段一律记债务并忽略，不进入结果。
        if (proposal.getAuthorizationAnalysis() != null) {
            addDebt(result, null, "SERVER_ANALYSIS_NOT_MODEL_SUBMITTABLE", context.getScope());
        }
        Map<String, Claim> submitted = new LinkedHashMap<String, Claim>();
        for (Claim claim : proposal.getClaims()) {
            if (claim == null || !hasText(claim.getClaimId()) || submitted.put(claim.getClaimId(), claim) != null) {
                result.setExecutionState(AuditUnitAssessment.ExecutionState.FAILED);
                addDebt(result, null, "INVALID_CLAIM_ID", context.getScope());
                return result;
            }
        }
        Map<String, Claim> accepted = new LinkedHashMap<String, Claim>();
        for (Claim required : context.getRequiredClaims()) {
            if (required == null || !hasText(required.getClaimId()) || required.getDimension() == null
                    || !context.getScope().equals(required.getApplicableScope()) || accepted.containsKey(required.getClaimId())) {
                throw new IllegalArgumentException("INVALID_REQUIRED_CLAIM");
            }
            Claim claim = copy(required, Claim.class);
            Claim supplied = submitted.remove(required.getClaimId());
            boolean matches = supplied != null && required.getDimension() == supplied.getDimension()
                    && same(required.getApplicableScope(), supplied.getApplicableScope())
                    && same(required.getSubjectRef(), supplied.getSubjectRef())
                    && same(required.getActionRef(), supplied.getActionRef())
                    && same(required.getResourceRef(), supplied.getResourceRef());
            claim.setResult(matches && supplied.getResult() != null ? supplied.getResult() : ClaimResult.UNKNOWN);
            claim.setEvidenceRefs(matches && supplied.getEvidenceRefs() != null
                    ? new ArrayList<String>(supplied.getEvidenceRefs()) : new ArrayList<String>());
            claim.setReason(matches ? supplied.getReason() : null);
            claim.setReasonCode(matches ? supplied.getReasonCode() : "MISSING_REQUIRED_CLAIM");
            validateClaim(claim, context, result);
            validateAuthorizationClaim(claim, context, result);
            accepted.put(claim.getClaimId(), claim);
        }
        for (Claim supplied : submitted.values()) {
            if (context.getScope().startsWith("authz:")) {
                addDebt(result, supplied.getClaimId(), "INVALID_AUTHORIZATION_CLAIM_ID", context.getScope());
                continue;
            }
            Claim claim = copy(supplied, Claim.class);
            if (claim.getDimension() == null || !context.getScope().equals(claim.getApplicableScope())) {
                addDebt(result, claim.getClaimId(), "INVALID_CLAIM_SCOPE", context.getScope());
                continue;
            }
            validateClaim(claim, context, result);
            validateAuthorizationClaim(claim, context, result);
            accepted.put(claim.getClaimId(), claim);
        }
        result.getClaims().addAll(accepted.values());
        if (accepted.isEmpty()) {
            addDebt(result, null, "NO_APPLICABLE_CLAIMS", context.getScope());
        }
        for (Debt debt : proposal.getDebts()) {
            if (debt == null || !hasText(debt.getKind())) {
                addDebt(result, null, "INVALID_DEBT", context.getScope());
            } else {
                Debt copied = copy(debt, Debt.class);
                copied.setDisposition("OPEN");
                copied.setDebtId(AuditRunContext.digest(java.util.Arrays.asList(context.getScope(),
                        debt.getClaimId(), debt.getKind(), debt.getTargetRef())));
                result.getDebts().add(copied);
            }
        }
        Set<String> findingKeys = new LinkedHashSet<String>();
        for (Finding finding : proposal.getFindings()) {
            boolean valid = finding != null && hasText(finding.getCategory()) && hasText(finding.getOperationAnchor())
                    && hasText(finding.getBoundaryAnchor()) && hasText(finding.getConclusion())
                    && finding.getWitnessPath() != null && !finding.getWitnessPath().isEmpty()
                    && finding.getAffectedScopes() != null && !finding.getAffectedScopes().isEmpty()
                    && context.getScope().equals(finding.getAffectedScopes().get(0))
                    && finding.getAffectedScopes().size() == 1
                    && finding.getViolatedClaims() != null && !finding.getViolatedClaims().isEmpty()
                    && validEvidence(finding.getEvidenceRefs(), context, false);
            if (valid) {
                for (String claimId : finding.getViolatedClaims()) {
                    Claim claim = accepted.get(claimId);
                    valid &= claim != null && claim.getResult() == ClaimResult.VIOLATED;
                }
                for (String step : finding.getWitnessPath()) {
                    valid &= hasText(step);
                }
            }
            if (!valid) {
                addDebt(result, null, "FINDING_EVIDENCE_GAP", context.getScope());
                continue;
            }
            Finding verified = copy(finding, Finding.class);
            List<String> claims = new ArrayList<String>();
            for (String claimId : verified.getViolatedClaims()) {
                Claim claim = accepted.get(claimId);
                claims.add(claim.getDimension().name() + "|" + claim.getSubjectRef() + "|"
                        + claim.getActionRef() + "|" + claim.getResourceRef());
            }
            Collections.sort(claims);
            Map<String, Object> key = new TreeMap<String, Object>();
            key.put("project", context.getRunContext().getProjectId());
            key.put("scope", context.getStableScopeAnchor());
            key.put("claims", claims);
            key.put("operation", verified.getOperationAnchor());
            key.put("boundary", verified.getBoundaryAnchor());
            verified.setFindingKey("audit-v2|" + AuditRunContext.digest(key));
            if (findingKeys.add(verified.getFindingKey())) {
                result.getFindings().add(verified);
            }
        }
        for (Claim claim : accepted.values()) {
            if (claim.getResult() == ClaimResult.VIOLATED && result.getFindings().stream()
                    .noneMatch(finding -> finding.getViolatedClaims().contains(claim.getClaimId()))) {
                addDebt(result, claim.getClaimId(), "MISSING_VIOLATION_WITNESS", claim.getResourceRef());
            }
        }
        result.setSemanticCoverage(result.getDebts().isEmpty()
                ? AuditUnitAssessment.SemanticCoverage.CLOSED : AuditUnitAssessment.SemanticCoverage.OPEN);
        Set<String> usedReceipts = new LinkedHashSet<String>();
        for (Claim claim : result.getClaims()) {
            usedReceipts.addAll(claim.getEvidenceRefs());
        }
        for (Finding finding : result.getFindings()) {
            usedReceipts.addAll(finding.getEvidenceRefs());
        }
        usedReceipts.retainAll(context.getTrustedReceipts().keySet());
        result.getReceipts().addAll(usedReceipts);
        if (context.getAuthorizationAnalysis() != null) result.setAuthorizationAnalysis(context.getAuthorizationAnalysis());
        return result;
    }

    private void validateAuthorizationClaim(Claim claim, ValidationContext context, AuditUnitAssessment result) {
        if (!context.getScope().startsWith("authz:") || claim.getResult() == ClaimResult.UNKNOWN) return;
        AuditAuthorizationAnalysis analysis = context.getAuthorizationAnalysis();
        String verified = analysis == null ? "UNKNOWN" : analysis.verifiedResult(claim.getDimension());
        if (!claim.getResult().name().equals(verified)) {
            claim.setResult(ClaimResult.UNKNOWN);
            claim.setReasonCode("AUTHORIZATION_SEMANTIC_EVIDENCE_GAP");
            addDebt(result, claim.getClaimId(), "AUTHORIZATION_SEMANTIC_EVIDENCE_GAP", claim.getResourceRef());
        }
    }

    private void validateClaim(Claim claim, ValidationContext context, AuditUnitAssessment result) {
        boolean negativeProof = claim.getResult() == ClaimResult.SATISFIED || claim.getResult() == ClaimResult.NOT_APPLICABLE;
        if (claim.getResult() == null || claim.getResult() == ClaimResult.UNKNOWN || !hasText(claim.getReason())
                || !validEvidence(claim.getEvidenceRefs(), context, negativeProof, claim.getClaimId())) {
            claim.setResult(ClaimResult.UNKNOWN);
            addDebt(result, claim.getClaimId(), "CLAIM_EVIDENCE_GAP", claim.getResourceRef());
        } else if (negativeProof) {
            List<String> targets = context.getClaimSourceRequirements().get(claim.getClaimId());
            if (targets == null || targets.isEmpty()) {
                claim.setResult(ClaimResult.UNKNOWN);
                addDebt(result, claim.getClaimId(), "CLAIM_SOURCE_REQUIREMENTS_MISSING", claim.getSubjectRef());
                return;
            }
            for (String targetId : targets) {
                SourceEvidenceRequirement target = context.getSourceRequirements().get(targetId);
                if (target == null || !"RESOLVED".equals(target.getResolution())) {
                    claim.setResult(ClaimResult.UNKNOWN);
                    addDebt(result, claim.getClaimId(), "CLAIM_SOURCE_TARGET_UNRESOLVED", targetId);
                    continue;
                }
                boolean covered = claim.getEvidenceRefs().stream().anyMatch(ref -> target.coveredBy(context.getTrustedReceipts().get(ref)));
                if (!covered) {
                    claim.setResult(ClaimResult.UNKNOWN);
                    addDebt(result, claim.getClaimId(), "CLAIM_SOURCE_SCOPE_GAP", targetId);
                }
            }
        }
    }

    private boolean validEvidence(List<String> refs, ValidationContext context, boolean requireComplete) {
        return validEvidence(refs, context, requireComplete, null);
    }

    private boolean validEvidence(List<String> refs, ValidationContext context, boolean requireComplete, String claimId) {
        if (refs == null || refs.isEmpty() || refs.size() > 100) {
            return false;
        }
        for (String ref : refs) {
            SourceEvidenceBundle evidence = context.getTrustedReceipts().get(ref);
            if (evidence == null || !ref.equals(evidence.getDeliveryReceiptId()) || !"FOUND".equals(evidence.getResolution())
                    || !context.getRunContext().getSnapshotId().equals(evidence.getSnapshotId())
                    || !context.getRunContext().getArtifactRef().equals(evidence.getArtifactRef())
                    || !context.getFinalInputReceiptIds().contains(ref) || !hasText(evidence.getContent())
                    || !SourceEvidenceBundle.sha256(evidence.getContent().getBytes(java.nio.charset.StandardCharsets.UTF_8))
                    .equals(evidence.getDeliveredSha256())
                    || (requireComplete && (evidence.isTruncated() || !("METHOD_COMPLETE".equals(evidence.getExtent())
                    || "FILE_COMPLETE".equals(evidence.getExtent()) || declarationEvidence(evidence, context, claimId))))) {
                return false;
            }
        }
        return true;
    }

    private boolean declarationEvidence(SourceEvidenceBundle evidence, ValidationContext context, String claimId) {
        if (claimId == null || !"WINDOW".equals(evidence.getExtent())) return false;
        for (String targetId : context.getClaimSourceRequirements().getOrDefault(claimId, Collections.emptyList())) {
            SourceEvidenceRequirement target = context.getSourceRequirements().get(targetId);
            if (target != null && target.declarationRange() && target.coveredBy(evidence)) return true;
        }
        return false;
    }

    private void addDebt(AuditUnitAssessment result, String claimId, String kind, String target) {
        Debt debt = new Debt();
        debt.setClaimId(claimId);
        debt.setKind(kind);
        debt.setTargetRef(target);
        debt.setRequestedAction("提供对应范围、调用或政策的可定位证据后重新判定");
        debt.setDebtId(AuditRunContext.digest(java.util.Arrays.asList(result.getScope(), claimId, kind, target)));
        result.getDebts().add(debt);
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private static boolean same(Object first, Object second) {
        return java.util.Objects.equals(first, second);
    }

    private <Result> Result copy(Object value, Class<Result> type) {
        return new ObjectMapper().convertValue(value, type);
    }
}
