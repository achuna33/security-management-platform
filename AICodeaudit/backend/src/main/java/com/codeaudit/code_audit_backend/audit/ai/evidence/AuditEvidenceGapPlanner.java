package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditEvidenceGapPlanner {
    static final String VERSION = "frozen-source-gap-planner/1";
    static final Set<String> REQUESTS = new HashSet<String>(Arrays.asList("SOURCE_CONTEXT_REQUIRED", "RELATION_SOURCE_REQUIRED", "POLICY_SOURCE_REQUIRED"));
    private final AssessmentValidator.ValidationContext validation;
    private final ProjectArchiveSession session;
    private final Map<String, Object> facts;
    private final Map<String, List<Map<?, ?>>> symbols = new HashMap<String, List<Map<?, ?>>>();
    private final Map<String, Integer> boundaries = new HashMap<String, Integer>();
    private final Map<String, byte[]> files = new HashMap<String, byte[]>();
    private final Map<String, AuditEvidenceGapTarget> targets = new LinkedHashMap<String, AuditEvidenceGapTarget>();
    private final ObjectMapper mapper = new ObjectMapper();
    private int bytesRead;

    AuditEvidenceGapPlanner(AssessmentValidator.ValidationContext validation, ProjectArchiveSession session, Map<String, Object> facts) {
        this.validation = validation; this.session = session; this.facts = facts;
        if (facts != null && facts.get("nodes") instanceof List && ((List<?>) facts.get("nodes")).size() <= 50000) {
            for (Object raw : (List<?>) facts.get("nodes")) if (raw instanceof Map) {
                Map<?, ?> node = (Map<?, ?>) raw; Object reference = node.get("logicalId"); Object boundary = boundary(node);
                if (reference instanceof String && ((String) reference).length() <= 2048) symbols.computeIfAbsent((String) reference, ignored -> new ArrayList<Map<?, ?>>()).add(node);
                if (boundary instanceof Map) boundaries.merge(AuditRunContext.digest(boundary), 1, Integer::sum);
            }
        }
    }

    void inherit(List<AuditEvidenceGapTarget> inherited) {
        if (inherited == null || inherited.size() > 32) throw new IllegalArgumentException("EVIDENCE_GAP_TARGET_LIMIT");
        List<AuditEvidenceGapTarget> ordered = new ArrayList<AuditEvidenceGapTarget>(inherited);
        if (ordered.contains(null)) throw new IllegalArgumentException("EVIDENCE_GAP_TARGET_INVALID");
        ordered.sort(Comparator.comparingInt(target -> symbols.containsKey(target.getSourceRef()) ? 0 : 1));
        for (AuditEvidenceGapTarget previous : ordered) {
            AuditEvidenceGapTarget target = resolve(previous.getSourceRef(), previous.getReasonCode(), previous.getRequestedAction());
            if ("BLOCKED".equals(previous.getDisposition())) {
                if (previous.getSourceRequirement() != null || !previous.getReceiptIds().isEmpty() || previous.getDeliveryDigest() != null
                        || !Arrays.asList("FROZEN_SOURCE_REFERENCE_UNRESOLVED", "SOURCE_ACTION_NOT_ALLOWED", "SOURCE_TARGET_LIMIT")
                        .contains(previous.getBlockedBy())) throw new IllegalArgumentException("EVIDENCE_GAP_BLOCKED_INVALID");
                target.setSourceRequirement(null); target.setDisposition("BLOCKED"); target.setBlockedBy(previous.getBlockedBy());
            }
            if (!AuditEvidenceGapTarget.VERSION.equals(previous.getVersion()) || !Objects.equals(previous.getRunFingerprint(), target.getRunFingerprint())
                    || !Objects.equals(previous.getScope(), target.getScope()) || !Objects.equals(previous.getTargetId(), target.getTargetId())
                    || !Objects.equals(AuditRunContext.digest(previous.getSourceRequirement()), AuditRunContext.digest(target.getSourceRequirement()))) {
                throw new IllegalArgumentException("EVIDENCE_GAP_BINDING_CHANGED");
            }
            target.setAttempts(Math.min(1000, Math.max(0, previous.getAttempts())));
            targets.put(target.getTargetId(), target);
            bind();
        }
    }

    AuditUnitAssessment validate(AuditUnitAssessment proposal, AssessmentValidator validator) {
        AuditUnitAssessment initial = validator.validate(proposal, validation);
        if (initial.getExecutionState() != AuditUnitAssessment.ExecutionState.COMPLETED) return initial;
        boolean limited = false;
        for (AuditUnitAssessment.Debt debt : initial.getDebts()) if (debt.getClaimId() == null && REQUESTS.contains(debt.getKind())) {
            AuditEvidenceGapTarget target = resolve(debt.getTargetRef(), debt.getKind(), debt.getRequestedAction());
            if (!targets.containsKey(target.getTargetId()) && targets.size() >= 32) { limited = true; continue; }
            targets.putIfAbsent(target.getTargetId(), target);
        }
        bind();
        AuditUnitAssessment result = targets.isEmpty() ? initial : validator.validate(proposal, validation);
        for (AuditEvidenceGapTarget target : targets.values()) {
            target.setAttempts(Math.min(1000, target.getAttempts() + 1));
            target.setReceiptIds(new ArrayList<String>()); target.setDeliveryDigest(null);
            List<Object> delivered = new ArrayList<Object>();
            if (target.getSourceRequirement() != null && "RESOLVED".equals(target.getSourceRequirement().getResolution())) {
                for (String receipt : validation.getFinalInputReceiptIds()) {
                    SourceEvidenceBundle evidence = validation.getTrustedReceipts().get(receipt);
                    if (delivered(receipt, evidence) && target.getSourceRequirement().coveredBy(evidence)) {
                        target.getReceiptIds().add(receipt);
                        if (!result.getReceipts().contains(receipt)) result.getReceipts().add(receipt);
                        delivered.add(Arrays.asList(evidence.getFile(), evidence.getSourceSha256(), evidence.getDeliveredSha256(), evidence.getDeliveredRange()));
                    }
                }
                target.setDisposition(delivered.isEmpty() ? "OPEN" : "DELIVERED");
                target.setBlockedBy(delivered.isEmpty() ? "FINAL_INPUT_SOURCE_NOT_DELIVERED" : null);
                if (!delivered.isEmpty()) target.setDeliveryDigest(AuditRunContext.digest(delivered));
            }
            result.getEvidenceGapTargets().add(mapper.convertValue(target, AuditEvidenceGapTarget.class));
        }
        reconcile(result);
        if (limited) debt(result, "EVIDENCE_GAP_TARGET_LIMIT", result.getScope(), null);
        result.setSemanticCoverage(result.getExecutionState() == AuditUnitAssessment.ExecutionState.COMPLETED && result.getDebts().isEmpty()
                && !result.getClaims().isEmpty() && result.getClaims().stream().allMatch(claim -> claim.getResult() != AuditUnitAssessment.ClaimResult.UNKNOWN)
                ? AuditUnitAssessment.SemanticCoverage.CLOSED : AuditUnitAssessment.SemanticCoverage.OPEN);
        return result;
    }

    List<AuditEvidenceGapTarget> instructions() {
        List<AuditEvidenceGapTarget> result = new ArrayList<AuditEvidenceGapTarget>();
        for (AuditEvidenceGapTarget target : targets.values()) {
            AuditEvidenceGapTarget neutral = mapper.convertValue(target, AuditEvidenceGapTarget.class);
            neutral.setAttempts(0); neutral.setReceiptIds(Collections.emptyList()); neutral.setDeliveryDigest(null);
            result.add(neutral);
        }
        return result;
    }

    private boolean delivered(String receipt, SourceEvidenceBundle evidence) {
        return evidence != null && receipt.equals(evidence.getDeliveryReceiptId())
                && Objects.equals(validation.getRunContext().getSnapshotId(), evidence.getSnapshotId())
                && Objects.equals(validation.getRunContext().getArtifactRef(), evidence.getArtifactRef())
                && evidence.getContent() != null && !evidence.getContent().trim().isEmpty()
                && Objects.equals(SourceEvidenceBundle.sha256(evidence.getContent().getBytes(StandardCharsets.UTF_8)), evidence.getDeliveredSha256());
    }

    private void bind() {
        for (AuditEvidenceGapTarget target : targets.values()) {
            SourceEvidenceRequirement requirement = target.getSourceRequirement();
            if (requirement == null || !"RESOLVED".equals(requirement.getResolution())) continue;
            SourceEvidenceRequirement existing = validation.getSourceRequirements().get(requirement.getTargetId());
            if (existing != null && !AuditRunContext.digest(existing).equals(AuditRunContext.digest(requirement))) throw new IllegalArgumentException("EVIDENCE_GAP_SOURCE_CONFLICT");
            if (existing == null && validation.getSourceRequirements().size() >= 128) {
                target.setDisposition("BLOCKED"); target.setBlockedBy("SOURCE_TARGET_LIMIT"); target.setSourceRequirement(null); continue;
            }
            validation.getSourceRequirements().put(requirement.getTargetId(), requirement);
            Set<String> affected = new LinkedHashSet<String>(validation.getClaimSourceRequirements().keySet());
            for (AuditUnitAssessment.Claim claim : validation.getRequiredClaims()) affected.add(claim.getClaimId());
            for (String claimId : affected) {
                List<String> selected = new ArrayList<String>(validation.getClaimSourceRequirements().getOrDefault(claimId, Collections.emptyList()));
                if (!selected.contains(requirement.getTargetId())) selected.add(requirement.getTargetId());
                validation.getClaimSourceRequirements().put(claimId, selected);
            }
        }
    }

    private AuditEvidenceGapTarget resolve(String reference, String reason, String action) {
        AuditEvidenceGapTarget target = new AuditEvidenceGapTarget();
        target.setRunFingerprint(validation.getRunContext().fingerprint()); target.setScope(validation.getScope());
        target.setSourceRef(reference == null ? "" : reference.substring(0, Math.min(2048, reference.length())));
        target.setReasonCode(REQUESTS.contains(reason) ? reason : "UNSUPPORTED_SOURCE_REQUEST");
        target.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, target.getRunFingerprint(), target.getScope(), target.getSourceRef(), target.getReasonCode())));
        target.setDisposition("BLOCKED"); target.setBlockedBy("FROZEN_SOURCE_REFERENCE_UNRESOLVED");
        if (!REQUESTS.contains(reason) || reference == null || reference.isEmpty() || reference.length() > 2048) return target;
        if (action != null && !action.isEmpty() && !"read_source_file".equals(action)) { target.setBlockedBy("SOURCE_ACTION_NOT_ALLOWED"); return target; }
        SourceEvidenceRequirement known = validation.getSourceRequirements().get(reference);
        SourceEvidenceRequirement requirement = known == null ? method(reference) : mapper.convertValue(known, SourceEvidenceRequirement.class);
        if (requirement == null || !"RESOLVED".equals(requirement.getResolution()) || !SourceEvidenceRequirement.validRange(requirement.getRequiredRange())) return target;
        target.setSourceRequirement(requirement); target.setDisposition("OPEN"); target.setBlockedBy("FINAL_INPUT_SOURCE_NOT_DELIVERED");
        return target;
    }

    private SourceEvidenceRequirement method(String reference) {
        if (facts == null || !Arrays.asList("worker-boundary/2", validation.getRunContext().getArtifactSha256(), true).equals(facts.get("_snapshotSourceBinding"))) return null;
        List<Map<?, ?>> candidates = symbols.get(reference);
        if (candidates == null || candidates.size() != 1) return null;
        Map<?, ?> node = candidates.get(0); Object raw = boundary(node);
        if (!(raw instanceof Map) || !Objects.equals(1, boundaries.get(AuditRunContext.digest(raw)))) return null;
        Map<?, ?> boundary = (Map<?, ?>) raw;
        if (!Objects.equals(2, boundary.get("contractVersion")) || !"PARSED".equals(boundary.get("parseStatus")) || !"BODY_PRESENT".equals(boundary.get("bodyState"))
                || !(boundary.get("file") instanceof String) || !(boundary.get("methodName") instanceof String) || !(boundary.get("sourceSha256") instanceof String)
                || !integer(boundary.get("byteStart"), 0) || !integer(boundary.get("byteEndExclusive"), 1) || !integer(node.get("startLine"), 1)) return null;
        String file = (String) boundary.get("file"); byte[] content = content(file);
        if (content == null) return null;
        int start = ((Number) boundary.get("byteStart")).intValue(), end = ((Number) boundary.get("byteEndExclusive")).intValue();
        if (start >= end || end > content.length) return null;
        SourceEvidenceBundle range = SourceEvidenceBundle.fromByteRange("gap-location", file, content, start, end, 1);
        String methodName = (String) boundary.get("methodName"); int anchor = ((Number) node.get("startLine")).intValue();
        SourceEvidenceBundle actual = session.readEntryMethod(file, methodName, anchor, 1);
        if (!"FOUND".equals(range.getResolution()) || !Objects.equals(boundary.get("sourceSha256"), range.getSourceSha256())
                || !"FOUND".equals(actual.getResolution()) || !"METHOD_COMPLETE".equals(actual.getExtent())
                || !Objects.equals(range.getSourceSha256(), actual.getSourceSha256()) || !Objects.equals(range.getExtractedRange(), actual.getResolvedMethodRange())) return null;
        SourceEvidenceRequirement result = new SourceEvidenceRequirement(); result.setFile(file); result.setMethodName(methodName); result.setAnchorLine(anchor);
        result.setSourceSha256(actual.getSourceSha256()); result.setRequiredRange(actual.getResolvedMethodRange()); result.setResolution("RESOLVED");
        result.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, validation.getRunContext().fingerprint(), validation.getScope(), file, result.getRequiredRange(), result.getSourceSha256())));
        return result;
    }

    private byte[] content(String file) {
        if (file.isEmpty() || file.length() > 1024) return null;
        if (!files.containsKey(file)) {
            if (files.size() >= 64 || bytesRead >= 8 * 1024 * 1024) return null;
            String text = session.readEntryText(file, 2 * 1024 * 1024);
            byte[] content = text == null ? null : text.getBytes(StandardCharsets.UTF_8);
            if (content != null && (content.length > 2 * 1024 * 1024 || bytesRead + content.length > 8 * 1024 * 1024)) content = null;
            files.put(file, content); if (content != null) bytesRead += content.length;
        }
        return files.get(file);
    }

    static boolean pending(AuditUnitAssessment assessment) {
        return assessment != null && (assessment.getEvidenceGapTargets().stream().anyMatch(target -> "OPEN".equals(target.getDisposition()))
                || assessment.getReview() != null && assessment.getReview().getIndependentAssessment() != null
                && assessment.getReview().getIndependentAssessment().getEvidenceGapTargets().stream().anyMatch(target -> "OPEN".equals(target.getDisposition())));
    }

    static void reconcile(AuditUnitAssessment assessment) {
        Map<String, AuditEvidenceGapTarget> byId = new HashMap<String, AuditEvidenceGapTarget>();
        Set<String> delivered = new HashSet<String>();
        for (AuditEvidenceGapTarget target : assessment.getEvidenceGapTargets()) {
            byId.put(target.getTargetId(), target);
            if ("DELIVERED".equals(target.getDisposition())) delivered.add(target.getReasonCode() + "|" + target.getSourceRef());
        }
        assessment.getDebts().removeIf(debt -> debt.getClaimId() == null && REQUESTS.contains(debt.getKind()) && delivered.contains(debt.getKind() + "|" + debt.getTargetRef())
                || debt.getClaimId() == null && byId.containsKey(debt.getTargetRef()) && "DELIVERED".equals(byId.get(debt.getTargetRef()).getDisposition())
                && debt.getKind() != null && debt.getKind().startsWith("EVIDENCE_GAP_SOURCE_"));
        Set<String> existing = new HashSet<String>(); for (AuditUnitAssessment.Debt debt : assessment.getDebts()) existing.add(debt.getDebtId());
        for (AuditEvidenceGapTarget target : assessment.getEvidenceGapTargets()) if (!"DELIVERED".equals(target.getDisposition())) {
            String kind = "BLOCKED".equals(target.getDisposition()) ? "EVIDENCE_GAP_SOURCE_UNRESOLVED" : "EVIDENCE_GAP_SOURCE_PENDING";
            String id = AuditRunContext.digest(Arrays.asList(assessment.getScope(), kind, target.getTargetId()));
            if (existing.add(id)) debt(assessment, kind, target.getTargetId(), target.getBlockedBy());
            assessment.setSemanticCoverage(AuditUnitAssessment.SemanticCoverage.OPEN);
        }
    }

    private static Object boundary(Map<?, ?> node) {
        return node.get("sourceBoundary") != null ? node.get("sourceBoundary") : node.get("properties") instanceof Map ? ((Map<?, ?>) node.get("properties")).get("sourceBoundary") : null;
    }
    private static boolean integer(Object number, int minimum) { return (number instanceof Integer || number instanceof Long) && ((Number) number).longValue() >= minimum && ((Number) number).longValue() <= Integer.MAX_VALUE; }
    private static void debt(AuditUnitAssessment assessment, String kind, String reference, String reason) {
        AuditUnitAssessment.Debt debt = new AuditUnitAssessment.Debt(); debt.setKind(kind); debt.setTargetRef(reference); debt.setBlockedBy(reason);
        debt.setDebtId(AuditRunContext.digest(Arrays.asList(assessment.getScope(), kind, reference))); debt.setRequestedAction("read_source_file");
        assessment.getDebts().add(debt); assessment.setSemanticCoverage(AuditUnitAssessment.SemanticCoverage.OPEN);
    }
}
