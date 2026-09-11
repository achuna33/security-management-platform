package com.codeaudit.code_audit_backend.audit.ai;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/** Canonical static-analysis evidence made available to one AI audit. */
@Data
@Builder
public class AuditEvidenceContext {

    private Long evidenceId;
    private String analysisRunId;
    private String schemaVersion;
    /** FindingEvidence.engine，供 AuditDialect 解析。 */
    private String engine;
    /** FindingEvidence.engineVersion，供方言观测与兼容矩阵。 */
    private String engineVersion;
    private String proofStatus;
    private String degradationReason;
    private boolean available;
    private boolean evidenceComplete;
    private String formattedEvidence;
    private List<MethodRef> relatedMethods;

    public List<MethodRef> safeRelatedMethods() {
        return relatedMethods != null ? relatedMethods : new ArrayList<MethodRef>();
    }

    public static AuditEvidenceContext unavailable(String proofStatus, String reason) {
        return AuditEvidenceContext.builder()
                .proofStatus(proofStatus)
                .degradationReason(reason)
                .available(false)
                .evidenceComplete(false)
                .relatedMethods(new ArrayList<MethodRef>())
                .formattedEvidence(formatUnavailable(proofStatus, reason))
                .build();
    }

    private static String formatUnavailable(String proofStatus, String reason) {
        StringBuilder text = new StringBuilder();
        text.append("engineProofStatus: ").append(defaultText(proofStatus, "CANDIDATE")).append('\n');
        text.append("evidenceComplete: false\n");
        text.append("degradationReason: ").append(defaultText(reason, "FINDING_EVIDENCE_MISSING"));
        return text.toString();
    }

    private static String defaultText(String value, String fallback) {
        return value != null && !value.trim().isEmpty() ? value.trim() : fallback;
    }

    @Data
    @Builder
    public static class MethodRef {
        private Integer sequence;
        private String logicalSignature;
        private String file;
        private String line;
        private String methodName;
        private String role;
        private String description;
    }
}
