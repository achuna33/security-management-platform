package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDateTime;
import java.util.Map;

/** Controlled read projection for finding evidence; deliberately has no evidenceJson field. */
@Data
public class FindingEvidenceDTO {
    private Long id;
    private String vulnNo;
    private String analysisRunId;
    private Long projectId;
    private Long auditTaskId;
    private Long vulnerabilityId;
    private String findingFingerprint;
    private String engine;
    private String ruleCode;
    private String ruleVersion;
    private String engineVersion;
    private String algorithmVersion;
    private String proofStatus;
    private Double confidenceScore;
    private String degradationReason;
    private LocalDateTime createdAt;
    /** Selected, bounded evidence envelope (callGraph/raw persistence JSON is never exposed). */
    private Map<String, Object> evidence;
}
