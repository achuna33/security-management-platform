package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;
import java.time.LocalDateTime;

@Data
public class AuditUnitLease {
    private Long projectId;
    private Long planId;
    private Long planUnitId;
    private String unitKey;
    private String runFingerprint;
    private String leaseOwner;
    private long leaseEpoch;
    private int attemptNo;
    private Long previousAssessmentId;
    private LocalDateTime leaseUntil;
    private LocalDateTime attemptDeadline;
}
