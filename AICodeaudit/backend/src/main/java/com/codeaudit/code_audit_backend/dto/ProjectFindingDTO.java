package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDate;
import java.time.LocalDateTime;

@Data
public class ProjectFindingDTO {
    private Long id;
    private Long projectId;
    private String kind;
    private String fingerprint;
    private String status;
    private String resolutionType;
    private String severity;
    private String title;
    private Long assigneeUserId;
    private LocalDate dueDate;
    private String remark;
    private String aiAuditResult;
    private String aiAuditConclusion;
    private String aiSuggestedStatus;
    private Long firstSeenTaskId;
    private LocalDateTime firstSeenAt;
    private Long lastSeenTaskId;
    private LocalDateTime lastSeenAt;
    private String lastSeenEngine;
    private String lastSeenBranch;
    private Long lastAbsentTaskId;
    private LocalDateTime lastAbsentAt;
    private Integer absentCount;
    private LocalDateTime fixedCandidateAt;
    private LocalDateTime verifiedFixedAt;
    private Integer occurrenceCount;
    private Integer regressionCount;
    private String diffStatus;
    private Long snapshotId;
    /** 统一漏洞编号 AVUL-SAST-xxxxxxxx */
    private String vulnNo;
    private String vulnOpsSyncStatus;
    private LocalDateTime vulnOpsLastSyncAt;
    private String vulnOpsLastSyncError;
}
