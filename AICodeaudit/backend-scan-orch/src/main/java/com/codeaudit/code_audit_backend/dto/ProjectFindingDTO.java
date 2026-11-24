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
    /**
     * 是否「需 LLM 鉴别的 SAST 候选」（控制缺失型，SAST 行级检测器产出）——台账实体不存漏洞类型，
     * 由接口层按当页 findingId 回查漏洞类型后补记；未补记时为 null（前端按否处理）。
     */
    private Boolean requiresLlmScreening;
}
