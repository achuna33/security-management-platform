package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.JoinColumn;
import javax.persistence.ManyToOne;
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import java.time.LocalDate;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "project_findings",
        uniqueConstraints = @UniqueConstraint(name = "uk_pf_project_fp", columnNames = {"project_id", "fingerprint"}),
        indexes = {
                @Index(name = "idx_pf_project_status", columnList = "project_id,status"),
                @Index(name = "idx_pf_project_kind", columnList = "project_id,kind")
        })
public class ProjectFinding {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @Column(nullable = false, length = 16)
    private String kind;

    @Column(nullable = false, length = 512)
    private String fingerprint;

    @Column(nullable = false, length = 32)
    private String status = "open";

    @Column(name = "resolution_type", length = 32)
    private String resolutionType;

    @Column(length = 20)
    private String severity;

    @Column(length = 512)
    private String title;

    @Column(name = "assignee_user_id")
    private Long assigneeUserId;

    @Column(name = "due_date")
    private LocalDate dueDate;

    @Column(columnDefinition = "TEXT")
    private String remark;

    // TT-21 同因：AI 审计结果聚合 JSON（多路径含逐链 callGraphJson）可超 TEXT 64KB，扩为 MEDIUMTEXT
    @Column(name = "ai_audit_result", columnDefinition = "MEDIUMTEXT")
    private String aiAuditResult;

    // 多路径缺陷的聚合结论同样可能超长，与 ai_audit_result 同步放宽（原 length=64 远不够）
    @Column(name = "ai_audit_conclusion", columnDefinition = "MEDIUMTEXT")
    private String aiAuditConclusion;

    /** 复核分桶码（TODO-121 S5c 透出）：SUPPLEMENT_UNRESOLVED / SUPPLEMENT_EXHAUSTED /
     *  EVIDENCE_GAP / MODEL_UNCERTAIN / CONCLUSION_UNPARSEABLE；终局结论为 null。
     *  供台账统计与前端分流（此前白名单归一化只留三值文本，复核原因对用户不可见）。 */
    @Column(name = "review_reason_code", length = 64)
    private String reviewReasonCode;

    @Column(name = "ai_suggested_status", length = 32)
    private String aiSuggestedStatus;

    @Column(name = "first_seen_task_id")
    private Long firstSeenTaskId;

    @Column(name = "first_seen_at")
    private LocalDateTime firstSeenAt;

    @Column(name = "last_seen_task_id")
    private Long lastSeenTaskId;

    @Column(name = "last_seen_at")
    private LocalDateTime lastSeenAt;

    @Column(name = "last_seen_engine", length = 32)
    private String lastSeenEngine;

    @Column(name = "last_seen_branch", length = 255)
    private String lastSeenBranch;

    /** 最近一次被报出时的位置快照（JSON）：台账不随发现行删除，修复证据分级据此定位落点（TODO-235） */
    @Column(name = "last_seen_location", columnDefinition = "TEXT")
    private String lastSeenLocation;

    /** 最近一次缺席的证据（JSON：code/strength/absentTaskId/referenceTaskId/gradedAt），TODO-235 */
    @Column(name = "absence_evidence", columnDefinition = "TEXT")
    private String absenceEvidence;

    /** 人工驳回「疑似已修复」的时间/操作人/当时的证据等级：之后只有证据升级才重新进入待复核 */
    @Column(name = "absence_dismissed_at")
    private LocalDateTime absenceDismissedAt;

    @Column(name = "absence_dismissed_by", length = 64)
    private String absenceDismissedBy;

    @Column(name = "absence_dismissed_evidence", length = 32)
    private String absenceDismissedEvidence;

    @Column(name = "last_absent_task_id")
    private Long lastAbsentTaskId;

    @Column(name = "last_absent_at")
    private LocalDateTime lastAbsentAt;

    @Column(name = "absent_count", nullable = false)
    private int absentCount = 0;

    @Column(name = "fixed_candidate_at")
    private LocalDateTime fixedCandidateAt;

    @Column(name = "verified_fixed_at")
    private LocalDateTime verifiedFixedAt;

    @Column(name = "last_status_changed_at")
    private LocalDateTime lastStatusChangedAt;

    @Column(name = "last_status_changed_by", length = 64)
    private String lastStatusChangedBy;

    @Column(name = "status_expires_at")
    private LocalDateTime statusExpiresAt;

    @Column(name = "occurrence_count", nullable = false)
    private int occurrenceCount = 1;

    @Column(name = "regression_count", nullable = false)
    private int regressionCount = 0;

    /** 双系统统一漏洞编号，如 AVUL-SAST-00001042 */
    @Column(name = "vuln_no", length = 32)
    private String vulnNo;

    @Column(name = "vuln_ops_sync_status", length = 24)
    private String vulnOpsSyncStatus;

    @Column(name = "vuln_ops_last_sync_at")
    private LocalDateTime vulnOpsLastSyncAt;

    @Column(name = "vuln_ops_last_sync_error", columnDefinition = "TEXT")
    private String vulnOpsLastSyncError;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt = LocalDateTime.now();
}
