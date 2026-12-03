package com.codeaudit.code_audit_backend.finding;

import java.time.LocalDate;

/**
 * 台账的轻量投影（结果体验重做）：下一步计数、修复点聚合、服务端 nextStep 过滤只读这些列，
 * 不拉 aiAuditResult / absenceEvidence 等大字段。列序见
 * {@code ProjectFindingRepository#findLightRowsByProjectId}（TODO-240 起末列为通报状态）。
 */
public final class FindingLightRow {

    private final Long id;
    /** 所属项目（跨项目投影的列 13；单项目投影不取，恒为 null——范围本身就是该项目）。 */
    private final Long projectId;
    private final String status;
    private final String resolutionType;
    private final String aiAuditConclusion;
    private final String reviewReasonCode;
    private final String severity;
    private final String title;
    private final String vulnNo;
    /** 最近一次出现的落点文件（取自台账位置快照）；巡检行与 SCA 行为 null。 */
    private final String lastSeenFile;
    private final LocalDate dueDate;
    private final Long assigneeUserId;
    /** 通报状态（台账列 vuln_ops_sync_status）：synced / partial / failed / pending；没有记录为 null。TODO-240 */
    private final String vulnOpsSyncStatus;

    public FindingLightRow(Long id, String status, String resolutionType, String aiAuditConclusion,
                           String reviewReasonCode, String severity, String title, String vulnNo,
                           String lastSeenFile, LocalDate dueDate, Long assigneeUserId,
                           String vulnOpsSyncStatus) {
        this(id, status, resolutionType, aiAuditConclusion, reviewReasonCode, severity, title,
                vulnNo, lastSeenFile, dueDate, assigneeUserId, vulnOpsSyncStatus, null);
    }

    public FindingLightRow(Long id, String status, String resolutionType, String aiAuditConclusion,
                           String reviewReasonCode, String severity, String title, String vulnNo,
                           String lastSeenFile, LocalDate dueDate, Long assigneeUserId,
                           String vulnOpsSyncStatus, Long projectId) {
        this.id = id;
        this.projectId = projectId;
        this.status = status;
        this.resolutionType = resolutionType;
        this.aiAuditConclusion = aiAuditConclusion;
        this.reviewReasonCode = reviewReasonCode;
        this.severity = severity;
        this.title = title;
        this.vulnNo = vulnNo;
        this.lastSeenFile = lastSeenFile;
        this.dueDate = dueDate;
        this.assigneeUserId = assigneeUserId;
        this.vulnOpsSyncStatus = vulnOpsSyncStatus;
    }

    public Long getId() {
        return id;
    }

    public Long getProjectId() {
        return projectId;
    }

    public String getStatus() {
        return status;
    }

    public String getResolutionType() {
        return resolutionType;
    }

    public String getAiAuditConclusion() {
        return aiAuditConclusion;
    }

    public String getReviewReasonCode() {
        return reviewReasonCode;
    }

    public String getSeverity() {
        return severity;
    }

    public String getTitle() {
        return title;
    }

    public String getVulnNo() {
        return vulnNo;
    }

    public String getLastSeenFile() {
        return lastSeenFile;
    }

    public LocalDate getDueDate() {
        return dueDate;
    }

    public Long getAssigneeUserId() {
        return assigneeUserId;
    }

    public String getVulnOpsSyncStatus() {
        return vulnOpsSyncStatus;
    }
}
