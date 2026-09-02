package com.codeaudit.code_audit_backend.audit.report;

import lombok.Data;

import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "audit_report")
public class AuditReport {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "scan_task_id")
    private Long scanTaskId;

    @Column(name = "md_content", columnDefinition = "LONGTEXT")
    private String mdContent;

    @Column(name = "quality_score")
    private Integer qualityScore;

    @Column(name = "retry_count")
    private Integer retryCount = 0;

    @Column(name = "validation_issues", columnDefinition = "TEXT")
    private String validationIssues;

    @Column(name = "input_summary", columnDefinition = "TEXT")
    private String inputSummary;

    @Column(name = "status", length = 20)
    private String status;

    @Column(name = "created_at")
    private LocalDateTime createdAt;
}
