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
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "finding_activity_log", indexes = {
        @Index(name = "idx_fal_finding", columnList = "finding_id"),
        @Index(name = "idx_fal_task", columnList = "audit_task_id")
})
public class FindingActivityLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne
    @JoinColumn(name = "finding_id", nullable = false)
    private ProjectFinding finding;

    @Column(nullable = false, length = 64)
    private String action;

    @Column(name = "before_json", columnDefinition = "TEXT")
    private String beforeJson;

    @Column(name = "after_json", columnDefinition = "TEXT")
    private String afterJson;

    @Column(name = "operator_username", nullable = false, length = 64)
    private String operatorUsername;

    @Column(name = "audit_task_id")
    private Long auditTaskId;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();
}
