package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "rag_build_history")
@EntityListeners(AuditingEntityListener.class)
public class RagBuildHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "project_name", length = 255)
    private String projectName;

    @Column(name = "action_type", nullable = false, length = 20)
    private String actionType;

    @Column(name = "status", nullable = false, length = 20)
    private String status;

    @Column(name = "started_at", nullable = false)
    private Date startedAt;

    @Column(name = "finished_at")
    private Date finishedAt;

    @Column(name = "duration_ms")
    private Long durationMs;

    @Column(name = "dataset_id", length = 255)
    private String datasetId;

    @Column(name = "doc_id", length = 255)
    private String docId;

    @Column(name = "rounds_used")
    private Integer roundsUsed;

    @Column(name = "section_coverage")
    private Double sectionCoverage;

    @Column(name = "quality_status", length = 50)
    private String qualityStatus;

    @Column(name = "workflow_sync_success")
    private Boolean workflowSyncSuccess;

    @Column(name = "workflow_sync_message", columnDefinition = "TEXT")
    private String workflowSyncMessage;

    @Column(name = "error_code", length = 100)
    private String errorCode;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    @Column(name = "progress_log_json", columnDefinition = "MEDIUMTEXT")
    private String progressLogJson;

    @Column(name = "result_json", columnDefinition = "MEDIUMTEXT")
    private String resultJson;

    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}

