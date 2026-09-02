package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "rag_build_checkpoint")
@EntityListeners(AuditingEntityListener.class)
public class RagBuildCheckpoint {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "completed_rounds_json", columnDefinition = "MEDIUMTEXT")
    private String completedRoundsJson;

    @Column(name = "cumulative_summary", columnDefinition = "MEDIUMTEXT")
    private String cumulativeSummary;

    @Column(name = "project_scale", length = 40)
    private String projectScale;

    @Column(name = "failed_at_round")
    private Integer failedAtRound;

    @Column(name = "error_code", length = 100)
    private String errorCode;

    @Column(name = "checkpoint_time")
    private Long checkpointTime;

    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}
