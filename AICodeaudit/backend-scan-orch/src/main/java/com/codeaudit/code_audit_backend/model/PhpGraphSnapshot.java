package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.PrePersist;
import javax.persistence.Table;
import java.time.LocalDateTime;

/**
 * PHP 图历史快照。snapshotJson 保存已经落库的结构图，不保存污点值流。
 */
@Data
@Entity
@Table(name = "php_graph_snapshots", indexes = {
        @Index(name = "idx_php_graph_snapshot_project_created", columnList = "project_id,created_at"),
        @Index(name = "idx_php_graph_snapshot_project_build", columnList = "project_id,build_id", unique = true)
})
public class PhpGraphSnapshot {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "build_id", nullable = false, length = 255)
    private String buildId;

    @Column(name = "analysis_run_id", length = 255)
    private String analysisRunId;

    @Column(name = "node_count", nullable = false)
    private Integer nodeCount = 0;

    @Column(name = "edge_count", nullable = false)
    private Integer edgeCount = 0;

    @Column(name = "snapshot_json", columnDefinition = "LONGTEXT", nullable = false)
    private String snapshotJson;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }
}
