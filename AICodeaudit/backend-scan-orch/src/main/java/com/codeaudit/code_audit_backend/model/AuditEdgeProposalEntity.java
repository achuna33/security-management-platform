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
 * S4/TODO-072：边提议留痕表——每条 LLM 边提议的验证结局全量记录
 * （VERIFIED_INJECTED / VERIFIED_CORROBORATED / REJECTED(原因)），REJECTED 不入图但可复盘。
 */
@Data
@Entity
@Table(name = "audit_edge_proposal", indexes = {
        @Index(name = "idx_edge_proposal_vulnerability", columnList = "vulnerability_id"),
        @Index(name = "idx_edge_proposal_status", columnList = "status")
})
public class AuditEdgeProposalEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "vulnerability_id")
    private Long vulnerabilityId;

    @Column(name = "project_id")
    private Long projectId;

    @Column(name = "from_key", length = 512)
    private String fromKey;

    @Column(name = "to_key", length = 512)
    private String toKey;

    @Column(name = "kind", length = 32)
    private String kind;

    /** VERIFIED_INJECTED / VERIFIED_CORROBORATED / REJECTED_<reason> */
    @Column(name = "status", length = 64)
    private String status;

    @Column(name = "origin", length = 16)
    private String origin;

    @Column(name = "evidence_json", columnDefinition = "TEXT")
    private String evidenceJson;

    @Column(name = "model", length = 128)
    private String model;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }
}
