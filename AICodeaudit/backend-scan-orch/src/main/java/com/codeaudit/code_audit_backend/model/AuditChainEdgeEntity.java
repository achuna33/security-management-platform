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

/** 审计链边表：chain 主键 + 顺序号定位，from/to 双表示（canonical 键 + MethodRef JSON）。 */
@Data
@Entity
@Table(name = "audit_chain_edge", indexes = {
        @Index(name = "idx_audit_chain_edge_chain", columnList = "chain_entity_id"),
        /** TODO-152 P0：复合索引消边区间批查的 file sort（ORDER BY chain_entity_id, seq
            以本索引为最左前缀，MySQL 走索引序免排序）。 */
        @Index(name = "idx_audit_chain_edge_chain_seq", columnList = "chain_entity_id, seq")
})
public class AuditChainEdgeEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 所属 audit_chain.id。 */
    @Column(name = "chain_entity_id", nullable = false)
    private Long chainEntityId;

    /** 边序号（从 0 起，链内有序）。 */
    @Column(name = "seq", nullable = false)
    private Integer seq;

    @Column(name = "from_ref", nullable = false, length = 512)
    private String fromRef;

    @Column(name = "to_ref", nullable = false, length = 512)
    private String toRef;

    /** MethodRef 完整 JSON（含 file/参数/行号，重建 AuditChain 用）。 */
    @Column(name = "from_json", columnDefinition = "TEXT")
    private String fromJson;

    @Column(name = "to_json", columnDefinition = "TEXT")
    private String toJson;

    @Column(name = "kind", length = 32)
    private String kind;

    @Column(name = "origin", length = 32)
    private String origin;

    /** EvidenceRef JSON（SAST_SEEDED 可空，LLM_PROPOSED 必有——S4 守门前提）。 */
    @Column(name = "evidence_json", columnDefinition = "TEXT")
    private String evidenceJson;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }
}
