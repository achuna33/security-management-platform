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
 * 链级判定表（S2 输出契约的持久层，S1 先落结构）：同一链可随再审积累多条判定（不覆盖），
 * 读取侧取最新；REFUTED 行必须带 refute_reason 与证据引用（服务层校验）。
 */
@Data
@Entity
@Table(name = "audit_chain_verdict", indexes = {
        @Index(name = "idx_audit_chain_verdict_chain", columnList = "chain_entity_id"),
        @Index(name = "idx_audit_chain_verdict_chain_id", columnList = "chain_id")
})
public class AuditChainVerdictEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "chain_entity_id", nullable = false)
    private Long chainEntityId;

    @Column(name = "chain_id", nullable = false, length = 64)
    private String chainId;

    @Column(name = "verdict", nullable = false, length = 16)
    private String verdict;

    @Column(name = "refute_reason", length = 32)
    private String refuteReason;

    /** List&lt;EvidenceRef&gt; JSON。 */
    @Column(name = "evidence_refs_json", columnDefinition = "TEXT")
    private String evidenceRefsJson;

    @Column(name = "note", columnDefinition = "TEXT")
    private String note;

    @Column(name = "model", length = 128)
    private String model;

    /** S5：判定是否继承自代表元（等价类折叠的读取侧标记）。 */
    @Column(name = "verdict_inherited")
    private Boolean verdictInherited;

    /** S5：来源代表元 chainId。 */
    @Column(name = "representative_of", length = 64)
    private String representativeOf;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }
}
