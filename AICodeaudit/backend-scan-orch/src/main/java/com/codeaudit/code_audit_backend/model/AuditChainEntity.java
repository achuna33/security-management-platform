package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import java.time.LocalDateTime;

/**
 * 审计链主表（S1/TODO-069 PR-2）。表由 ddl-auto=update 建立（与 finding_evidence 同约定）。
 * <p>
 * chain_id 是全局链身份（SHA-256），同一 chain_id 允许出现在多个 finding/vulnerability 视角下
 * （跨规则去重前提），幂等性由 AuditChainStoreService 按 (vulnerability_id, chain_id) /
 * (finding_evidence_id, chain_id) 作用域保证，数据库层不做唯一约束（MySQL NULL 语义）。
 */
@Data
@Entity
@Table(name = "audit_chain", indexes = {
        @Index(name = "idx_audit_chain_vulnerability", columnList = "vulnerability_id"),
        @Index(name = "idx_audit_chain_evidence", columnList = "finding_evidence_id"),
        @Index(name = "idx_audit_chain_chain_id", columnList = "chain_id"),
        @Index(name = "idx_audit_chain_eq_class", columnList = "eq_class_key"),
        /** TODO-152 P0：project_id,id 覆盖索引——黑板按项目拉链（ORDER BY id）与图缓存
            签名探针（count/max(id) by project）走索引序扫描，免全表扫 + 免排序。 */
        @Index(name = "idx_audit_chain_project", columnList = "project_id, id")
})
public class AuditChainEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 链身份：SHA-256 十六进制 64 位，行号不进身份（S1 归一化契约）。 */
    @Column(name = "chain_id", nullable = false, length = 64)
    private String chainId;

    @Column(name = "project_id")
    private Long projectId;

    /** 关联漏洞（S2 审计输出按漏洞查询的主路径；可为 null——未落漏洞的 finding）。 */
    @Column(name = "vulnerability_id")
    private Long vulnerabilityId;

    /** 关联 finding 证据记录（finding_evidence.id）。 */
    @Column(name = "finding_evidence_id")
    private Long findingEvidenceId;

    /** sink 的 canonical 方法键（file#method(params) 或 logicalId 直通）——展示/证据口径。 */
    @Column(name = "sink_ref", length = 512)
    private String sinkRef;

    /**
     * 链末节点规范键（terminal 口径的 sinkRef，TODO-153/PR-A）——chainId 身份口径；
     * 单节点链无末边可推导，靠本列还原。与 sink_ref 语义不同：sink_ref 是 finding sink 展示口径。
     */
    @Column(name = "terminal_key", length = 512)
    private String terminalKey;

    @Column(name = "rule_key", length = 128)
    private String ruleKey;

    @Column(name = "rule_version", length = 128)
    private String ruleVersion;

    @Column(name = "entry_type", length = 32)
    private String entryType;

    @Column(name = "entry_ref", length = 512)
    private String entryRef;

    @Column(name = "eq_class_key", length = 64)
    private String eqClassKey;

    /** CoverageNote 序列化（COMPLETE / BOUNDED+触界类型+界值+理由）。 */
    @Column(name = "coverage_json", columnDefinition = "TEXT")
    private String coverageJson;

    /** BackEdgeRecord 列表序列化（环折叠留痕，不进身份）。 */
    @Column(name = "back_edges_json", columnDefinition = "TEXT")
    private String backEdgesJson;

    /** SAST / LLM / HYBRID。 */
    @Column(name = "source", length = 16)
    private String source;

    @Column(name = "sink_file", length = 512)
    private String sinkFile;

    @Column(name = "sink_method", length = 512)
    private String sinkMethod;

    @Column(name = "sink_line")
    private Integer sinkLine;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
        updatedAt = LocalDateTime.now();
    }

    @PreUpdate
    public void preUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
