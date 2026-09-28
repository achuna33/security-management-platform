package com.codeaudit.code_audit_backend.finding;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.Table;
import java.time.LocalDateTime;

/**
 * TODO-089：全量重扫前的 AI 结论快照——漏洞行按位置指纹备份判定结论，
 * 新一轮落库时同指纹回填，避免"全量清空重建"把已审结论一并清掉
 * （用户实际痛点：重扫后 33 条全部回到「未审查」）。
 */
@Data
@Entity
@Table(name = "vuln_ai_conclusion_backup", indexes = {
        @Index(name = "idx_vacb_project_fp", columnList = "project_id, finding_fingerprint")
})
public class VulnAiConclusionBackup {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    /** 位置指纹（v3 优先，兼容存量 v2/引擎指纹——与漏洞行 finding_fingerprint 同串） */
    @Column(name = "finding_fingerprint", nullable = false, length = 512)
    private String findingFingerprint;

    @Column(name = "ai_audit_conclusion", columnDefinition = "TEXT")
    private String aiAuditConclusion;

    @Column(name = "ai_audit_result", columnDefinition = "MEDIUMTEXT")
    private String aiAuditResult;

    @Column(name = "ai_audit_model_audit")
    private String aiAuditModelAudit;

    @Column(name = "ai_audit_model_audit_provider")
    private String aiAuditModelAuditProvider;

    @Column(name = "ai_audit_model_rag")
    private String aiAuditModelRag;

    @Column(name = "ai_audit_model_rag_provider")
    private String aiAuditModelRagProvider;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();
}
