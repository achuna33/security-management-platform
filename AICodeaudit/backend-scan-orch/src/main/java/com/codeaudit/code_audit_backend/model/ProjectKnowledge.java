package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.EnumType;
import javax.persistence.Enumerated;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import java.time.LocalDateTime;

/**
 * 项目级知识条目（工作流 C/D）：审计可复用的架构描述性事实。
 *
 * <p>两类来源：①确定性提取（origin=DETERMINISTIC，如鉴权控制覆盖汇总——扫描侧
 * AuthzControlRegistry 派生）；②批次末 LLM 蒸馏（origin=AGENT_DISTILL——巡检/批量
 * 审计的过程理解沉淀）。消费方式为确定性注入段（后续缺陷审计 prompt 头部背景位），
 * 不经 embedding 检索。</p>
 *
 * <p>纪律（照 PatrolMemoryService 先例）：内容只允许「是什么/在哪」的描述性事实，
 * 禁止评价性/倾向性表述（写入前经内容守门）；同 (projectId, kind, title) 后写就地
 * 覆盖（唯一约束保证单条，supersede 语义内含于覆盖）；sourceFile 内容指纹
 * （fileHash）随条目存储，新扫描后指纹不符置 STALE，不再注入。</p>
 */
@Data
@Entity
@Table(name = "project_knowledge",
        uniqueConstraints = @UniqueConstraint(name = "uk_project_kind_title",
                columnNames = {"project_id", "kind", "title"}),
        indexes = @Index(name = "idx_project_knowledge_project_status",
                columnList = "project_id, status"))
public class ProjectKnowledge {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    /** 知识类别：鉴权控制 / 架构事实 / 模式观察。 */
    @Column(nullable = false)
    @Enumerated(EnumType.STRING)
    private Kind kind = Kind.ARCH_FACT;

    @Column(nullable = false, length = 190)
    private String title;

    /** 事实正文（描述性，非评价性）。 */
    @Column(nullable = false, columnDefinition = "TEXT")
    private String content;

    /** 证据引用 JSON 数组：[{"file":"...","line":12,"quote":"..."}]。 */
    @Column(name = "evidence_refs", columnDefinition = "TEXT")
    private String evidenceRefs;

    /** 事实依据的主源文件（归档相对路径；指纹失效锚，可空=项目级汇总无单一源文件）。 */
    @Column(name = "source_file", length = 512)
    private String sourceFile;

    /** sourceFile 内容指纹（写入时计算；新扫描后比对不符置 STALE）。 */
    @Column(name = "file_hash", length = 128)
    private String fileHash;

    @Column(nullable = false)
    @Enumerated(EnumType.STRING)
    private Origin origin = Origin.DETERMINISTIC;

    /** 记录时项目制品标识（ProjectConfig.fileUuid），跨扫描版本追溯。 */
    @Column(name = "scan_file_uuid", length = 128)
    private String scanFileUuid;

    @Column
    private Double confidence;

    @Column(nullable = false)
    @Enumerated(EnumType.STRING)
    private Status status = Status.ACTIVE;

    @Column(name = "created_at")
    private LocalDateTime createdAt;

    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    @PrePersist
    public void prePersist() {
        LocalDateTime now = LocalDateTime.now();
        if (createdAt == null) {
            createdAt = now;
        }
        updatedAt = now;
    }

    @PreUpdate
    public void preUpdate() {
        updatedAt = LocalDateTime.now();
    }

    public enum Kind {
        /** 鉴权控制注册/覆盖形态（确定性提取为主）。 */
        AUTHZ_CONTROL,
        /** 架构事实：鉴权层级/会话机制/数据层取值模式等。 */
        ARCH_FACT,
        /** 模式观察：跨缺陷反复出现的实现模式。 */
        PATTERN_OBSERVATION
    }

    public enum Origin {
        DETERMINISTIC, AGENT_DISTILL, HUMAN
    }

    public enum Status {
        /** 可注入。 */
        ACTIVE,
        /** 源文件指纹失效/文件缺失，不再注入（保留可追溯）。 */
        STALE
    }
}
