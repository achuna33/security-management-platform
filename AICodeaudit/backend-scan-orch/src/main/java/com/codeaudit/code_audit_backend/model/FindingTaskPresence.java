package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import java.time.LocalDateTime;

/**
 * 任务-台账出现记录（TODO-235）：某个正式扫描任务的快照里出现了某条台账。
 *
 * <p>发现行（vulnerabilities / component_vulnerabilities）在默认的覆盖/全量扫描下会随旧任务被删除，
 * 不能作为「这个版本有没有这条漏洞」的历史依据。本表只增不删（项目删除、任务删除除外），
 * 是版本间差异、出现次数、分支内在否的 durable 事实来源。</p>
 */
@Data
@Entity
@Table(name = "finding_task_presence",
        uniqueConstraints = @UniqueConstraint(name = "uk_ftp_task_finding", columnNames = {"task_id", "finding_id"}),
        indexes = {
                @Index(name = "idx_ftp_finding_task", columnList = "finding_id,task_id"),
                @Index(name = "idx_ftp_project_task", columnList = "project_id,task_id")
        })
public class FindingTaskPresence {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    /** project_findings.id（逻辑外键，不建数据库外键：台账删除由项目删除统一清理） */
    @Column(name = "finding_id", nullable = false)
    private Long findingId;

    /** audit_tasks.id */
    @Column(name = "task_id", nullable = false)
    private Long taskId;

    @Column(name = "branch_name", length = 255)
    private String branchName;

    @Column(length = 32)
    private String engine;

    /** 该任务内这条发现的位置快照（文件/行/方法/类型/规则，或组件生态/包/版本），JSON */
    @Column(name = "location_json", columnDefinition = "TEXT")
    private String locationJson;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();
}
