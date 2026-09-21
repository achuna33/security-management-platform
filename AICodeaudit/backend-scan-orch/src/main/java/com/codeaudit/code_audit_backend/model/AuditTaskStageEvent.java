package com.codeaudit.code_audit_backend.model;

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
 * 审计任务阶段事件（任务时间线）：每个阶段一行，started_at 在阶段入口写入，
 * ended_at 随同阶段后续进度推进刷新。
 *
 * 约束（由 AuditTaskServiceImpl.recordStageEvent 保证）：
 * - 单次尝试内阶段序号单调前进，乱序（并发阶段交错回退）直接丢弃；
 * - 终态事件（COMPLETED/FAILED/TIMEOUT/CANCELLED）后的迟到进度写丢弃，
 *   仅 startAuditTask/retry 以 allowNewAttempt=true 开启新尝试；
 * - 行不重写阶段、不物理更新序号；任务删除时随任务一并清理（无孤儿）。
 */
@Data
@Entity
@Table(
        name = "audit_task_stage_events",
        indexes = {
                @Index(name = "idx_stage_events_task", columnList = "audit_task_id,id")
        }
)
public class AuditTaskStageEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "audit_task_id", nullable = false)
    private Long auditTaskId;

    /** 阶段名（ScanStage 或历史遗留值 INITIALIZING/RETRY_SCHEDULED）。 */
    @Column(nullable = false, length = 32)
    private String stage;

    /** 阶段序号（ScanStage.ordinal；未知阶段沿用最近序号，不参与单调判定）。 */
    @Column(name = "stage_ordinal", nullable = false)
    private int stageOrdinal;

    @Column(name = "percent")
    private Integer percent;

    @Column(length = 512)
    private String detail;

    @Column(name = "started_at", nullable = false)
    private LocalDateTime startedAt;

    @Column(name = "ended_at")
    private LocalDateTime endedAt;

    @Column(nullable = false)
    private boolean terminal;
}
