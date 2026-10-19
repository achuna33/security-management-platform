package com.codeaudit.code_audit_backend.model;

import lombok.Data;
import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(
        name = "audit_tasks",
        indexes = {
                @Index(name = "idx_audit_tasks_project_status_end_time_id", columnList = "project_id,status,end_time,id"),
                @Index(name = "idx_audit_tasks_project_status_id", columnList = "project_id,status,id"),
                @Index(name = "idx_audit_tasks_project_branch_status_id", columnList = "project_id,branch_name,status,id")
        }
)
public class AuditTask {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id; // 审计任务ID

    @ManyToOne
    @JoinColumn(name = "project_id", nullable = false)
    private Project project; // 关联的项目

    @Column(nullable = false)
    private String name; // 审计任务名称

    @Column(name = "start_time")
    private LocalDateTime startTime; // 开始时间

    @Column(name = "end_time")
    private LocalDateTime endTime; // 结束时间

    @Column(nullable = false)
    @Enumerated(EnumType.STRING)
    private TaskStatus status = TaskStatus.pending; // 任务状态

    @Column(name = "scan_type", nullable = false)
    @Enumerated(EnumType.STRING)
    private ScanType scanType; // 扫描类型

    @Column(name = "result_summary", columnDefinition = "JSON")
    private String resultSummary; // 结果摘要，使用JSON格式存储（有界元数据，不含 engineResult）

    /** 列表卡片用的有界摘要，禁止写入全量发现。 */
    @Column(name = "result_summary_card", columnDefinition = "JSON")
    private String resultSummaryCard;

    @Column(name = "file_path")
    private String filePath; // 上传的文件路径（如jar包路径）

    @Column(name = "revision")
    private String revision; // 版本号/提交号

    @Column(name = "branch_name")
    private String branchName;

    @Column(name = "parent_revision")
    private String parentRevision;

    @Column(name = "parent_task_id")
    private Long parentTaskId;

    @Column(name = "engine", nullable = false, length = 32)
    private String engine = "INTERNAL"; // 扫描引擎

    @Column(name = "idempotency_key", length = 255)
    private String idempotencyKey; // 幂等键

    @Column(name = "progress_percent")
    private Integer progressPercent = 0; // 进度百分比

    @Column(name = "progress_stage")
    private String progressStage; // 当前阶段

    @Column(name = "progress_detail", length = 512)
    private String progressDetail; // 当前阶段说明（如 Pi Agent 轮次）

    /**
     * 执行活性心跳（多实例恢复判定）：进度上报顺带 touch；恢复器仅把心跳超过宽限期
     * 的 pending/running 任务判为孤儿（无其他存活实例时宽限为 0）。
     */
    @Column(name = "last_heartbeat_at")
    private LocalDateTime lastHeartbeatAt;

    @Column(name = "retry_count", nullable = false)
    private Integer retryCount = 0; // 已重试次数

    @Column(name = "max_retries", nullable = false)
    private Integer maxRetries = 2; // 最大重试次数

    @Column(name = "next_retry_time")
    private LocalDateTime nextRetryTime; // 下次重试时间

    @Column(name = "timeout_seconds", nullable = false)
    private Integer timeoutSeconds = 1800; // 超时秒数

    @Column(name = "cancel_requested", nullable = false)
    private Boolean cancelRequested = false; // 是否请求取消

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage; // 错误信息

    /** 稳定错误码（ErrorCode wire），任务失败终态必填。 */
    @Column(name = "error_code", length = 64)
    private String errorCode;

    @Column(name = "file_uuid")
    private String fileUuid;

    @Column(name = "artifact_sha256", length = 64)
    private String artifactSha256;

    @Column(name = "artifact_size")
    private Long artifactSize;

    @Column(name = "overwrite_scan")
    private Boolean overwriteScan = true;

    @Column(name = "skip_call_graph")
    private Boolean skipCallGraph = false;

    @Column(name = "trigger_source")
    private String triggerSource;

    /**
     * 任务口径：正式扫描 vs 对话技能快照。对话 SCA 快照任务（chat hook ingest）只有组件数据、
     * endTime 随轮次刷新，若与正式扫描同池参与「最新 success」排序会遮蔽 SAST 漏洞列表 /
     * 增量基线等取数——SAST 侧读链按 {@code taskKind = SCAN} 分流（TODO-114）。
     * 存量 NULL 行由启动迁移回填 SCAN，新插入由实体默认值兜底。
     */
    @Column(name = "task_kind", length = 32)
    @Enumerated(EnumType.STRING)
    private TaskKind taskKind = TaskKind.SCAN;

    @Column(name = "scan_options_json", columnDefinition = "TEXT")
    private String scanOptionsJson;

    @Column(name = "scope_fingerprint", length = 64)
    private String scopeFingerprint;

    public enum TaskStatus {
        pending, running, success, failed, cancelled, timeout
    }

    public enum ScanType {
        STATIC, DYNAMIC
    }

    public enum TaskKind {
        /** 正式扫描任务（参与全部「最新 success」取数口径）。 */
        SCAN,
        /** 对话技能快照任务：仅组件风险口径可见，不遮蔽 SAST 侧取数（幂等键 chat-sca-*）。 */
        CHAT_SNAPSHOT
    }
}
