package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.EntityListeners;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Table;
import java.util.Date;

/**
 * 模型配置 Dify 远程同步状态（§5.3）：本地提交与远程同步解耦。
 * status: DIFY_SYNC_PENDING / DIFY_SYNCED / DIFY_SYNC_FAILED；按 sync_target 单行。
 */
@Data
@Entity
@Table(name = "ai_model_config_sync_state",
        uniqueConstraints = @javax.persistence.UniqueConstraint(name = "uk_sync_target", columnNames = "sync_target"))
@EntityListeners(AuditingEntityListener.class)
public class AiModelConfigSyncState {

    public static final String TARGET_DIFY_PROVIDER = "DIFY_PROVIDER";
    public static final String STATUS_PENDING = "DIFY_SYNC_PENDING";
    public static final String STATUS_SYNCED = "DIFY_SYNCED";
    public static final String STATUS_FAILED = "DIFY_SYNC_FAILED";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "sync_target", nullable = false, length = 64)
    private String syncTarget;

    /** 本地配置版本（时间戳）；旧任务完成不得覆盖更新版本的状态 */
    @Column(name = "config_version", nullable = false, length = 64)
    private String configVersion;

    @Column(name = "status", nullable = false, length = 32)
    private String status;

    @Column(name = "last_attempt_at")
    private Date lastAttemptAt;

    @Column(name = "last_success_at")
    private Date lastSuccessAt;

    /** 脱敏错误摘要（不含 Key/完整 endpoint） */
    @Column(name = "last_error", length = 1024)
    private String lastError;

    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}
