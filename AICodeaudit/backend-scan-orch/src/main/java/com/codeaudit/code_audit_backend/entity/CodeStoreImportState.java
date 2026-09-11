package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

/**
 * 补码内容库导入状态(对齐 kb_md_ready 检查点模式)。
 * RUNNING 超时可被手动 import 抢占;FAILED 可重试;v2.1 起 DEGRADED_FILE_ONLY 取消。
 */
@Data
@Entity
@Table(name = "code_store_import_state")
@EntityListeners(AuditingEntityListener.class)
public class CodeStoreImportState {

    public static final String STATUS_RUNNING = "RUNNING";
    public static final String STATUS_READY = "READY";
    public static final String STATUS_FAILED = "FAILED";

    @Id
    @Column(name = "project_id")
    private Long projectId;

    @Column(name = "file_uuid", length = 64)
    private String fileUuid;

    @Column(name = "artifact_sha256", length = 64)
    private String artifactSha256;

    @Column(name = "status", nullable = false, length = 32)
    private String status;

    /** 导入所用 blob 后端 file/object。 */
    @Column(name = "blob_backend", nullable = false, length = 16)
    private String blobBackend;

    @Column(name = "entry_count", nullable = false)
    private Integer entryCount = 0;

    @Column(name = "block_count", nullable = false)
    private Integer blockCount = 0;

    @Column(name = "bytes_total", nullable = false)
    private Long bytesTotal = 0L;

    @Column(name = "error_message", length = 2048)
    private String errorMessage;

    @Column(name = "started_at")
    private Date startedAt;

    @LastModifiedDate
    @Column(name = "updated_at", nullable = false)
    private Date updatedAt;
}
