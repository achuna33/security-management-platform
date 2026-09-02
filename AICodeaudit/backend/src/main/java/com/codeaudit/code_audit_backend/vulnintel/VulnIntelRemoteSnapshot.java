package com.codeaudit.code_audit_backend.vulnintel;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.Id;
import javax.persistence.Table;
import java.time.LocalDateTime;

/**
 * 记录各生态 OSV all.zip 上次成功导入时的远端指纹，用于跳过未变化的冗余下载。
 */
@Data
@Entity
@Table(name = "vuln_intel_remote_snapshots")
public class VulnIntelRemoteSnapshot {

    @Id
    @Column(nullable = false, length = 32)
    private String ecosystem;

    @Column(length = 128)
    private String etag;

    @Column(name = "last_modified_millis")
    private Long lastModifiedMillis;

    @Column(name = "content_length")
    private Long contentLength;

    @Column(name = "entry_count")
    private Long entryCount;

    @Column(name = "recorded_at", nullable = false)
    private LocalDateTime recordedAt;
}
