package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

/**
 * 补码内容库-文件级索引(正文在制品层 blob,纯派生物,可随时 purge + 重导入)。
 * 见 docs/supplement-code-store-design.md §4.1(v2.1)。
 */
@Data
@Entity
@Table(name = "source_file")
@EntityListeners(AuditingEntityListener.class)
public class CodeStoreSourceFile {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "file_uuid", nullable = false, length = 64)
    private String fileUuid;

    @Column(name = "path", nullable = false, length = 1024)
    private String path;

    @Column(name = "path_hash", nullable = false, length = 64)
    private String pathHash;

    @Column(name = "language", nullable = false, length = 32)
    private String language;

    @Column(name = "sha256", nullable = false, length = 64)
    private String sha256;

    /** blob 键(=正文 sha256);超单文件护栏未入库时为 null,查询走归档兜底。 */
    @Column(name = "content_key", length = 64)
    private String contentKey;

    @Column(name = "content_bytes", nullable = false)
    private Integer contentBytes = 0;

    @CreatedDate
    @Column(name = "created_at", nullable = false, updatable = false)
    private Date createdAt;

    @LastModifiedDate
    @Column(name = "updated_at", nullable = false)
    private Date updatedAt;
}
