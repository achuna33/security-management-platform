package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

/**
 * 补码内容库-方法块索引。同一方法 1 行 canonical + N 行 variant;
 * 全部行共享同一 content_key(正文在制品层 blob,不复制)。
 */
@Data
@Entity
@Table(name = "method_block")
@EntityListeners(AuditingEntityListener.class)
public class CodeStoreMethodBlock {

    public static final String KIND_CANONICAL = "canonical";
    public static final String KIND_VARIANT = "variant";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "file_uuid", nullable = false, length = 64)
    private String fileUuid;

    @Column(name = "file_id", nullable = false)
    private Long fileId;

    @Column(name = "entry_path", nullable = false, length = 1024)
    private String entryPath;

    @Column(name = "language", nullable = false, length = 32)
    private String language;

    @Column(name = "signature", nullable = false, length = 1024)
    private String signature;

    @Column(name = "signature_kind", nullable = false, length = 16)
    private String signatureKind;

    @Column(name = "signature_hash", nullable = false, length = 64)
    private String signatureHash;

    /** 类 FQN(Java) / 完整包路径(Go)。 */
    @Column(name = "owner_name", length = 512)
    private String ownerName;

    @Column(name = "start_line", nullable = false)
    private Integer startLine;

    @Column(name = "end_line", nullable = false)
    private Integer endLine;

    /** blob 键(方法体正文 sha256);canonical/variant 共享同键。 */
    @Column(name = "content_key", nullable = false, length = 64)
    private String contentKey;

    @Column(name = "content_bytes", nullable = false)
    private Integer contentBytes = 0;

    /** G6 预留:值依赖相关方法提示。 */
    @Column(name = "related_hint", length = 1024)
    private String relatedHint;

    @CreatedDate
    @Column(name = "created_at", nullable = false, updatable = false)
    private Date createdAt;
}
