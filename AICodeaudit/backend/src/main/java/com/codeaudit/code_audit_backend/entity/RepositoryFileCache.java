package com.codeaudit.code_audit_backend.entity;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import java.time.LocalDateTime;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * 仓库文件/目录元数据缓存表。
 * 每条记录对应一个仓库特定分支下的一个文件或目录。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "repository_file_cache",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_repo_branch_path",
                columnNames = {"repository_id", "branch", "path_hash"}))
public class RepositoryFileCache {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "repository_id", nullable = false)
    private Long repositoryId;

    @Column(name = "branch", nullable = false, length = 100)
    private String branch;

    /** 相对于仓库根目录的完整路径 */
    @Column(name = "path", nullable = false, length = 2000)
    private String path;

    /** path 的 SHA-256（用于唯一索引，避免超长联合索引） */
    @Column(name = "path_hash", nullable = false, length = 64)
    private String pathHash;

    /** file 或 directory */
    @Column(name = "type", nullable = false, length = 20)
    private String type;

    @Column(name = "name", nullable = false, length = 255)
    private String name;

    @Column(name = "size")
    private Long size;

    @Column(name = "last_commit_hash", length = 100)
    private String lastCommitHash;

    @Column(name = "last_commit_message", length = 500)
    private String lastCommitMessage;

    @Column(name = "last_commit_author", length = 255)
    private String lastCommitAuthor;

    @Column(name = "last_commit_time")
    private LocalDateTime lastCommitTime;

    /** 文件内容 SHA-256 哈希，用于去重判断内容是否变化 */
    @Column(name = "content_hash", length = 64)
    private String contentHash;

    /** fresh / stale */
    @Column(name = "cache_status", length = 20)
    @Builder.Default
    private String cacheStatus = "fresh";

    @Column(name = "create_time")
    @Builder.Default
    private LocalDateTime createTime = LocalDateTime.now();

    @Column(name = "update_time")
    @Builder.Default
    private LocalDateTime updateTime = LocalDateTime.now();

    @PrePersist
    @PreUpdate
    private void normalizePathHash() {
        this.pathHash = sha256Hex(this.path);
    }

    private String sha256Hex(String input) {
        String value = input == null ? "" : input;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (int i = 0; i < digest.length; i++) {
                sb.append(String.format("%02x", digest[i]));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            // Java 8 标准环境应始终支持 SHA-256；极端情况下退化为简化哈希
            return Integer.toHexString(value.hashCode());
        }
    }
}
