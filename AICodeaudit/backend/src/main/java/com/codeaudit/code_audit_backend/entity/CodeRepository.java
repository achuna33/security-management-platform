package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.time.LocalDateTime;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * 代码仓库实体类
 * 以系统名称为键值，一个系统可以拥有多个仓库地址
 * 同一个系统中不允许有重复的git地址
 */
@Data
@Entity
@Table(name = "code_repositories", uniqueConstraints = {
        @UniqueConstraint(name = "uk_system_url", columnNames = { "system_name", "repository_url_hash" })
}, indexes = {
        @Index(name = "idx_system_name", columnList = "system_name"),
        @Index(name = "idx_status", columnList = "status")
})
@EntityListeners(AuditingEntityListener.class)
public class CodeRepository {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * 系统名称（键值）
     * 用于分组管理仓库，与系统管理中的系统独立
     */
    @Column(name = "system_name", nullable = false, length = 100)
    private String systemName;

    /**
     * 仓库名称
     */
    @Column(name = "repository_name", nullable = false, length = 255)
    private String repositoryName;

    /**
     * 仓库地址
     * 同一个系统中不允许重复
     */
    @Column(name = "repository_url", nullable = false, length = 255)
    private String repositoryUrl;

    /**
     * repositoryUrl 的 SHA-256（用于唯一索引，避免 URL 长度/字符集带来的索引超长）
     */
    @Column(name = "repository_url_hash", nullable = false, length = 64)
    private String repositoryUrlHash;

    /**
     * 仓库类型 (git/svn)
     */
    @Column(name = "repository_type", nullable = false, length = 20)
    private String repositoryType = "git";

    /**
     * 仓库描述
     */
    @Column(name = "description", columnDefinition = "TEXT")
    private String description;

    /**
     * 默认分支
     */
    @Column(name = "branch", length = 255)
    private String branch = "main";

    /**
     * 关联的凭证ID
     */
    @Column(name = "credential_id")
    private Long credentialId;

    /**
     * 状态 (active/inactive/error)
     */
    @Column(name = "status", length = 20)
    private String status = "active";

    /**
     * 最后同步时间
     */
    @Column(name = "last_sync_time")
    private LocalDateTime lastSyncTime;

    /**
     * 最后同步状态 (success/failure/pending)
     */
    @Column(name = "last_sync_status", length = 20)
    private String lastSyncStatus;

    /**
     * 最后提交哈希
     */
    @Column(name = "last_commit_hash", length = 100)
    private String lastCommitHash;

    /**
     * 最后提交信息
     */
    @Column(name = "last_commit_message", columnDefinition = "TEXT")
    private String lastCommitMessage;

    /**
     * 最后提交作者
     */
    @Column(name = "last_commit_author", length = 255)
    private String lastCommitAuthor;

    /**
     * 最后提交时间
     */
    @Column(name = "last_commit_time")
    private LocalDateTime lastCommitTime;

    /**
     * 创建时间
     */
    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private LocalDateTime createTime;

    /**
     * 更新时间
     */
    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private LocalDateTime updateTime;

    @PrePersist
    @PreUpdate
    protected void normalizeRepositoryUrlHash() {
        this.repositoryUrlHash = sha256Hex(this.repositoryUrl);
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
            return Integer.toHexString(value.hashCode());
        }
    }

    /**
     * 获取仓库类型的枚举值
     */
    public RepositoryType getRepositoryTypeEnum() {
        return RepositoryType.fromValue(repositoryType);
    }

    /**
     * 设置仓库类型的枚举值
     */
    public void setRepositoryTypeEnum(RepositoryType type) {
        this.repositoryType = type != null ? type.getValue() : "git";
    }

    /**
     * 获取状态的枚举值
     */
    public RepositoryStatus getStatusEnum() {
        return RepositoryStatus.fromValue(status);
    }

    /**
     * 设置状态的枚举值
     */
    public void setStatusEnum(RepositoryStatus status) {
        this.status = status != null ? status.getValue() : "active";
    }

    /**
     * 仓库类型枚举
     */
    public enum RepositoryType {
        GIT("git", "Git"),
        SVN("svn", "SVN");

        private final String value;
        private final String label;

        RepositoryType(String value, String label) {
            this.value = value;
            this.label = label;
        }

        public String getValue() {
            return value;
        }

        public String getLabel() {
            return label;
        }

        public static RepositoryType fromValue(String value) {
            for (RepositoryType type : values()) {
                if (type.value.equalsIgnoreCase(value)) {
                    return type;
                }
            }
            return GIT;
        }
    }

    /**
     * 仓库状态枚举
     */
    public enum RepositoryStatus {
        ACTIVE("active", "活跃"),
        INACTIVE("inactive", "非活跃"),
        ERROR("error", "错误");

        private final String value;
        private final String label;

        RepositoryStatus(String value, String label) {
            this.value = value;
            this.label = label;
        }

        public String getValue() {
            return value;
        }

        public String getLabel() {
            return label;
        }

        public static RepositoryStatus fromValue(String value) {
            for (RepositoryStatus status : values()) {
                if (status.value.equalsIgnoreCase(value)) {
                    return status;
                }
            }
            return ACTIVE;
        }
    }
}
