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
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import java.time.LocalDateTime;

/**
 * 仓库分支最后提交信息缓存表。
 * 用于快速判断某分支自上次扫描以来是否有新提交，从而决定是否需要刷新文件缓存。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "repository_branch_cache",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_repo_branch",
                columnNames = {"repository_id", "branch_name"}))
public class RepositoryBranchCache {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "repository_id", nullable = false)
    private Long repositoryId;

    @Column(name = "branch_name", nullable = false, length = 100)
    private String branchName;

    @Column(name = "last_commit_hash", nullable = false, length = 100)
    private String lastCommitHash;

    @Column(name = "last_commit_time", nullable = false)
    private LocalDateTime lastCommitTime;

    @Column(name = "cache_time")
    @Builder.Default
    private LocalDateTime cacheTime = LocalDateTime.now();
}
