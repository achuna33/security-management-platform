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
 * Git 分支列表缓存表。
 * 以仓库 URL 为键缓存分支列表（JSON 数组字符串），减少对远端 Git 的 ls-remote 调用。
 * 有效期由 env_variables 表中的 Branches_Overtime 字段控制（秒，默认 3600）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "git_branch_cache",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_git_branch_cache_url",
                columnNames = {"repository_url"}))
public class GitBranchCache {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Git 仓库地址（不含凭证，用作缓存键） */
    @Column(name = "repository_url", nullable = false, length = 500)
    private String repositoryUrl;

    /** 分支列表，JSON 数组格式，如 ["main","dev","feature/x"] */
    @Column(name = "branches", nullable = false, columnDefinition = "TEXT")
    private String branches;

    @Column(name = "last_update_time")
    @Builder.Default
    private LocalDateTime lastUpdateTime = LocalDateTime.now();

    /** 过期时间，超过此时间视为缓存失效 */
    @Column(name = "expire_time", nullable = false)
    private LocalDateTime expireTime;
}
