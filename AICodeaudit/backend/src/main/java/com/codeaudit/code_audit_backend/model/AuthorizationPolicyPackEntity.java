package com.codeaudit.code_audit_backend.model;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.Table;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 项目授权政策包（authorization-policy-pack/1）持久化。
 * 每次上传插入新行并停用旧行，历史行即审计日志（who/when/digest 不可变）。
 * 缺批准方或环境的包不会写入本表（服务端校验前置）。
 */
@Data
@Entity
@Table(name = "authorization_policy_pack", indexes = {
        @Index(name = "idx_authz_policy_project", columnList = "projectId,id")
})
public class AuthorizationPolicyPackEntity {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Long projectId;

    @Column(nullable = false, length = 128)
    private String policyId;

    @Column(nullable = false, length = 64)
    private String policyVersion;

    /** PROD / STAGING / TEST。 */
    @Column(nullable = false, length = 16)
    private String environment;

    @Column(nullable = false, length = 128)
    private String approver;

    @Column(nullable = false, length = 64)
    private String approvedAt;

    @Column(nullable = false, columnDefinition = "LONGTEXT")
    private String packJson;

    @Column(nullable = false, length = 128)
    private String packDigest;

    @Column(nullable = false)
    private Boolean active;

    @Column(length = 128)
    private String createdBy;

    @Column(nullable = false)
    private LocalDateTime createdAt;
}
