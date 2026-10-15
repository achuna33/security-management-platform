package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

/**
 * 组件忽略名单：命中组件的代码不进入 SAST 检测器扫描、调用图与 AI 审计
 * （SCA 组件清单与 CVE 比对不受影响，组件版本风险仍由 SCA 报告）。
 */
@Data
@Entity
@EntityListeners(AuditingEntityListener.class)
@Table(name = "component_ignore_rules",
        uniqueConstraints = @UniqueConstraint(name = "uk_component_ignore_rule",
                columnNames = {"ecosystem", "component_name"}))
public class ComponentIgnoreRule {

    /** 生态：MAVEN / NPM / GO / COMPOSER / ANY（ANY=全生态按名称匹配） */
    public static final String ECOSYSTEM_MAVEN = "MAVEN";
    public static final String ECOSYSTEM_NPM = "NPM";
    public static final String ECOSYSTEM_GO = "GO";
    public static final String ECOSYSTEM_COMPOSER = "COMPOSER";
    public static final String ECOSYSTEM_ANY = "ANY";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "ecosystem", nullable = false, length = 20)
    private String ecosystem;

    /**
     * 组件标识（多语言口径）：
     * MAVEN→artifactId（可写 group:artifactId，按 artifactId 匹配 jar 文件名）；
     * NPM→包名（含 @scope/name）；GO→模块路径（如 github.com/x/y）；COMPOSER→vendor/name。
     */
    @Column(name = "component_name", nullable = false, length = 255)
    private String componentName;

    /** 备注（忽略原因，如"内网 fork/误报过多"） */
    @Column(name = "remark", length = 500)
    private String remark;

    @Column(name = "enabled", nullable = false)
    private boolean enabled = true;

    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}
