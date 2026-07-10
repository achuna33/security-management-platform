package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "sast_rules")
@EntityListeners(AuditingEntityListener.class)
public class SastRule {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * 规则名称
     */
    @Column(name = "rule_name", nullable = false, unique = true, length = 100)
    private String ruleName;

    /**
     * 规则描述
     */
    @Column(name = "rule_description", length = 500)
    private String ruleDescription;

    /**
     * 严重程度
     */
    @Column(name = "severity", nullable = false, length = 20)
    private String severity;

    /**
     * 规则类型
     */
    @Column(name = "rule_type", nullable = false, length = 50)
    private String ruleType;

    /**
     * 规则模式
     */
    @Column(name = "pattern", nullable = false, length = 1000)
    private String pattern;

    /**
     * 单条规则调用链返回的原始路径数上限；为空或小于等于 0 时使用全局 scan.sast.call-chain-limit。
     */
    @Column(name = "call_chain_limit")
    private Integer callChainLimit;

    /**
     * 是否启用
     */
    @Column(name = "enabled", nullable = false)
    private boolean enabled = true;

    /**
     * 创建时间
     */
    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    /**
     * 更新时间
     */
    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}
