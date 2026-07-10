package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.CodeLocation;
import com.codeaudit.code_audit_backend.audit.taint.TaintVulnerability;
import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * 基础规则类
 * 提供规则的通用实现
 */
public abstract class BaseRule implements Rule {
    private final String id;
    private final String name;
    private final String description;
    private final String type;
    private final String severity;
    private boolean enabled;

    public BaseRule(String name, String description, String type, String severity) {
        this.id = UUID.randomUUID().toString();
        this.name = name;
        this.description = description;
        this.type = type;
        this.severity = severity;
        this.enabled = true;
    }

    @Override
    public String getId() {
        return id;
    }

    @Override
    public String getName() {
        return name;
    }

    @Override
    public String getDescription() {
        return description;
    }

    @Override
    public String getType() {
        return type;
    }

    @Override
    public String getSeverity() {
        return severity;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    @Override
    public List<TaintVulnerability> execute(TaintVariable variable) {
        List<TaintVulnerability> vulnerabilities = new ArrayList<>();

        if (matches(variable)) {
            TaintVulnerability vulnerability = TaintVulnerability.builder()
                    .id(UUID.randomUUID().toString())
                    .type(getType())
                    .description(getDescription())
                    .severity(getSeverity())
                    .status("open")
                    .detectedTime(LocalDateTime.now())
                    .recommendation(getRecommendation())
                    .source(variable.getSource())
                    .location(variable.getLocation() != null ? variable.getLocation() : CodeLocation.builder().build())
                    .impact(getImpact())
                    .build();

            vulnerabilities.add(vulnerability);
        }

        return vulnerabilities;
    }

    @Override
    public abstract boolean matches(TaintVariable variable);

    @Override
    public abstract String getRecommendation();

    /**
     * 获取漏洞影响
     * @return 影响描述
     */
    protected String getImpact() {
        switch (getSeverity()) {
            case "CRITICAL":
                return "系统完全 compromise，数据泄露，服务中断";
            case "HIGH":
                return "系统部分 compromise，数据泄露，服务中断";
            case "MEDIUM":
                return "数据泄露，权限提升，服务降级";
            case "LOW":
                return "信息泄露，轻微服务问题";
            default:
                return "潜在安全影响";
        }
    }
}
