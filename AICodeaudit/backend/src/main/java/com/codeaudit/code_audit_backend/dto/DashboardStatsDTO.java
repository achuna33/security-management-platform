package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class DashboardStatsDTO {
    private long totalProjects;
    private long activeProjects;
    private long totalAuditTasks;
    private long completedTasks;
    private long totalVulnerabilities;
    private long criticalSeverityVulnerabilities;
    private long highSeverityVulnerabilities;
    private long mediumSeverityVulnerabilities;
    private long lowSeverityVulnerabilities;
}