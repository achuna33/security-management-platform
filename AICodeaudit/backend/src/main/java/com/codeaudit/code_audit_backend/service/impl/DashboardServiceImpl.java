package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.DashboardStatsDTO;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.DashboardService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class DashboardServiceImpl implements DashboardService {

    private final ProjectRepository projectRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final VulnerabilityRepository vulnerabilityRepository;

    @Override
    public DashboardStatsDTO getDashboardStats() {
        DashboardStatsDTO stats = new DashboardStatsDTO();
        
        stats.setTotalProjects(projectRepository.count());
        stats.setActiveProjects(projectRepository.countByStatus(Project.ProjectStatus.active));

        stats.setTotalAuditTasks(auditTaskRepository.count());
        stats.setCompletedTasks(auditTaskRepository.countByStatus(AuditTask.TaskStatus.success));
        
        // 漏洞统计（权威值大写；countBySeverity 大小写不敏感，兼容存量小写行）
        stats.setTotalVulnerabilities(vulnerabilityRepository.count());
        stats.setCriticalSeverityVulnerabilities(vulnerabilityRepository.countBySeverityIgnoreCase("CRITICAL"));
        stats.setHighSeverityVulnerabilities(vulnerabilityRepository.countBySeverityIgnoreCase("HIGH"));
        stats.setMediumSeverityVulnerabilities(vulnerabilityRepository.countBySeverityIgnoreCase("MEDIUM"));
        stats.setLowSeverityVulnerabilities(vulnerabilityRepository.countBySeverityIgnoreCase("LOW"));
        
        return stats;
    }
}