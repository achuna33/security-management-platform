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
        
        // 项目统计
        stats.setTotalProjects(projectRepository.count());
        stats.setActiveProjects(projectRepository.findAll().stream()
                .filter(project -> project.getStatus() == Project.ProjectStatus.active)
                .count());
        
        // 审计任务统计
        stats.setTotalAuditTasks(auditTaskRepository.count());
        stats.setCompletedTasks(auditTaskRepository.findAll().stream()
                .filter(task -> task.getStatus() == AuditTask.TaskStatus.success)
                .count());
        
        // 漏洞统计
        stats.setTotalVulnerabilities(vulnerabilityRepository.count());
        stats.setHighSeverityVulnerabilities(vulnerabilityRepository.findBySeverity("high").size());
        stats.setMediumSeverityVulnerabilities(vulnerabilityRepository.findBySeverity("medium").size());
        stats.setLowSeverityVulnerabilities(vulnerabilityRepository.findBySeverity("low").size());
        
        return stats;
    }
}