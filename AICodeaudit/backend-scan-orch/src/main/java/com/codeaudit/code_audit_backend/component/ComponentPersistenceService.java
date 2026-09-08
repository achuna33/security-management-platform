package com.codeaudit.code_audit_backend.component;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.service.ComponentRiskService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.vulnintel.ComponentVersionAdvisor;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class ComponentPersistenceService {

    private final ProjectComponentRepository projectComponentRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final ProjectService projectService;
    private final AuditTaskRepository auditTaskRepository;

    @Transactional
    public void deleteByProjectId(Long projectId) {
        componentVulnerabilityRepository.deleteByProject_Id(projectId);
        projectComponentRepository.deleteByProject_Id(projectId);
    }

    @Transactional
    public void deleteByAuditTaskId(Long auditTaskId) {
        if (auditTaskId == null) {
            return;
        }
        componentVulnerabilityRepository.deleteByAuditTaskId(auditTaskId);
        projectComponentRepository.deleteByAuditTaskId(auditTaskId);
    }

    @Transactional
    public ComponentScanResult persistScan(
            Long projectId,
            Long auditTaskId,
            List<ResolvedDependency> dependencies,
            Map<ResolvedDependency, List<ComponentRiskFindingDTO>> findingsByDep,
            List<String> warnings) {
        Project project = projectService.getProjectEntityById(projectId);
        AuditTask auditTask = auditTaskRepository.findById(auditTaskId)
                .orElseThrow(() -> new IllegalStateException("Audit task not found: " + auditTaskId));

        deleteByAuditTaskId(auditTaskId);

        Map<String, Long> byEcosystem = new LinkedHashMap<String, Long>();
        int vulnCount = 0;
        Set<Long> vulnerableComponentIds = new HashSet<Long>();
        String dataSource = "local";

        for (ResolvedDependency dep : dependencies) {
            incrementEco(byEcosystem, dep.getEcosystem());
            ProjectComponent component = new ProjectComponent();
            component.setProject(project);
            component.setAuditTask(auditTask);
            component.setEcosystem(dep.getEcosystem());
            component.setPackageName(dep.getPackageName());
            component.setVersion(dep.getVersion());
            component.setScope(dep.getScope());
            component.setSourcePath(dep.getSourcePath());
            component.setDirect(dep.isDirect());
            component.setVersionResolved(dep.isVersionResolved());
            component.setResolutionConfidence(dep.getResolutionConfidence());
            component.setResolutionSource(dep.getResolutionSource());
            component.setDetectedTime(LocalDateTime.now());
            ProjectComponent savedComponent = projectComponentRepository.save(component);

            List<ComponentRiskFindingDTO> findings = findingsByDep.get(dep);
            if (findings == null || findings.isEmpty()) {
                continue;
            }
            vulnerableComponentIds.add(savedComponent.getId());
            for (ComponentRiskFindingDTO finding : findings) {
                ComponentVulnerability cv = new ComponentVulnerability();
                cv.setProject(project);
                cv.setAuditTask(auditTask);
                cv.setComponent(savedComponent);
                cv.setVulnId(finding.getVulnId());
                cv.setSeverity(finding.getSeverity());
                cv.setSummary(finding.getSummary());
                cv.setCvssScore(finding.getCvssScore());
                cv.setAffectedVersions(JSON.toJSONString(finding.getAffectedVersions()));
                cv.setDetailsUrl(finding.getDetailsUrl());
                cv.setDataSource(resolveDataSource(finding));
                cv.setMatchConfidence(resolveMatchConfidence(finding, dep.getVersion()));
                cv.setMatchStatus("matched");
                cv.setStatus("open");
                cv.setIntelEntryId(finding.getIntelEntryId());
                cv.setDetectedTime(LocalDateTime.now());
                componentVulnerabilityRepository.save(cv);
                vulnCount++;
                if ("online".equals(cv.getDataSource())) {
                    dataSource = "hybrid";
                }
            }
        }

        List<String> resultWarnings = warnings != null ? new ArrayList<String>(warnings) : new ArrayList<String>();
        String status = ComponentScanResult.STATUS_SUCCESS;
        if (!resultWarnings.isEmpty()) {
            status = ComponentScanResult.STATUS_PARTIAL;
        }

        return ComponentScanResult.builder()
                .status(status)
                .totalComponents(dependencies.size())
                .vulnerableComponents(vulnerableComponentIds.size())
                .totalComponentVulns(vulnCount)
                .dataSource(dataSource)
                .warnings(resultWarnings)
                .byEcosystem(byEcosystem)
                .build();
    }

    private void incrementEco(Map<String, Long> byEcosystem, String ecosystem) {
        if (!StringUtils.hasText(ecosystem)) {
            return;
        }
        Long count = byEcosystem.get(ecosystem);
        byEcosystem.put(ecosystem, count == null ? 1L : count + 1L);
    }

    private String resolveDataSource(ComponentRiskFindingDTO finding) {
        return finding.getDetailsUrl() != null && finding.getDetailsUrl().contains("osv.dev") ? "online" : "local";
    }

    private String resolveMatchConfidence(ComponentRiskFindingDTO finding, String version) {
        List<String> affected = finding.getAffectedVersions();
        if (affected == null || affected.isEmpty()) {
            return "low";
        }
        if (StringUtils.hasText(version) && ComponentVersionAdvisor.isVersionAffected(version, affected)) {
            return "high";
        }
        return "medium";
    }
}
