package com.codeaudit.code_audit_backend.component;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class ComponentScanQueryService {

    private final ProjectComponentRepository projectComponentRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final ComponentScanIntelHelper componentScanIntelHelper;
    private final FindingTriageService findingTriageService;

    public Map<String, Object> getProjectComponentScan(Long projectId, Long auditTaskId) {
        return getProjectComponentScanByEngine(projectId, auditTaskId, null);
    }

    public Map<String, Object> getProjectComponentScanByEngine(
            Long projectId, Long auditTaskId, String engine) {
        Long resolvedTaskId = resolveTaskId(projectId, auditTaskId, engine);
        List<ProjectComponent> components = resolvedTaskId != null
                ? projectComponentRepository.findByAuditTaskId(resolvedTaskId)
                : StringUtils.hasText(engine)
                        ? Collections.<ProjectComponent>emptyList()
                        : projectComponentRepository.findByProject_Id(projectId);
        List<ComponentVulnerability> vulns = resolvedTaskId != null
                ? componentVulnerabilityRepository.findByAuditTaskId(resolvedTaskId)
                : StringUtils.hasText(engine)
                        ? Collections.<ComponentVulnerability>emptyList()
                        : componentVulnerabilityRepository.findByProject_Id(projectId);

        Map<Long, List<Map<String, Object>>> findingsByComponent = groupFindings(vulns);
        Set<Long> vulnerableIds = new HashSet<Long>();
        for (ComponentVulnerability v : vulns) {
            if (v.getComponent() != null && v.getComponent().getId() != null) {
                vulnerableIds.add(v.getComponent().getId());
            }
        }

        List<Map<String, Object>> componentRows = new ArrayList<Map<String, Object>>();
        for (ProjectComponent pc : components) {
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("id", pc.getId());
            row.put("ecosystem", pc.getEcosystem());
            row.put("packageName", pc.getPackageName());
            row.put("version", pc.getVersion());
            row.put("scope", pc.getScope());
            row.put("sourcePath", pc.getSourcePath());
            row.put("direct", pc.getDirect());
            row.put("versionResolved", pc.getVersionResolved());
            row.put("resolutionConfidence", pc.getResolutionConfidence());
            row.put("resolutionSource", pc.getResolutionSource());
            List<Map<String, Object>> findings = findingsByComponent.get(pc.getId());
            row.put("vulnCount", findings != null ? findings.size() : 0);
            row.put("findings", findings != null ? findings : new ArrayList<Map<String, Object>>());
            row.put("reachable", resolveComponentReachable(findings));
            componentRows.add(row);
        }

        Map<String, Object> response = new HashMap<String, Object>();
        response.put("projectId", projectId);
        response.put("taskId", resolvedTaskId);
        response.put("engine", StringUtils.hasText(engine) ? AnalysisEngineCodes.normalize(engine) : null);
        response.put("total", components.size());
        response.put("vulnerableCount", vulnerableIds.size());
        response.put("vulnCount", vulns.size());
        response.put("components", componentRows);
        response.put("warnings", mergeWarnings(resolvedTaskId));
        response.put("intelSnapshot", componentScanIntelHelper.snapshotOnly());
        return response;
    }

    public Map<String, Object> getProjectComponentScan(Long projectId, Long auditTaskId, String ecosystem) {
        Map<String, Object> response = getProjectComponentScan(projectId, auditTaskId);
        if (!StringUtils.hasText(ecosystem) || "all".equalsIgnoreCase(ecosystem.trim())) {
            return response;
        }
        String eco = ecosystem.trim();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> components = (List<Map<String, Object>>) response.get("components");
        if (components == null) {
            return response;
        }
        List<Map<String, Object>> filtered = new ArrayList<Map<String, Object>>();
        int vulnCount = 0;
        Set<Long> vulnerableIds = new HashSet<Long>();
        for (Map<String, Object> row : components) {
            if (!eco.equals(String.valueOf(row.get("ecosystem")))) {
                continue;
            }
            filtered.add(row);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> findings = (List<Map<String, Object>>) row.get("findings");
            if (findings != null && !findings.isEmpty()) {
                vulnerableIds.add((Long) row.get("id"));
                vulnCount += findings.size();
            }
        }
        response.put("components", filtered);
        response.put("total", filtered.size());
        response.put("vulnerableCount", vulnerableIds.size());
        response.put("vulnCount", vulnCount);
        return response;
    }

    private List<String> mergeWarnings(Long taskId) {
        List<String> merged = new ArrayList<String>();
        ComponentScanIntelHelper.IntelProbe probe = componentScanIntelHelper.probe();
        if (probe.getWarnings() != null) {
            merged.addAll(probe.getWarnings());
        }
        for (String warning : loadTaskScanWarnings(taskId)) {
            if (!merged.contains(warning)) {
                merged.add(warning);
            }
        }
        return merged;
    }

    private List<String> loadTaskScanWarnings(Long taskId) {
        if (taskId == null) {
            return Collections.emptyList();
        }
        AuditTask task = auditTaskRepository.findById(taskId).orElse(null);
        if (task == null || !StringUtils.hasText(task.getResultSummary())) {
            return Collections.emptyList();
        }
        try {
            JSONObject summary = JSON.parseObject(task.getResultSummary());
            JSONObject componentScan = summary.getJSONObject("componentScan");
            if (componentScan == null) {
                return Collections.emptyList();
            }
            JSONArray warnings = componentScan.getJSONArray("warnings");
            if (warnings == null || warnings.isEmpty()) {
                return Collections.emptyList();
            }
            List<String> result = new ArrayList<String>();
            for (int i = 0; i < warnings.size(); i++) {
                String warning = warnings.getString(i);
                if (StringUtils.hasText(warning)) {
                    result.add(warning);
                }
            }
            return result;
        } catch (Exception ex) {
            return Collections.emptyList();
        }
    }

    public Map<String, Object> getComponentSummary(Long projectId) {
        return getComponentSummary(projectId, null, null);
    }

    public Map<String, Object> getComponentSummary(Long projectId, Long auditTaskId, String engine) {
        Map<String, Object> summary = new HashMap<String, Object>();
        Long resolvedTaskId = resolveTaskId(projectId, auditTaskId, engine);
        if (resolvedTaskId != null) {
            summary.put("totalComponents", projectComponentRepository.countByAuditTaskId(resolvedTaskId));
            summary.put("totalComponentVulns", componentVulnerabilityRepository.countByAuditTaskId(resolvedTaskId));
            summary.put("vulnerableComponents",
                    componentVulnerabilityRepository.countDistinctComponentsByAuditTaskId(resolvedTaskId));
        } else if (StringUtils.hasText(engine)) {
            summary.put("totalComponents", 0L);
            summary.put("totalComponentVulns", 0L);
            summary.put("vulnerableComponents", 0L);
        } else {
            summary.put("totalComponents", projectComponentRepository.countByProject_Id(projectId));
            summary.put("totalComponentVulns", componentVulnerabilityRepository.countByProject_Id(projectId));
            summary.put("vulnerableComponents",
                    componentVulnerabilityRepository.countDistinctComponentsByProjectId(projectId));
        }
        summary.put("taskId", resolvedTaskId);
        return summary;
    }

    private Long resolveTaskId(Long projectId, Long auditTaskId) {
        return resolveTaskId(projectId, auditTaskId, null);
    }

    private Long resolveTaskId(Long projectId, Long auditTaskId, String engine) {
        if (auditTaskId != null) {
            AuditTask task = auditTaskRepository.findById(auditTaskId).orElse(null);
            if (task == null
                    || task.getProject() == null
                    || !projectId.equals(task.getProject().getId())
                    || (StringUtils.hasText(engine)
                    && !AnalysisEngineCodes.normalize(engine)
                    .equals(AnalysisEngineCodes.normalize(task.getEngine())))) {
                return null;
            }
            return task.getId();
        }
        if (projectId == null) {
            return null;
        }
        if (StringUtils.hasText(engine)) {
            AuditTask latest = auditTaskRepository
                    .findTopByProjectIdAndEngineAndStatusOrderByEndTimeDescIdDesc(
                            projectId,
                            AnalysisEngineCodes.normalize(engine),
                            AuditTask.TaskStatus.success)
                    .orElse(null);
            return latest != null ? latest.getId() : null;
        }
        AuditTask latest = auditTaskRepository
                .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(projectId, AuditTask.TaskStatus.success)
                .orElse(null);
        return latest != null ? latest.getId() : null;
    }

    private Map<Long, List<Map<String, Object>>> groupFindings(List<ComponentVulnerability> vulns) {
        Map<Long, List<Map<String, Object>>> grouped = new HashMap<Long, List<Map<String, Object>>>();
        for (ComponentVulnerability v : vulns) {
            Long componentId = v.getComponent() != null ? v.getComponent().getId() : null;
            if (componentId == null) {
                continue;
            }
            List<Map<String, Object>> list = grouped.get(componentId);
            if (list == null) {
                list = new ArrayList<Map<String, Object>>();
                grouped.put(componentId, list);
            }
            Map<String, Object> finding = new HashMap<String, Object>();
            finding.put("vulnId", v.getVulnId());
            finding.put("id", v.getId());
            finding.put("status", v.getStatus());
            finding.put("severity", v.getSeverity());
            finding.put("summary", v.getSummary());
            finding.put("cvssScore", v.getCvssScore());
            finding.put("detailsUrl", v.getDetailsUrl());
            finding.put("dataSource", v.getDataSource());
            finding.put("matchConfidence", v.getMatchConfidence());
            finding.put("reachable", v.getReachable());
            finding.put("vulnerabilityId", v.getVulnerabilityId());
            finding.put("aiAuditResult", v.getAiAuditResult());
            finding.put("aiAuditConclusion", v.getAiAuditConclusion());
            finding.put("findingId", v.getFindingId());
            finding.put("diffStatus", v.getDiffStatus());
            if (v.getFindingId() != null) {
                finding.put("vulnNo", com.codeaudit.code_audit_backend.finding.VulnNumberGenerator
                        .format("SCA", v.getFindingId()));
                com.codeaudit.code_audit_backend.dto.ProjectFindingDTO registry =
                        findingTriageService.resolveFindingDto(v.getFindingId());
                if (registry != null) {
                    finding.put("aiSuggestedStatus", registry.getAiSuggestedStatus());
                    if (StringUtils.hasText(registry.getVulnNo())) {
                        finding.put("vulnNo", registry.getVulnNo());
                    }
                }
            }
            if (StringUtils.hasText(v.getAffectedVersions())) {
                try {
                    finding.put("affectedVersions", JSON.parseArray(v.getAffectedVersions()));
                } catch (Exception ex) {
                    finding.put("affectedVersions", v.getAffectedVersions());
                }
            }
            list.add(finding);
        }
        return grouped;
    }

    private Boolean resolveComponentReachable(List<Map<String, Object>> findings) {
        if (findings == null || findings.isEmpty()) {
            return null;
        }
        for (Map<String, Object> finding : findings) {
            Object reachable = finding.get("reachable");
            if (reachable instanceof Boolean) {
                return (Boolean) reachable;
            }
        }
        return null;
    }
}
