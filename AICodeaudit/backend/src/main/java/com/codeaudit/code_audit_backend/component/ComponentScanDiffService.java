package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class ComponentScanDiffService {

    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final AuditTaskRepository auditTaskRepository;

    public Map<String, Object> diff(Long projectId, Long baseTaskId, Long targetTaskId) {
        if (baseTaskId == null || targetTaskId == null) {
            throw new ComponentScanDiffException(400, "baseTaskId 与 targetTaskId 均必填");
        }
        if (baseTaskId.equals(targetTaskId)) {
            throw new ComponentScanDiffException(400, "baseTaskId 与 targetTaskId 不能相同");
        }
        AuditTask baseTask = resolveSuccessTask(projectId, baseTaskId);
        AuditTask targetTask = resolveSuccessTask(projectId, targetTaskId);
        if (!AnalysisEngineCodes.normalize(baseTask.getEngine())
                .equals(AnalysisEngineCodes.normalize(targetTask.getEngine()))) {
            throw new ComponentScanDiffException(400, "仅支持比较同一分析引擎的扫描任务");
        }

        Map<String, Map<String, Object>> baseKeys = indexVulns(
                componentVulnerabilityRepository.findByAuditTaskId(baseTask.getId()));
        Map<String, Map<String, Object>> targetKeys = indexVulns(
                componentVulnerabilityRepository.findByAuditTaskId(targetTask.getId()));

        List<Map<String, Object>> added = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> fixed = new ArrayList<Map<String, Object>>();

        for (Map.Entry<String, Map<String, Object>> entry : targetKeys.entrySet()) {
            if (!baseKeys.containsKey(entry.getKey())) {
                added.add(entry.getValue());
            }
        }
        for (Map.Entry<String, Map<String, Object>> entry : baseKeys.entrySet()) {
            if (!targetKeys.containsKey(entry.getKey())) {
                fixed.add(entry.getValue());
            }
        }

        Set<String> intersection = new HashSet<String>(baseKeys.keySet());
        intersection.retainAll(targetKeys.keySet());

        Map<String, Object> response = new HashMap<String, Object>();
        response.put("projectId", projectId);
        response.put("baseTaskId", baseTaskId);
        response.put("targetTaskId", targetTaskId);
        response.put("addedCount", added.size());
        response.put("fixedCount", fixed.size());
        response.put("unchangedCount", intersection.size());
        response.put("added", added);
        response.put("fixed", fixed);
        return response;
    }

    private AuditTask resolveSuccessTask(Long projectId, Long taskId) {
        AuditTask task = auditTaskRepository.findById(taskId)
                .orElseThrow(() -> new ComponentScanDiffException(404, "任务不存在: " + taskId));
        if (task.getProject() == null || !projectId.equals(task.getProject().getId())) {
            throw new ComponentScanDiffException(404, "任务不属于该项目");
        }
        if (task.getStatus() != AuditTask.TaskStatus.success) {
            throw new ComponentScanDiffException(409, "任务尚未成功完成: " + taskId);
        }
        return task;
    }

    private Map<String, Map<String, Object>> indexVulns(List<ComponentVulnerability> vulns) {
        Map<String, Map<String, Object>> indexed = new LinkedHashMap<String, Map<String, Object>>();
        for (ComponentVulnerability v : vulns) {
            String key = buildKey(v);
            indexed.put(key, toRow(v));
        }
        return indexed;
    }

    private String buildKey(ComponentVulnerability v) {
        ProjectComponent component = v.getComponent();
        String eco = component != null && StringUtils.hasText(component.getEcosystem())
                ? component.getEcosystem() : "";
        String pkg = component != null && StringUtils.hasText(component.getPackageName())
                ? component.getPackageName() : "";
        String version = component != null && StringUtils.hasText(component.getVersion())
                ? component.getVersion() : "";
        return eco + "|" + pkg + "|" + version + "|" + v.getVulnId();
    }

    private Map<String, Object> toRow(ComponentVulnerability v) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("id", v.getId());
        row.put("vulnId", v.getVulnId());
        row.put("severity", v.getSeverity());
        row.put("summary", v.getSummary());
        row.put("status", v.getStatus());
        row.put("matchConfidence", v.getMatchConfidence());
        if (v.getComponent() != null) {
            row.put("ecosystem", v.getComponent().getEcosystem());
            row.put("packageName", v.getComponent().getPackageName());
            row.put("version", v.getComponent().getVersion());
            row.put("resolutionConfidence", v.getComponent().getResolutionConfidence());
        }
        return row;
    }

    public static class ComponentScanDiffException extends RuntimeException {
        private final int status;

        public ComponentScanDiffException(int status, String message) {
            super(message);
            this.status = status;
        }

        public int getStatus() {
            return status;
        }
    }
}
