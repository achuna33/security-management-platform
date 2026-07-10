package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class FindingDiffService {

    private final FindingFingerprintService fingerprintService;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final ProjectFindingRepository projectFindingRepository;
    private final AuditTaskRepository auditTaskRepository;

    public Map<String, Object> diff(Long projectId, Long baseTaskId, Long targetTaskId) {
        if (baseTaskId == null || targetTaskId == null) {
            throw new FindingDiffException(400, "baseTaskId 与 targetTaskId 均必填");
        }
        if (baseTaskId.equals(targetTaskId)) {
            throw new FindingDiffException(400, "baseTaskId 与 targetTaskId 不能相同");
        }
        resolveSuccessTask(projectId, baseTaskId);
        resolveSuccessTask(projectId, targetTaskId);

        Map<String, Map<String, Object>> baseIndex = indexTask(projectId, baseTaskId);
        Map<String, Map<String, Object>> targetIndex = indexTask(projectId, targetTaskId);

        List<Map<String, Object>> added = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> fixed = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> regressed = new ArrayList<Map<String, Object>>();
        int unchanged = 0;

        for (Map.Entry<String, Map<String, Object>> entry : targetIndex.entrySet()) {
            if (!baseIndex.containsKey(entry.getKey())) {
                added.add(entry.getValue());
            } else {
                Map<String, Object> baseRow = baseIndex.get(entry.getKey());
                Map<String, Object> targetRow = entry.getValue();
                if ("regressed".equals(targetRow.get("diffStatus"))) {
                    Map<String, Object> regressedRow = new HashMap<String, Object>(targetRow);
                    regressedRow.put("previousStatus", baseRow.get("status"));
                    regressed.add(regressedRow);
                } else {
                    unchanged++;
                }
            }
        }

        for (Map.Entry<String, Map<String, Object>> entry : baseIndex.entrySet()) {
            if (!targetIndex.containsKey(entry.getKey())) {
                fixed.add(entry.getValue());
            }
        }

        int opsClosedStillAbsent = 0;
        for (Map<String, Object> row : fixed) {
            Object findingId = row.get("findingId");
            if (findingId instanceof Long) {
                projectFindingRepository.findById((Long) findingId).ifPresent(finding -> {
                    // counted below via stream
                });
            }
        }
        for (Map<String, Object> row : fixed) {
            Object findingId = row.get("findingId");
            if (findingId instanceof Long) {
                boolean closed = projectFindingRepository.findById((Long) findingId)
                        .map(f -> FindingStatus.isClosedStatus(f.getStatus()))
                        .orElse(false);
                if (closed) {
                    opsClosedStillAbsent++;
                }
            }
        }

        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("added", added.size());
        summary.put("fixed", fixed.size());
        summary.put("regressed", regressed.size());
        summary.put("unchanged", unchanged);
        summary.put("opsClosedStillAbsent", opsClosedStillAbsent);

        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("projectId", projectId);
        response.put("baseTaskId", baseTaskId);
        response.put("targetTaskId", targetTaskId);
        response.put("summary", summary);
        response.put("added", added);
        response.put("fixed", fixed);
        response.put("regressed", regressed);
        return response;
    }

    public Map<String, Object> diffFromPrevious(Long projectId, Long targetTaskId) {
        AuditTask previous = auditTaskRepository
                .findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
                        projectId, AuditTask.TaskStatus.success, targetTaskId)
                .orElse(null);
        if (previous == null) {
            Map<String, Object> empty = new LinkedHashMap<String, Object>();
            Map<String, Object> summary = new LinkedHashMap<String, Object>();
            summary.put("added", 0);
            summary.put("fixed", 0);
            summary.put("regressed", 0);
            summary.put("unchanged", 0);
            empty.put("summary", summary);
            return empty;
        }
        return diff(projectId, previous.getId(), targetTaskId);
    }

    private Map<String, Map<String, Object>> indexTask(Long projectId, Long taskId) {
        Map<String, Map<String, Object>> indexed = new LinkedHashMap<String, Map<String, Object>>();
        for (Vulnerability v : vulnerabilityRepository.findByAuditTaskId(taskId)) {
            String key = fingerprintService.sastFingerprint(projectId, v);
            indexed.put(key, toSastRow(v, key));
        }
        for (ComponentVulnerability cv : componentVulnerabilityRepository.findByAuditTaskId(taskId)) {
            String key = fingerprintService.scaFingerprint(projectId, cv);
            indexed.put(key, toScaRow(cv, key));
        }
        return indexed;
    }

    private Map<String, Object> toSastRow(Vulnerability v, String fingerprint) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("findingId", v.getFindingId());
        row.put("kind", "sast");
        row.put("fingerprint", fingerprint);
        row.put("id", v.getId());
        row.put("severity", v.getSeverity());
        row.put("status", v.getStatus());
        row.put("diffStatus", v.getDiffStatus());
        row.put("file", v.getFile());
        row.put("line", v.getLine());
        row.put("type", v.getType());
        return row;
    }

    private Map<String, Object> toScaRow(ComponentVulnerability cv, String fingerprint) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("findingId", cv.getFindingId());
        row.put("kind", "sca");
        row.put("fingerprint", fingerprint);
        row.put("id", cv.getId());
        row.put("severity", cv.getSeverity());
        row.put("status", cv.getStatus());
        row.put("diffStatus", cv.getDiffStatus());
        row.put("vulnId", cv.getVulnId());
        if (cv.getComponent() != null) {
            row.put("packageName", cv.getComponent().getPackageName());
            row.put("version", cv.getComponent().getVersion());
        }
        return row;
    }

    private AuditTask resolveSuccessTask(Long projectId, Long taskId) {
        AuditTask task = auditTaskRepository.findById(taskId)
                .orElseThrow(() -> new FindingDiffException(404, "任务不存在: " + taskId));
        if (task.getProject() == null || !projectId.equals(task.getProject().getId())) {
            throw new FindingDiffException(404, "任务不属于该项目");
        }
        if (task.getStatus() != AuditTask.TaskStatus.success) {
            throw new FindingDiffException(409, "任务尚未成功完成: " + taskId);
        }
        return task;
    }

    public static class FindingDiffException extends RuntimeException {
        private final int status;

        public FindingDiffException(int status, String message) {
            super(message);
            this.status = status;
        }

        public int getStatus() {
            return status;
        }
    }
}
