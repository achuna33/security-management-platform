package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.FindingActivityLog;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class FindingDiffService {

    private static final String COMPARISON_ADDED = "added";
    private static final String COMPARISON_FIXED = "fixed";
    private static final String COMPARISON_UNCHANGED = "unchanged";
    private static final String LIFECYCLE_FIRST_SEEN = "first_seen";
    private static final String LIFECYCLE_REGRESSED = "regressed";
    private static final String LIFECYCLE_ACTIVE = "active";
    private static final String LIFECYCLE_RESOLVED = "resolved";
    private static final String LIFECYCLE_ABSENT = "absent";

    private final FindingFingerprintService fingerprintService;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final SecurityAgentFindingRepository securityAgentFindingRepository;
    private final ProjectFindingRepository projectFindingRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final FindingActivityLogRepository findingActivityLogRepository;
    private final ObjectMapper objectMapper;
    private final FindingDiffResultCache diffResultCache;

    public Map<String, Object> diff(Long projectId, Long baseTaskId, Long targetTaskId) {
        if (baseTaskId == null || targetTaskId == null) {
            throw new FindingDiffException(400, "baseTaskId 与 targetTaskId 均必填");
        }
        if (baseTaskId.equals(targetTaskId)) {
            throw new FindingDiffException(400, "baseTaskId 与 targetTaskId 不能相同");
        }
        AuditTask baseTask = resolveSuccessTask(projectId, baseTaskId);
        AuditTask targetTask = resolveSuccessTask(projectId, targetTaskId);
        if (!AnalysisEngineCodes.normalize(baseTask.getEngine())
                .equals(AnalysisEngineCodes.normalize(targetTask.getEngine()))) {
            throw new FindingDiffException(400, "仅支持比较同一分析引擎的扫描任务");
        }
        Map<String, Object> cached = diffResultCache.get(projectId, baseTaskId, targetTaskId);
        if (cached != null) {
            return cached;
        }

        Map<String, Map<String, Object>> baseIndex = indexTask(projectId, baseTaskId);
        Map<String, Map<String, Object>> targetIndex = indexTask(projectId, targetTaskId);

        List<Map<String, Object>> added = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> fixed = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> regressed = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> changes = new ArrayList<Map<String, Object>>();
        Map<Long, ProjectFinding> findingIndex = loadFindingIndex(baseIndex, targetIndex);
        LifecycleActivityIndex lifecycleActivity = loadLifecycleActivity(targetTaskId);

        int comparisonAdded = 0;
        int comparisonFixed = 0;
        int comparisonUnchanged = 0;
        int lifecycleFirstSeen = 0;
        int lifecycleRegressed = 0;
        int lifecycleActive = 0;
        int lifecycleResolved = 0;
        int lifecycleAbsent = 0;
        int unchanged = 0;

        for (Map.Entry<String, Map<String, Object>> entry : targetIndex.entrySet()) {
            Map<String, Object> targetRow = entry.getValue();
            Map<String, Object> baseRow = baseIndex.get(entry.getKey());
            String comparisonStatus = baseRow == null ? COMPARISON_ADDED : COMPARISON_UNCHANGED;
            ProjectFinding finding = resolveFinding(targetRow, findingIndex);
            String lifecycleStatus = resolveTargetLifecycle(targetRow, finding, targetTaskId);
            Map<String, Object> change = enrich(
                    targetRow, comparisonStatus, lifecycleStatus,
                    resolvePreviousStatus(baseRow, targetRow, finding, lifecycleActivity));
            changes.add(change);

            if (COMPARISON_ADDED.equals(comparisonStatus)) {
                comparisonAdded++;
            } else {
                comparisonUnchanged++;
            }
            if (LIFECYCLE_FIRST_SEEN.equals(lifecycleStatus)) {
                lifecycleFirstSeen++;
            } else if (LIFECYCLE_REGRESSED.equals(lifecycleStatus)) {
                lifecycleRegressed++;
            } else {
                lifecycleActive++;
            }

            if (LIFECYCLE_REGRESSED.equals(lifecycleStatus)) {
                regressed.add(change);
            } else if (COMPARISON_ADDED.equals(comparisonStatus)) {
                added.add(change);
            } else {
                unchanged++;
            }
        }

        for (Map.Entry<String, Map<String, Object>> entry : baseIndex.entrySet()) {
            if (!targetIndex.containsKey(entry.getKey())) {
                ProjectFinding finding = resolveFinding(entry.getValue(), findingIndex);
                Long findingId = longValue(entry.getValue().get("findingId"));
                String lifecycleStatus = findingId != null
                        && lifecycleActivity.resolvedFindingIds.contains(findingId)
                        ? LIFECYCLE_RESOLVED
                        : LIFECYCLE_ABSENT;
                Map<String, Object> change = enrich(
                        entry.getValue(), COMPARISON_FIXED, lifecycleStatus, entry.getValue().get("status"));
                fixed.add(change);
                changes.add(change);
                comparisonFixed++;
                if (LIFECYCLE_RESOLVED.equals(lifecycleStatus)) {
                    lifecycleResolved++;
                } else {
                    lifecycleAbsent++;
                }
            }
        }

        int opsClosedStillAbsent = 0;
        for (Map<String, Object> row : fixed) {
            ProjectFinding finding = resolveFinding(row, findingIndex);
            if (finding != null && FindingStatus.isClosedStatus(finding.getStatus())) {
                opsClosedStillAbsent++;
            }
        }

        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("added", added.size());
        summary.put("fixed", fixed.size());
        summary.put("regressed", regressed.size());
        summary.put("unchanged", unchanged);
        summary.put("opsClosedStillAbsent", opsClosedStillAbsent);

        Map<String, Object> comparisonSummary = new LinkedHashMap<String, Object>();
        comparisonSummary.put(COMPARISON_ADDED, comparisonAdded);
        comparisonSummary.put(COMPARISON_FIXED, comparisonFixed);
        comparisonSummary.put(COMPARISON_UNCHANGED, comparisonUnchanged);

        Map<String, Object> lifecycleSummary = new LinkedHashMap<String, Object>();
        lifecycleSummary.put(LIFECYCLE_FIRST_SEEN, lifecycleFirstSeen);
        lifecycleSummary.put(LIFECYCLE_REGRESSED, lifecycleRegressed);
        lifecycleSummary.put(LIFECYCLE_ACTIVE, lifecycleActive);
        lifecycleSummary.put(LIFECYCLE_RESOLVED, lifecycleResolved);
        lifecycleSummary.put(LIFECYCLE_ABSENT, lifecycleAbsent);

        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("projectId", projectId);
        response.put("baseTaskId", baseTaskId);
        response.put("targetTaskId", targetTaskId);
        response.put("summary", summary);
        response.put("comparisonSummary", comparisonSummary);
        response.put("lifecycleSummary", lifecycleSummary);
        response.put("changes", changes);
        response.put("added", added);
        response.put("fixed", fixed);
        response.put("regressed", regressed);
        diffResultCache.put(projectId, baseTaskId, targetTaskId, response);
        return response;
    }

    private String resolveTargetLifecycle(Map<String, Object> row,
                                          ProjectFinding finding,
                                          Long targetTaskId) {
        if (isRegressed(row)) {
            return LIFECYCLE_REGRESSED;
        }
        if ((finding != null && targetTaskId.equals(finding.getFirstSeenTaskId()))
                || "added".equalsIgnoreCase(stringValue(row.get("diffStatus")))) {
            return LIFECYCLE_FIRST_SEEN;
        }
        return LIFECYCLE_ACTIVE;
    }

    private boolean isRegressed(Map<String, Object> row) {
        Object diffStatus = row != null ? row.get("diffStatus") : null;
        return LIFECYCLE_REGRESSED.equalsIgnoreCase(stringValue(diffStatus));
    }

    private Object resolvePreviousStatus(Map<String, Object> baseRow,
                                         Map<String, Object> targetRow,
                                         ProjectFinding finding,
                                         LifecycleActivityIndex lifecycleActivity) {
        Long findingId = longValue(targetRow != null ? targetRow.get("findingId") : null);
        if (findingId != null && lifecycleActivity.previousStatusByFindingId.containsKey(findingId)) {
            return lifecycleActivity.previousStatusByFindingId.get(findingId);
        }
        if (baseRow != null && baseRow.get("status") != null) {
            return baseRow.get("status");
        }
        if (finding != null && FindingStatus.isClosedStatus(finding.getStatus())) {
            return finding.getStatus();
        }
        return null;
    }

    private Map<String, Object> enrich(Map<String, Object> row,
                                       String comparisonStatus,
                                       String lifecycleStatus,
                                       Object previousStatus) {
        Map<String, Object> enriched = new HashMap<String, Object>(row);
        enriched.put("comparisonStatus", comparisonStatus);
        enriched.put("lifecycleStatus", lifecycleStatus);
        if (previousStatus != null) {
            enriched.put("previousStatus", previousStatus);
        }
        return enriched;
    }

    private Map<Long, ProjectFinding> loadFindingIndex(
            Map<String, Map<String, Object>> baseIndex,
            Map<String, Map<String, Object>> targetIndex) {
        Set<Long> findingIds = new HashSet<Long>();
        collectFindingIds(baseIndex, findingIds);
        collectFindingIds(targetIndex, findingIds);
        Map<Long, ProjectFinding> indexed = new HashMap<Long, ProjectFinding>();
        if (findingIds.isEmpty()) {
            return indexed;
        }
        Iterable<ProjectFinding> findings = projectFindingRepository.findAllById(findingIds);
        if (findings == null) {
            return indexed;
        }
        for (ProjectFinding finding : findings) {
            if (finding != null && finding.getId() != null) {
                indexed.put(finding.getId(), finding);
            }
        }
        return indexed;
    }

    private LifecycleActivityIndex loadLifecycleActivity(Long targetTaskId) {
        LifecycleActivityIndex indexed = new LifecycleActivityIndex();
        List<FindingActivityLog> activities = findingActivityLogRepository.findByAuditTaskId(targetTaskId);
        if (activities == null) {
            return indexed;
        }
        for (FindingActivityLog activity : activities) {
            if (activity == null || activity.getFinding() == null || activity.getFinding().getId() == null) {
                continue;
            }
            Long findingId = activity.getFinding().getId();
            if ("auto_close".equals(activity.getAction())) {
                indexed.resolvedFindingIds.add(findingId);
            }
            if ("scan_merge".equals(activity.getAction())) {
                String previousStatus = parseStatus(activity.getBeforeJson());
                if (previousStatus != null) {
                    indexed.previousStatusByFindingId.put(findingId, previousStatus);
                }
            }
        }
        return indexed;
    }

    private String parseStatus(String json) {
        if (json == null || json.trim().isEmpty()) {
            return null;
        }
        try {
            Map<?, ?> parsed = objectMapper.readValue(json, Map.class);
            Object status = parsed.get("status");
            return status != null ? String.valueOf(status) : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private void collectFindingIds(Map<String, Map<String, Object>> rows, Set<Long> findingIds) {
        for (Map<String, Object> row : rows.values()) {
            Object findingId = row.get("findingId");
            if (findingId instanceof Long) {
                findingIds.add((Long) findingId);
            }
        }
    }

    private ProjectFinding resolveFinding(Map<String, Object> row, Map<Long, ProjectFinding> findingIndex) {
        Object findingId = row != null ? row.get("findingId") : null;
        return findingId instanceof Long ? findingIndex.get((Long) findingId) : null;
    }

    private String stringValue(Object value) {
        return value == null ? "" : String.valueOf(value).trim();
    }

    private Long longValue(Object value) {
        return value instanceof Number ? ((Number) value).longValue() : null;
    }

    private static class LifecycleActivityIndex {
        private final Set<Long> resolvedFindingIds = new HashSet<Long>();
        private final Map<Long, String> previousStatusByFindingId = new HashMap<Long, String>();
    }

    public Map<String, Object> diffFromPrevious(Long projectId, Long targetTaskId) {
        AuditTask target = resolveSuccessTask(projectId, targetTaskId);
        AuditTask previous;
        try {
            previous = auditTaskRepository
                    .findTopByProjectIdAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                            projectId,
                            AnalysisEngineCodes.normalize(target.getEngine()),
                            AuditTask.TaskStatus.success,
                            targetTaskId)
                    .orElse(null);
        } catch (Exception ex) {
            log.warn("Failed to resolve previous diff task projectId={} targetTaskId={}: {}",
                    projectId, targetTaskId, ex.getMessage());
            Map<String, Object> empty = emptyPreviousDiffResponse();
            empty.put("warning", "上一同引擎扫描任务查询失败，已跳过差异计算");
            return empty;
        }
        if (previous == null) {
            return emptyPreviousDiffResponse();
        }
        return diff(projectId, previous.getId(), targetTaskId);
    }

    private Map<String, Object> emptyPreviousDiffResponse() {
        Map<String, Object> empty = new LinkedHashMap<String, Object>();
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("added", 0);
        summary.put("fixed", 0);
        summary.put("regressed", 0);
        summary.put("unchanged", 0);
        empty.put("summary", summary);
        Map<String, Object> comparisonSummary = new LinkedHashMap<String, Object>();
        comparisonSummary.put(COMPARISON_ADDED, 0);
        comparisonSummary.put(COMPARISON_FIXED, 0);
        comparisonSummary.put(COMPARISON_UNCHANGED, 0);
        empty.put("comparisonSummary", comparisonSummary);
        Map<String, Object> lifecycleSummary = new LinkedHashMap<String, Object>();
        lifecycleSummary.put(LIFECYCLE_FIRST_SEEN, 0);
        lifecycleSummary.put(LIFECYCLE_REGRESSED, 0);
        lifecycleSummary.put(LIFECYCLE_ACTIVE, 0);
        lifecycleSummary.put(LIFECYCLE_RESOLVED, 0);
        lifecycleSummary.put(LIFECYCLE_ABSENT, 0);
        empty.put("lifecycleSummary", lifecycleSummary);
        empty.put("changes", Collections.emptyList());
        empty.put("added", Collections.emptyList());
        empty.put("fixed", Collections.emptyList());
        empty.put("regressed", Collections.emptyList());
        return empty;
    }

    private Map<String, Map<String, Object>> indexTask(Long projectId, Long taskId) {
        Map<String, Map<String, Object>> indexed = new LinkedHashMap<String, Map<String, Object>>();
        for (Vulnerability v : vulnerabilityRepository.findByAuditTaskId(taskId)) {
            String key = fingerprintService.sastFingerprintV3(projectId, v);
            indexed.put(key, toSastRow(v, key));
        }
        for (ComponentVulnerability cv : componentVulnerabilityRepository.findByAuditTaskId(taskId)) {
            String key = fingerprintService.scaFingerprint(projectId, cv);
            indexed.put(key, toScaRow(cv, key));
        }
        for (SecurityAgentFinding finding :
                securityAgentFindingRepository.findByAuditTaskIdOrderByIdAsc(taskId)) {
            indexed.put(finding.getFingerprint(), toAgentRow(finding));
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

    private Map<String, Object> toAgentRow(SecurityAgentFinding finding) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("findingId", finding.getFindingId());
        row.put("kind", "agent");
        row.put("fingerprint", finding.getFingerprint());
        row.put("id", finding.getId());
        row.put("severity", finding.getSeverity());
        row.put("module", finding.getModule());
        row.put("ruleKey", finding.getRuleKey());
        row.put("title", finding.getTitle());
        row.put("file", finding.getFilePath());
        row.put("line", finding.getLineNumber());
        row.put("confidence", finding.getConfidence());
        row.put("verificationStatus", finding.getVerificationStatus());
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
