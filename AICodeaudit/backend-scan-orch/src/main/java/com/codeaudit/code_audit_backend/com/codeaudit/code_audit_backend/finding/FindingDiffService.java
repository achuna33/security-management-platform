package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.FindingActivityLog;
import com.codeaudit.code_audit_backend.model.FindingTaskPresence;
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
    private final FindingTaskPresenceService presenceService;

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

        TaskIndex base = indexTask(projectId, baseTaskId);
        Map<String, Map<String, Object>> baseIndex = base.index;
        Map<String, Map<String, Object>> targetIndex = indexTask(projectId, targetTaskId).index;

        List<Map<String, Object>> added = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> fixed = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> regressed = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> changes = new ArrayList<Map<String, Object>>();
        Map<Long, ProjectFinding> findingIndex = loadFindingIndex(baseIndex, targetIndex);
        LifecycleActivityIndex lifecycleActivity = loadLifecycleActivity(targetTaskId);
        // 基线不可得：基线任务的发现行已被后续覆盖/全量扫描清理，也没有出现记录（早于记录机制上线）。
        // 此时无法比对「已修复」，新增改按台账判定——首次出现晚于基线任务的一定不在基线里。
        // 此前基线索引为空，目标任务的全部发现都会被算成新增。
        boolean baselineUnavailable = !base.available;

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
            ProjectFinding finding = resolveFinding(targetRow, findingIndex);
            String comparisonStatus = baselineUnavailable
                    ? comparisonWithoutBaseline(targetRow, finding, baseTaskId)
                    : (baseRow == null ? COMPARISON_ADDED : COMPARISON_UNCHANGED);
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
                // 已确认修复以台账状态为准：resolved = 人工或策略确认过的 fixed。
                // 不能依赖活动名 auto_close——主代码只写 auto_close_confirm，按活动名判定时该状态永远到不了
                String lifecycleStatus = finding != null
                        && FindingStatus.FIXED.getValue().equals(finding.getStatus())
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

        // 行信息补全（结果体验重做 §7.4）：对比接口的行只有 findingId/严重度/文件/行号/类型，
        // 中文名和编号按行里的 findingId 从上面已批量取回的台账索引补齐，不产生额外查询
        attachFindingIdentity(added, findingIndex);
        attachFindingIdentity(fixed, findingIndex);
        attachFindingIdentity(regressed, findingIndex);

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
        // false = 基线任务的发现行已不可得：fixed 列表无法计算，added 按台账首次出现任务判定
        response.put("baselineAvailable", base.available);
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

    /** added / fixed / regressed 的每行补统一编号与中文名；行没有 findingId 或台账已不在时不补（保持缺省）。 */
    private void attachFindingIdentity(List<Map<String, Object>> rows,
                                       Map<Long, ProjectFinding> findingIndex) {
        for (Map<String, Object> row : rows) {
            ProjectFinding finding = resolveFinding(row, findingIndex);
            if (finding != null) {
                row.put("vulnNo", finding.getVulnNo());
                row.put("title", finding.getTitle());
            }
        }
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
        private final Map<Long, String> previousStatusByFindingId = new HashMap<Long, String>();
    }

    /** 一个任务在差异比较里的取数结果。available=false 表示既没有发现行也没有出现记录。 */
    private static class TaskIndex {
        private final Map<String, Map<String, Object>> index;
        private final boolean available;

        private TaskIndex(Map<String, Map<String, Object>> index, boolean available) {
            this.index = index;
            this.available = available;
        }
    }

    /**
     * 基线不可得时的比较口径：回归行按既定语义算新增（它不在基线里，但更早出现过并关闭过）；
     * 其余按台账首次出现任务判定——首次出现晚于基线任务、或首次出现任务未知（存量台账）的算新增。
     */
    private String comparisonWithoutBaseline(Map<String, Object> row, ProjectFinding finding, Long baseTaskId) {
        if (LIFECYCLE_REGRESSED.equalsIgnoreCase(String.valueOf(row.get("diffStatus")))) {
            return COMPARISON_ADDED;
        }
        Long firstSeen = finding != null ? finding.getFirstSeenTaskId() : null;
        return firstSeen == null || firstSeen > baseTaskId ? COMPARISON_ADDED : COMPARISON_UNCHANGED;
    }

    public Map<String, Object> diffFromPrevious(Long projectId, Long targetTaskId) {
        AuditTask target = resolveSuccessTask(projectId, targetTaskId);
        AuditTask previous;
        try {
            // SCAN 口径（TODO-114）：对话 SCA 快照任务只有组件数据，作基线会把目标任务的全部 SAST 行算成新增
            previous = auditTaskRepository
                    .findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                            projectId,
                            AnalysisEngineCodes.normalize(target.getEngine()),
                            AuditTask.TaskStatus.success,
                            AuditTask.TaskKind.SCAN,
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
        // 没有可比的上一个任务，也就没有基线
        empty.put("baselineAvailable", false);
        return empty;
    }

    /**
     * 任务取数：发现行在就用发现行，并由任务-台账出现记录补齐行里已经没有的台账（TODO-235）；
     * available=false 表示两者都没有。
     *
     * <p>不能因为任务还有别的行就跳过出现记录：覆盖/全量扫描只删同引擎任务的发现行，Agent 行与
     * 组件行会留下——此时只看行，会把该任务的 SAST 发现全算成「已修复」。</p>
     */
    private TaskIndex indexTask(Long projectId, Long taskId) {
        Map<String, Map<String, Object>> indexed = new LinkedHashMap<String, Map<String, Object>>();
        int snapshotRows = 0;
        for (Vulnerability v : vulnerabilityRepository.findByAuditTaskId(taskId)) {
            String key = fingerprintService.sastFingerprintV3(projectId, v);
            indexed.put(key, toSastRow(v, key));
            snapshotRows++;
        }
        for (ComponentVulnerability cv : componentVulnerabilityRepository.findByAuditTaskId(taskId)) {
            String key = fingerprintService.scaFingerprint(projectId, cv);
            indexed.put(key, toScaRow(cv, key));
            snapshotRows++;
        }
        for (SecurityAgentFinding finding :
                securityAgentFindingRepository.findByAuditTaskIdOrderByIdAsc(taskId)) {
            indexed.put(finding.getFingerprint(), toAgentRow(finding));
            snapshotRows++;
        }
        boolean present = presenceService.hasRecords(taskId);
        if (present) {
            indexPresence(projectId, taskId, indexed);
        }
        return new TaskIndex(indexed, snapshotRows > 0 || present);
    }

    private void indexPresence(Long projectId, Long taskId, Map<String, Map<String, Object>> indexed) {
        List<FindingTaskPresence> records = presenceService.records(taskId);
        // 行里已有的台账以行为准（行带差异标记与落点），出现记录只补行里没有的
        Set<Long> rowFindingIds = new HashSet<Long>();
        for (Map<String, Object> row : indexed.values()) {
            Long findingId = longValue(row.get("findingId"));
            if (findingId != null) {
                rowFindingIds.add(findingId);
            }
        }
        Set<Long> findingIds = new HashSet<Long>();
        for (FindingTaskPresence record : records) {
            if (record.getFindingId() != null && !rowFindingIds.contains(record.getFindingId())) {
                findingIds.add(record.getFindingId());
            }
        }
        if (findingIds.isEmpty()) {
            return;
        }
        Set<Long> reopenedFindingIds = reopenedFindingIds(taskId);
        Map<Long, ProjectFinding> findings = new HashMap<Long, ProjectFinding>();
        for (ProjectFinding finding : projectFindingRepository.findAllById(findingIds)) {
            if (finding != null && finding.getId() != null) {
                findings.put(finding.getId(), finding);
            }
        }
        for (FindingTaskPresence record : records) {
            ProjectFinding finding = findings.get(record.getFindingId());
            if (finding == null) {
                continue;
            }
            Map<String, Object> location = presenceService.readMap(record.getLocationJson());
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("findingId", finding.getId());
            row.put("diffStatus", presenceDiffStatus(finding, taskId, reopenedFindingIds.contains(finding.getId())));
            row.put("kind", finding.getKind());
            row.put("fingerprint", finding.getFingerprint());
            row.put("severity", finding.getSeverity());
            row.put("status", finding.getStatus());
            row.put("title", finding.getTitle());
            copyLocation(row, location, "file");
            copyLocation(row, location, "line");
            copyLocation(row, location, "methodName");
            copyLocation(row, location, "type");
            copyLocation(row, location, "vulnId");
            copyLocation(row, location, "packageName");
            copyLocation(row, location, "version");
            indexed.put(finding.getFingerprint(), row);
        }
    }

    /**
     * 出现记录不带差异标记，按台账还原：重开=regressed、首次出现=added、其余=unchanged。
     * 仍是误报却再次被报出的条目，行口径同样记 regressed（状态不变、不重开）。
     */
    private String presenceDiffStatus(ProjectFinding finding, Long taskId, boolean reopened) {
        if (reopened) {
            return LIFECYCLE_REGRESSED;
        }
        if (taskId.equals(finding.getFirstSeenTaskId())) {
            return "added";
        }
        return FindingStatus.FALSE_POSITIVE.getValue().equals(finding.getStatus())
                ? LIFECYCLE_REGRESSED : "unchanged";
    }

    /**
     * 该任务里由关闭态重开的台账：重开时合并会记 scan_merge 活动，before.status 是重开前的状态
     * （已修复 / 误报 / 到期的风险接受）。疑似已修复的撤回记的是 candidate_withdrawn，不算回归。
     */
    private Set<Long> reopenedFindingIds(Long taskId) {
        Set<Long> findingIds = new HashSet<Long>();
        List<FindingActivityLog> activities = findingActivityLogRepository.findByAuditTaskId(taskId);
        if (activities == null) {
            return findingIds;
        }
        for (FindingActivityLog activity : activities) {
            if (activity == null || activity.getFinding() == null || activity.getFinding().getId() == null
                    || !"scan_merge".equals(activity.getAction())) {
                continue;
            }
            String previousStatus = parseStatus(activity.getBeforeJson());
            if (FindingStatus.FIXED.getValue().equals(previousStatus)
                    || FindingStatus.FALSE_POSITIVE.getValue().equals(previousStatus)
                    || FindingStatus.RISK_ACCEPTED.getValue().equals(previousStatus)) {
                findingIds.add(activity.getFinding().getId());
            }
        }
        return findingIds;
    }

    private void copyLocation(Map<String, Object> row, Map<String, Object> location, String key) {
        Object value = location.get(key);
        if (value != null) {
            row.put(key, value);
        }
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
        // 对话 SCA 快照只有组件数据，与正式扫描不可比（引擎相同，仅靠同引擎校验拦不住）
        if (task.getTaskKind() == AuditTask.TaskKind.CHAT_SNAPSHOT) {
            throw new FindingDiffException(400, "对话快照任务不参与差异比较: " + taskId);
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
