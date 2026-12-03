package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.FindingTaskPresenceRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 复测结论单（结果体验 v2 TODO-240，设计稿 §6.2）：把一次成功正式扫描当成「复测」，回答名单里的
 * 每一条「这次有没有再检出」。三态固定「未再检出 / 再次检出 / 无法判定」，三态之和恒等于名单数；
 * 只读聚合——不写任何状态、不发事件、不动 diff 缓存；「未再检出」仍要走既有的待复核修复流程由人确认，
 * 界面不出现「通过 / 已验证」。
 *
 * <ul>
 *   <li>名单：复测请求时间早于本次扫描开始时间，且本次扫描是该请求之后的<b>第一次</b>成功正式扫描；</li>
 *   <li>再次检出（detected）：finding_task_presence 里本次扫描有它的出现记录（兜底 lastSeenTaskId == taskId）；</li>
 *   <li>未再检出（not_detected）：没有出现记录，且生命周期管线为本次扫描记录过缺席
 *       （lastAbsentTaskId == taskId / absence_evidence.absentTaskId == taskId / 已因此转成 fixed_candidate
 *       或 fixed），并且本次与基线可比；</li>
 *   <li>无法判定（undetermined）：其余。不可比时（守卫阻断或没有基线）除再次检出外一律无法判定，
 *       reasonCode=not_comparable；可比但没有出现记录也没有缺席判定的记 reasonCode=no_presence_record
 *       （可能是扫描范围未覆盖）。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RetestSummaryService {

    /** 名单超过它只给计数，items 只含前若干条（truncated=true）。 */
    static final int MAX_ITEMS = 2000;

    private static final String CONCLUSION_NOT_DETECTED = "not_detected";
    private static final String CONCLUSION_DETECTED = "detected";
    private static final String CONCLUSION_UNDETERMINED = "undetermined";

    private static final String REASON_NOT_COMPARABLE = "not_comparable";
    private static final String REASON_NO_PRESENCE_RECORD = "no_presence_record";

    private final AuditTaskRepository auditTaskRepository;
    private final ProjectFindingRepository projectFindingRepository;
    private final FindingTaskPresenceRepository presenceRepository;
    private final FindingLifecycleGuard lifecycleGuard;
    private final FindingRowEnhancer rowEnhancer;
    private final FindingFollowUpFacts followUpFacts;
    private final ObjectMapper objectMapper;

    /**
     * 一次扫描作为复测的结论单。taskId 缺省取项目最近一次成功的正式扫描。
     *
     * @throws RetestSummaryException 任务不存在 / 不属于该项目（404）、尚未成功（409）、对话快照（400）
     */
    public Map<String, Object> summary(Long projectId, Long taskId) {
        AuditTask task = resolveTask(projectId, taskId);
        List<AuditTask> scans = followUpFacts.completedFormalScans(projectId);
        AuditTask baseline = baselineOf(task);
        boolean comparable = baseline != null
                && lifecycleGuard.evaluate(task, baseline, null).isAbsenceInferenceAllowed();

        // 名单：最近一次复测请求早于本次扫描开始，且本次是请求之后的第一次成功正式扫描
        Map<Long, LocalDateTime> retestTimes = followUpFacts.latestRetestRequests(projectId);
        List<ProjectFinding> roster = new ArrayList<ProjectFinding>();
        Map<Long, LocalDateTime> requestTimes = new LinkedHashMap<Long, LocalDateTime>();
        for (Map.Entry<Long, LocalDateTime> entry : retestTimes.entrySet()) {
            LocalDateTime requestedAt = entry.getValue();
            if (requestedAt == null || task.getStartTime() == null || !requestedAt.isBefore(task.getStartTime())) {
                continue;
            }
            if (firstScanStartedAfter(requestedAt, task, scans) != null) {
                continue; // 请求之后、本次之前已经扫过一轮：它属于那一轮的结论单，不属于本次
            }
            requestTimes.put(entry.getKey(), requestedAt);
        }
        if (!requestTimes.isEmpty()) {
            for (ProjectFinding finding : projectFindingRepository.findAllById(requestTimes.keySet())) {
                if (finding != null && finding.getId() != null && requestTimes.containsKey(finding.getId())) {
                    roster.add(finding);
                }
            }
        }
        roster.sort(Comparator.comparingInt((ProjectFinding f) -> FindingLedgerQueryService.severityRank(f.getSeverity()))
                .thenComparing(f -> f.getId(), Comparator.nullsLast(Comparator.<Long>naturalOrder())));

        // 本次扫描的出现记录（含历史任务回退：出现记录机制上线前的任务看快照行）
        Set<Long> detectedIds = seenFindingIds(task.getId());

        Map<Long, FindingSnapshotFacts> facts = rowEnhancer.snapshotFacts(idsOf(roster));
        Map<Long, String> assigneeNames = rowEnhancer.assigneeNames(assigneeIdsOf(roster));

        int detected = 0;
        int notDetected = 0;
        int undetermined = 0;
        List<Map<String, Object>> items = new ArrayList<Map<String, Object>>();
        for (ProjectFinding finding : roster) {
            LocalDateTime requestedAt = requestTimes.get(finding.getId());
            FindingSnapshotFacts factsOfOne = facts.get(finding.getId());
            boolean isDetected = detectedIds.contains(finding.getId())
                    || task.getId().equals(finding.getLastSeenTaskId());
            String conclusion;
            String reasonCode = null;
            String reason = null;
            String evidenceLevel = null;
            if (isDetected) {
                conclusion = CONCLUSION_DETECTED;
                detected++;
            } else if (comparable && absenceRecorded(finding, task.getId())) {
                conclusion = CONCLUSION_NOT_DETECTED;
                notDetected++;
                evidenceLevel = evidenceLevelOf(finding);
            } else {
                conclusion = CONCLUSION_UNDETERMINED;
                undetermined++;
                if (!comparable) {
                    reasonCode = REASON_NOT_COMPARABLE;
                    reason = notComparableReason(baseline, task);
                } else {
                    reasonCode = REASON_NO_PRESENCE_RECORD;
                    reason = "本次扫描没有这条的出现记录，也没有缺席判定，可能是扫描范围未覆盖";
                }
            }
            if (items.size() < MAX_ITEMS) {
                items.add(toItem(finding, factsOfOne, assigneeNames.get(finding.getAssigneeUserId()),
                        requestedAt, conclusion, reasonCode, reason, evidenceLevel));
            }
        }

        List<Map<String, Object>> comparability = comparabilityTags(baseline, task, comparable);
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("projectId", projectId);
        response.put("taskId", task.getId());
        response.put("baselineTaskId", baseline != null ? baseline.getId() : null);
        response.put("comparable", comparable);
        response.put("comparability", comparability);
        response.put("total", roster.size());
        response.put("notDetected", notDetected);
        response.put("detected", detected);
        response.put("undetermined", undetermined);
        response.put("items", items);
        response.put("truncated", roster.size() > items.size());
        return response;
    }

    /* ═══════════════════ 内部 ═══════════════════ */

    /** 请求之后、早于给定扫描之外的第一次成功正式扫描；返回非 null 且不等于本次 → 本次不是第一次。 */
    private AuditTask firstScanStartedAfter(LocalDateTime requestedAt, AuditTask current, List<AuditTask> scans) {
        for (AuditTask scan : scans) {
            if (scan.getId() != null && scan.getId().equals(current.getId())) {
                continue;
            }
            LocalDateTime startedAt = scan.getStartTime() != null ? scan.getStartTime() : scan.getEndTime();
            if (startedAt != null && startedAt.isAfter(requestedAt)
                    && (current.getStartTime() == null || startedAt.isBefore(current.getStartTime()))) {
                return scan;
            }
        }
        return null;
    }

    /** 基线 = 本次之前上一次成功的正式扫描（同引擎族，与 FindingDiffService 的基线选取同源）。 */
    private AuditTask baselineOf(AuditTask task) {
        try {
            return auditTaskRepository
                    .findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                            task.getProject().getId(),
                            AnalysisEngineCodes.normalize(task.getEngine()),
                            AuditTask.TaskStatus.success,
                            AuditTask.TaskKind.SCAN,
                            task.getId())
                    .orElse(null);
        } catch (Exception ex) {
            log.warn("复测结论单取基线失败 projectId={} taskId={}: {}",
                    task.getProject().getId(), task.getId(), ex.getMessage());
            return null;
        }
    }

    /** 本次扫描的出现记录：出现记录优先，历史任务回退到快照行关联的台账。 */
    private Set<Long> seenFindingIds(Long taskId) {
        try {
            Set<Long> presence = presenceRepository.findFindingIdsByTaskId(taskId);
            if (presence != null && !presence.isEmpty()) {
                return presence;
            }
        } catch (Exception ex) {
            log.warn("复测结论单读出现记录失败 taskId={}: {}", taskId, ex.getMessage());
        }
        return new HashSet<Long>();
    }

    /** 生命周期管线是否为本次扫描记录过缺席（出现缺席判定，或已因此进入待复核 / 已确认修复）。 */
    private boolean absenceRecorded(ProjectFinding finding, Long taskId) {
        if (taskId.equals(finding.getLastAbsentTaskId())) {
            return true;
        }
        Long evidenceAbsentTaskId = absenceEvidenceAbsentTaskId(finding.getAbsenceEvidence());
        if (taskId.equals(evidenceAbsentTaskId)) {
            return true;
        }
        String status = finding.getStatus() == null ? "" : finding.getStatus().trim().toLowerCase(Locale.ROOT);
        return (FindingStatus.FIXED_CANDIDATE.getValue().equals(status)
                || FindingStatus.FIXED.getValue().equals(status))
                && finding.getFixedCandidateAt() != null;
    }

    private Long absenceEvidenceAbsentTaskId(String absenceEvidenceJson) {
        if (absenceEvidenceJson == null || absenceEvidenceJson.trim().isEmpty()) {
            return null;
        }
        try {
            JsonNode node = objectMapper.readTree(absenceEvidenceJson);
            JsonNode absentTaskId = node == null ? null : node.get("absentTaskId");
            return absentTaskId != null && absentTaskId.isNumber() ? absentTaskId.longValue() : null;
        } catch (Exception ex) {
            return null;
        }
    }

    /** 未再检出的证据等级：缺席证据强度 → strong / medium / weak / unknown（不伪造）。 */
    private String evidenceLevelOf(ProjectFinding finding) {
        if (finding.getAbsenceEvidence() == null || finding.getAbsenceEvidence().trim().isEmpty()) {
            return null;
        }
        String code = null;
        try {
            JsonNode node = objectMapper.readTree(finding.getAbsenceEvidence());
            JsonNode codeNode = node == null ? null : node.get("code");
            code = codeNode != null && codeNode.isValueNode() && !codeNode.isNull() ? codeNode.asText() : null;
        } catch (Exception ex) {
            return null;
        }
        FindingAbsenceEvidenceService.Evidence evidence =
                FindingAbsenceEvidenceService.Evidence.fromCode(code);
        int strength = evidence.getStrength();
        if (strength >= 3) {
            return "strong";
        }
        if (strength == 2) {
            return "medium";
        }
        if (strength == 1) {
            return "weak";
        }
        return "unknown";
    }

    /** 不可比原因的用户语言：没有基线 / 守卫给出的一条阻断原因（FindingLifecycleGuard 的原因翻译）。 */
    private String notComparableReason(AuditTask baseline, AuditTask task) {
        if (baseline == null) {
            return "没有可比较的上一次扫描（这是该口径下的第一次），无法做缺席推断";
        }
        FindingLifecycleGuard.Verdict verdict = lifecycleGuard.evaluate(task, baseline, null);
        List<String> reasons = verdict.getReasons() != null
                ? verdict.getReasons() : new ArrayList<String>();
        List<String> labels = new ArrayList<String>();
        for (String reason : reasons) {
            String label = guardReasonLabel(reason);
            if (label != null && !labels.contains(label)) {
                labels.add(label);
            }
        }
        return labels.isEmpty()
                ? "本次与基线的可比性检查未通过，无法做缺席推断"
                : "本次与基线不可比：" + String.join("、", labels);
    }

    private static String guardReasonLabel(String reason) {
        if (reason == null) {
            return null;
        }
        if (FindingLifecycleGuard.REASON_NOT_FORMAL_SCAN.equals(reason)) {
            return "本次不是正式扫描任务";
        }
        if (FindingLifecycleGuard.REASON_NEWER_SCAN_EXISTS.equals(reason)) {
            return "已有更新的扫描";
        }
        if (FindingLifecycleGuard.REASON_SCOPE_CHANGED.equals(reason)) {
            return "扫描范围变化";
        }
        if (FindingLifecycleGuard.REASON_ARTIFACT_IDENTICAL.equals(reason)) {
            return "与上次是同一份制品";
        }
        if (FindingLifecycleGuard.REASON_GUARD_CHECK_FAILED.equals(reason)) {
            return "可比性检查失败";
        }
        return reason;
    }

    /** 可比性标签：与前端 RetestComparabilityTag 同形（key / label / tone）。 */
    private List<Map<String, Object>> comparabilityTags(AuditTask baseline, AuditTask task, boolean comparable) {
        List<Map<String, Object>> tags = new ArrayList<Map<String, Object>>();
        if (baseline == null) {
            tags.add(tag("no_baseline", "没有可比较的上一次扫描", "warn"));
            return tags;
        }
        if (comparable) {
            tags.add(tag("ok", "与基线可比", "same"));
            return tags;
        }
        List<String> reasons = lifecycleGuard.evaluate(task, baseline, null).getReasons();
        if (reasons != null) {
            for (String reason : reasons) {
                if (FindingLifecycleGuard.REASON_SCOPE_CHANGED.equals(reason)) {
                    tags.add(tag("scope_changed", "扫描范围变化", "diff"));
                } else if (FindingLifecycleGuard.REASON_ARTIFACT_IDENTICAL.equals(reason)) {
                    tags.add(tag("artifact_identical", "与上次是同一份制品", "warn"));
                } else if (FindingLifecycleGuard.REASON_NEWER_SCAN_EXISTS.equals(reason)) {
                    tags.add(tag("newer_scan_exists", "已有更新的扫描", "warn"));
                } else if (FindingLifecycleGuard.REASON_NOT_FORMAL_SCAN.equals(reason)) {
                    tags.add(tag("not_formal_scan", "非正式扫描", "warn"));
                } else {
                    tags.add(tag(reason, guardReasonLabel(reason), "neutral"));
                }
            }
        }
        if (tags.isEmpty()) {
            tags.add(tag("unknown", "可比性未知", "neutral"));
        }
        return tags;
    }

    private static Map<String, Object> tag(String key, String label, String tone) {
        Map<String, Object> map = new LinkedHashMap<String, Object>();
        map.put("key", key);
        map.put("label", label);
        map.put("tone", tone);
        return map;
    }

    private Map<String, Object> toItem(ProjectFinding finding,
                                       FindingSnapshotFacts facts,
                                       String assigneeName,
                                       LocalDateTime requestedAt,
                                       String conclusion,
                                       String reasonCode,
                                       String reason,
                                       String evidenceLevel) {
        Map<String, Object> item = new LinkedHashMap<String, Object>();
        item.put("findingId", finding.getId());
        item.put("vulnNo", finding.getVulnNo());
        item.put("title", finding.getTitle());
        item.put("vulnType", facts != null ? facts.getVulnType() : null);
        item.put("severity", finding.getSeverity());
        item.put("status", finding.getStatus());
        item.put("snapshotId", facts != null ? facts.getSnapshotId() : null);
        item.put("assigneeName", assigneeName);
        item.put("dueDate", finding.getDueDate());
        item.put("retestRequestedAt", requestedAt);
        item.put("conclusion", conclusion);
        item.put("reasonCode", reasonCode);
        item.put("reason", reason);
        item.put("evidenceLevel", evidenceLevel);
        return item;
    }

    private AuditTask resolveTask(Long projectId, Long taskId) {
        AuditTask task;
        if (taskId == null) {
            // 不给 taskId：项目最近一次成功的正式扫描（对话快照不算，与全部「最新 success」口径一致）
            task = auditTaskRepository
                    .findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                            projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN)
                    .orElseThrow(() -> new RetestSummaryException(404, "该项目还没有成功的正式扫描"));
        } else {
            task = auditTaskRepository.findById(taskId)
                    .orElseThrow(() -> new RetestSummaryException(404, "任务不存在: " + taskId));
            if (task.getProject() == null || !projectId.equals(task.getProject().getId())) {
                throw new RetestSummaryException(404, "任务不属于该项目");
            }
            if (task.getStatus() != AuditTask.TaskStatus.success) {
                throw new RetestSummaryException(409, "任务尚未成功完成: " + taskId);
            }
            if (task.getTaskKind() == AuditTask.TaskKind.CHAT_SNAPSHOT) {
                throw new RetestSummaryException(400, "对话快照任务不参与复测结论: " + taskId);
            }
        }
        return task;
    }

    private static List<Long> idsOf(List<ProjectFinding> findings) {
        List<Long> ids = new ArrayList<Long>();
        for (ProjectFinding finding : findings) {
            if (finding.getId() != null) {
                ids.add(finding.getId());
            }
        }
        return ids;
    }

    private static List<Long> assigneeIdsOf(List<ProjectFinding> findings) {
        List<Long> ids = new ArrayList<Long>();
        for (ProjectFinding finding : findings) {
            if (finding.getAssigneeUserId() != null && !ids.contains(finding.getAssigneeUserId())) {
                ids.add(finding.getAssigneeUserId());
            }
        }
        return ids;
    }

    /** 复测结论单的错误：沿用台账接口的 JSON 错误体（{message, status}）。 */
    public static class RetestSummaryException extends RuntimeException {
        private final int status;

        public RetestSummaryException(int status, String message) {
            super(message);
            this.status = status;
        }

        public int getStatus() {
            return status;
        }
    }
}
