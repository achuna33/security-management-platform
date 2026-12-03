package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMapping;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMappingRepository;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMappingStatus;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsApiClient;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.FindingTaskPresenceRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 「确认之后」的两站事实（结果体验 v2 TODO-240）：通报适不适用、复测发起了没有、这次扫描之后
 * 有没有新的成功正式扫描。只读派生：不改状态、不发事件；判定口径与前端 nextStep.ts 同源
 * （{@code retestPending} / {@code notifyApplicable} 由后端算好传给 {@link NextStepResolver}）。
 *
 * <ul>
 *   <li>「发起过复测」= 处置流水里有 {@code action=retest_request}（FindingTriageService#requestRetest
 *       只记流水不改状态），时间取该台账最近一次；</li>
 *   <li>「完成的正式扫描」= {@code status=success} 且 {@code taskKind=SCAN}（对话快照不算，TODO-114 口径）；</li>
 *   <li>「待复测」= 已确认 ∧ 有复测请求 ∧ 请求之后没有开始时间更晚的成功正式扫描；</li>
 *   <li>「能通报」= 漏洞运营集成已配置 ∧ 项目所属系统在 system_mapping 里存在且 CONFIRMED。
 *       直接注入 {@link VulnOpsApiClient} 与 {@link SystemMappingRepository}，不经过
 *       VulnOpsFindingSyncService（避免互相注入成环）。任何异常按 false / 不算，不向上抛。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class FindingFollowUpFacts {

    private static final String ACTION_RETEST_REQUEST = "retest_request";
    private static final String STATUS_CONFIRMED = FindingStatus.CONFIRMED.getValue();

    private final FindingActivityLogRepository findingActivityLogRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final VulnOpsApiClient vulnOpsApiClient;
    private final SystemMappingRepository systemMappingRepository;
    private final ProjectRepository projectRepository;
    private final ObjectMapper objectMapper;

    /* ═══════════════════ 复测请求时间 ═══════════════════ */

    /** 项目内各台账最近一次「发起复测」的时间；没发起过的不在结果里。 */
    public Map<Long, LocalDateTime> latestRetestRequests(Long projectId) {
        Map<Long, LocalDateTime> times = new HashMap<Long, LocalDateTime>();
        try {
            List<Object[]> rows = findingActivityLogRepository.findLatestRetestRequestTimesByProjectId(projectId);
            fillLatestTimes(rows, times);
        } catch (Exception ex) {
            log.warn("读取项目复测请求流水失败 projectId={}: {}", projectId, ex.getMessage());
        }
        return times;
    }

    /** 同上，按显式台账 id 集（IN 分片 500，处置后局部刷新用）。 */
    public Map<Long, LocalDateTime> latestRetestRequests(Collection<Long> findingIds) {
        Map<Long, LocalDateTime> times = new HashMap<Long, LocalDateTime>();
        if (findingIds == null || findingIds.isEmpty()) {
            return times;
        }
        List<Long> distinct = new ArrayList<Long>();
        Set<Long> seen = new HashSet<Long>();
        for (Long id : findingIds) {
            if (id != null && seen.add(id)) {
                distinct.add(id);
            }
        }
        try {
            for (List<Long> chunk : FindingRowEnhancer.partition(distinct, FindingRowEnhancer.IN_CLAUSE_CHUNK)) {
                fillLatestTimes(findingActivityLogRepository.findLatestRetestRequestTimesByFindingIds(chunk), times);
            }
        } catch (Exception ex) {
            log.warn("读取台账复测请求流水失败 ids={}: {}", distinct.size(), ex.getMessage());
        }
        return times;
    }

    /** 同上，跨项目变体（全局台账用）：一条聚合查询按项目集取齐。 */
    public Map<Long, LocalDateTime> latestRetestRequestsByProjects(Collection<Long> projectIds) {
        Map<Long, LocalDateTime> times = new HashMap<Long, LocalDateTime>();
        if (projectIds == null || projectIds.isEmpty()) {
            return times;
        }
        try {
            List<Object[]> rows = findingActivityLogRepository
                    .findLatestRetestRequestTimesByProjectIds(projectIds);
            fillLatestTimes(rows, times);
        } catch (Exception ex) {
            log.warn("跨项目读取复测请求流水失败 projects={}: {}", projectIds.size(), ex.getMessage());
        }
        return times;
    }

    private static void fillLatestTimes(List<Object[]> rows, Map<Long, LocalDateTime> times) {
        if (rows == null) {
            return;
        }
        for (Object[] row : rows) {
            Long findingId = row != null && row.length > 0 && row[0] instanceof Number
                    ? ((Number) row[0]).longValue() : null;
            LocalDateTime time = row != null && row.length > 1 ? toLocalDateTime(row[1]) : null;
            if (findingId != null && time != null) {
                times.put(findingId, time);
            }
        }
    }

    /* ═══════════════════ 成功的正式扫描 ═══════════════════ */

    /**
     * 一个项目「成功的正式扫描」全列表（排除对话快照），按开始时间升序。
     * 复测时间轴只有这一条：请求之后有没有扫过、这次扫描是不是请求之后的第一次，都以它判定。
     */
    public List<AuditTask> completedFormalScans(Long projectId) {
        try {
            List<AuditTask> tasks = auditTaskRepository.findCompletedFormalScans(
                    projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN);
            return tasks != null ? tasks : new ArrayList<AuditTask>();
        } catch (Exception ex) {
            log.warn("读取项目成功正式扫描失败 projectId={}: {}", projectId, ex.getMessage());
            return new ArrayList<AuditTask>();
        }
    }

    /* ═══════════════════ 待复测判定 ═══════════════════ */

    /**
     * 「待复测」= 已确认 ∧ 有复测请求 ∧ 请求之后没有开始时间更晚的成功正式扫描。
     * 开始时间缺失的任务回退用结束时间比较；两个时间都缺的任务视为「不在请求之后」（保守：仍算待复测）。
     */
    public boolean isRetestPending(String status, LocalDateTime retestRequestedAt, List<AuditTask> completedScans) {
        if (retestRequestedAt == null || !STATUS_CONFIRMED.equals(normalizeStatus(status))) {
            return false;
        }
        return firstScanStartedAfter(retestRequestedAt, completedScans) == null;
    }

    /** 同上，跨项目批量口径：手里只有各项目的成功扫描开始时间（窄列投影）时用。 */
    public boolean isRetestPending(String status, LocalDateTime retestRequestedAt,
                                   Collection<LocalDateTime> scanStartTimes) {
        if (retestRequestedAt == null || !STATUS_CONFIRMED.equals(normalizeStatus(status))) {
            return false;
        }
        if (scanStartTimes == null) {
            return true;
        }
        for (LocalDateTime startedAt : scanStartTimes) {
            if (startedAt != null && startedAt.isAfter(retestRequestedAt)) {
                return false;
            }
        }
        return true;
    }

    /** 请求之后第一次成功正式扫描；没有返回 null。 */
    public AuditTask firstScanStartedAfter(LocalDateTime retestRequestedAt, List<AuditTask> completedScans) {
        if (retestRequestedAt == null || completedScans == null) {
            return null;
        }
        for (AuditTask task : completedScans) {
            LocalDateTime startedAt = effectiveStart(task);
            if (startedAt != null && startedAt.isAfter(retestRequestedAt)) {
                return task;
            }
        }
        return null;
    }

    private static LocalDateTime effectiveStart(AuditTask task) {
        if (task == null) {
            return null;
        }
        return task.getStartTime() != null ? task.getStartTime() : task.getEndTime();
    }

    /* ═══════════════════ 通报适用 ═══════════════════ */

    /**
     * 本项目能否通报到漏洞运营：集成已配置 ∧ 项目所属系统的映射存在且 CONFIRMED。
     * 与 {@code VulnOpsFindingSyncService#isConfigured} / {@code requireConfirmedMapping} 同口径；
     * 直接读 apiClient 与映射表，避免与同步服务互相注入。任何异常按 false，不抛。
     */
    public boolean isNotifyApplicable(Long projectId) {
        try {
            if (!vulnOpsApiClient.isConfigured()) {
                return false;
            }
            Long systemId = projectRepository.findById(projectId)
                    .map(p -> p.getSystemId())
                    .orElse(null);
            if (systemId == null) {
                return false;
            }
            return systemMappingRepository.findBySastSystemId(systemId)
                    .map(mapping -> SystemMappingStatus.CONFIRMED.getCode().equals(mapping.getStatus()))
                    .orElse(false);
        } catch (Exception ex) {
            log.warn("判定项目通报适用性失败 projectId={}: {}", projectId, ex.getMessage());
            return false;
        }
    }

    /** 跨项目批量版（全局台账、治理面板用）：一次查映射，逐项目按同一口径判定。 */
    public Map<Long, Boolean> notifyApplicableByProjects(Collection<Long> projectIds) {
        Map<Long, Boolean> result = new LinkedHashMap<Long, Boolean>();
        if (projectIds == null || projectIds.isEmpty()) {
            return result;
        }
        boolean configured;
        try {
            configured = vulnOpsApiClient.isConfigured();
        } catch (Exception ex) {
            log.warn("判定漏洞运营集成配置失败: {}", ex.getMessage());
            configured = false;
        }
        if (!configured) {
            for (Long projectId : projectIds) {
                if (projectId != null) {
                    result.put(projectId, Boolean.FALSE);
                }
            }
            return result;
        }
        Map<Long, Long> systemByProject = new HashMap<Long, Long>();
        Set<Long> systemIds = new HashSet<Long>();
        try {
            for (com.codeaudit.code_audit_backend.model.Project project : projectRepository.findAllById(projectIds)) {
                if (project != null && project.getId() != null && project.getSystemId() != null) {
                    systemByProject.put(project.getId(), project.getSystemId());
                    systemIds.add(project.getSystemId());
                }
            }
        } catch (Exception ex) {
            log.warn("批量读取项目归属系统失败: {}", ex.getMessage());
        }
        Map<Long, Boolean> systemAligned = new HashMap<Long, Boolean>();
        try {
            for (SystemMapping mapping : systemMappingRepository.findAllById(systemIds)) {
                systemAligned.put(mapping.getSastSystemId(),
                        SystemMappingStatus.CONFIRMED.getCode().equals(mapping.getStatus()));
            }
        } catch (Exception ex) {
            log.warn("批量读取系统映射失败: {}", ex.getMessage());
        }
        for (Long projectId : projectIds) {
            if (projectId == null) {
                continue;
            }
            Long systemId = systemByProject.get(projectId);
            result.put(projectId, systemId != null && Boolean.TRUE.equals(systemAligned.get(systemId)));
        }
        return result;
    }

    /**
     * 跨项目「待复测」计数（治理面板用）：已确认 ∧ 最近一次复测请求之后没有开始时间更晚的成功正式扫描。
     * 三条聚合查询（已确认+有复测请求的台账、成功扫描的开始时间）取齐，不按项目循环查全量。
     */
    public int pendingRetestCount(Collection<Long> projectIds) {
        if (projectIds == null || projectIds.isEmpty()) {
            return 0;
        }
        List<Long> distinct = new ArrayList<Long>(new HashSet<Long>(projectIds));
        distinct.remove(null);
        if (distinct.isEmpty()) {
            return 0;
        }
        try {
            // 1. 已确认且发起过复测：findingId → projectId / 最近请求时间（一条聚合）
            List<Object[]> requestRows = findingActivityLogRepository
                    .findLatestRetestRequestTimesForConfirmedByProjectIds(distinct);
            if (requestRows == null || requestRows.isEmpty()) {
                return 0;
            }
            Map<Long, Long> projectByFinding = new HashMap<Long, Long>();
            Map<Long, LocalDateTime> requestByFinding = new HashMap<Long, LocalDateTime>();
            for (Object[] row : requestRows) {
                if (row == null || row.length < 3) {
                    continue;
                }
                Long findingId = longValue(row[0]);
                Long projectId = longValue(row[1]);
                LocalDateTime requestedAt = toLocalDateTime(row[2]);
                if (findingId != null && projectId != null && requestedAt != null) {
                    projectByFinding.put(findingId, projectId);
                    requestByFinding.put(findingId, requestedAt);
                }
            }
            // 2. 各项目的成功正式扫描开始时间（一条窄列投影）
            Map<Long, List<LocalDateTime>> startsByProject = new HashMap<Long, List<LocalDateTime>>();
            List<Object[]> scanRows = auditTaskRepository.findScanStartTimesByProjectIds(
                    distinct, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN);
            if (scanRows != null) {
                for (Object[] row : scanRows) {
                    if (row == null || row.length < 2) {
                        continue;
                    }
                    Long projectId = longValue(row[0]);
                    LocalDateTime startedAt = toLocalDateTime(row[1]);
                    if (projectId != null && startedAt != null) {
                        List<LocalDateTime> starts = startsByProject.get(projectId);
                        if (starts == null) {
                            starts = new ArrayList<LocalDateTime>();
                            startsByProject.put(projectId, starts);
                        }
                        starts.add(startedAt);
                    }
                }
            }
            // 3. 逐条判定
            int pending = 0;
            for (Map.Entry<Long, Long> entry : projectByFinding.entrySet()) {
                LocalDateTime requestedAt = requestByFinding.get(entry.getKey());
                List<LocalDateTime> starts = startsByProject.get(entry.getValue());
                boolean hasLaterScan = false;
                if (starts != null) {
                    for (LocalDateTime startedAt : starts) {
                        if (startedAt.isAfter(requestedAt)) {
                            hasLaterScan = true;
                            break;
                        }
                    }
                }
                if (!hasLaterScan) {
                    pending++;
                }
            }
            return pending;
        } catch (Exception ex) {
            log.warn("跨项目统计待复测失败 projects={}: {}", distinct.size(), ex.getMessage());
            return 0;
        }
    }

    /* ═══════════════════ 人工结论时间 ═══════════════════ */

    /**
     * 人工结论的口径（AI 校准 / 处置进度共用）：处置流水里<b>第一条</b>构成人工结论的记录时间——
     * {@code action=status_change} 且 after.status ∈ {confirmed, false_positive, ignored,
     * risk_accepted, fixed}，或 {@code action=auto_close_confirm}（自动关闭的人工确认同样算人工结论）。
     * {@code ai_auto_apply} 不是人工，不计。
     */
    public static final Set<String> MANUAL_CONCLUDED_STATUSES = new HashSet<String>(java.util.Arrays.asList(
            FindingStatus.CONFIRMED.getValue(),
            FindingStatus.FALSE_POSITIVE.getValue(),
            FindingStatus.IGNORED.getValue(),
            FindingStatus.RISK_ACCEPTED.getValue(),
            FindingStatus.FIXED.getValue()));

    private static final String ACTION_STATUS_CHANGE = "status_change";
    private static final String ACTION_AUTO_CLOSE_CONFIRM = "auto_close_confirm";

    /** 项目内各台账「第一条人工结论」的时间；没有人工过的不在结果里。 */
    public Map<Long, LocalDateTime> firstManualConclusionTimes(Long projectId) {
        List<Long> projects = new ArrayList<Long>();
        projects.add(projectId);
        Map<Long, Map<Long, LocalDateTime>> byProject = firstManualConclusionTimes(projects);
        return byProject.containsKey(projectId) ? byProject.get(projectId) : new HashMap<Long, LocalDateTime>();
    }

    /**
     * 跨项目版（治理面板合并样本用）：一条流水投影查询取齐，逐行解析 afterJson 里的 status，
     * 每台账保留最早的一条人工结论。解析失败的行跳过，不让整页失败。
     */
    public Map<Long, Map<Long, LocalDateTime>> firstManualConclusionTimes(Collection<Long> projectIds) {
        Map<Long, Map<Long, LocalDateTime>> byProject = new HashMap<Long, Map<Long, LocalDateTime>>();
        if (projectIds == null || projectIds.isEmpty()) {
            return byProject;
        }
        List<Long> distinct = new ArrayList<Long>(new HashSet<Long>(projectIds));
        distinct.remove(null);
        if (distinct.isEmpty()) {
            return byProject;
        }
        try {
            List<Object[]> rows = findingActivityLogRepository.findStatusChangeLogsByProjectIds(distinct);
            if (rows == null) {
                return byProject;
            }
            for (Object[] row : rows) {
                if (row == null || row.length < 5) {
                    continue;
                }
                Long findingId = longValue(row[0]);
                Long projectId = longValue(row[1]);
                LocalDateTime createdAt = toLocalDateTime(row[2]);
                String action = row[3] != null ? String.valueOf(row[3]) : null;
                if (findingId == null || projectId == null || createdAt == null) {
                    continue;
                }
                if (!isManualConclusion(action, row[4])) {
                    continue;
                }
                Map<Long, LocalDateTime> times = byProject.get(projectId);
                if (times == null) {
                    times = new HashMap<Long, LocalDateTime>();
                    byProject.put(projectId, times);
                }
                LocalDateTime existing = times.get(findingId);
                if (existing == null || createdAt.isBefore(existing)) {
                    times.put(findingId, createdAt);
                }
            }
        } catch (Exception ex) {
            log.warn("读取人工结论流水失败 projects={}: {}", distinct.size(), ex.getMessage());
        }
        return byProject;
    }

    /** 一条流水是否构成「人工结论」：auto_close_confirm 恒算；status_change 看 after.status 是否在结论集合里。 */
    private boolean isManualConclusion(String action, Object afterJson) {
        if (ACTION_AUTO_CLOSE_CONFIRM.equals(action)) {
            return true;
        }
        if (!ACTION_STATUS_CHANGE.equals(action) || afterJson == null) {
            return false;
        }
        String status = statusOfAfter(afterJson.toString());
        return status != null && MANUAL_CONCLUDED_STATUSES.contains(status);
    }

    private String statusOfAfter(String afterJson) {
        try {
            JsonNode node = objectMapper.readTree(afterJson);
            JsonNode status = node == null ? null : node.get("status");
            return status != null && status.isValueNode() && !status.isNull()
                    ? normalizeStatus(status.asText()) : null;
        } catch (Exception ex) {
            return null;
        }
    }

    /* ═══════════════════ 台账行的字段回填 ═══════════════════ */

    /**
     * 给一批（可能跨项目的）台账行回填 retestRequestedAt / retestPending。
     * 每个出现的项目只发 2 次查询（复测请求聚合 + 成功扫描列表），行数再多也不增长。
     */
    public void applyRetestFacts(Collection<ProjectFindingDTO> rows) {
        if (rows == null || rows.isEmpty()) {
            return;
        }
        Map<Long, List<ProjectFindingDTO>> byProject = new LinkedHashMap<Long, List<ProjectFindingDTO>>();
        for (ProjectFindingDTO row : rows) {
            if (row == null || row.getProjectId() == null) {
                continue;
            }
            List<ProjectFindingDTO> projectRows = byProject.get(row.getProjectId());
            if (projectRows == null) {
                projectRows = new ArrayList<ProjectFindingDTO>();
                byProject.put(row.getProjectId(), projectRows);
            }
            projectRows.add(row);
        }
        for (Map.Entry<Long, List<ProjectFindingDTO>> entry : byProject.entrySet()) {
            List<Long> ids = new ArrayList<Long>();
            for (ProjectFindingDTO row : entry.getValue()) {
                if (row.getId() != null) {
                    ids.add(row.getId());
                }
            }
            Map<Long, LocalDateTime> times = latestRetestRequests(ids);
            List<AuditTask> scans = completedFormalScans(entry.getKey());
            for (ProjectFindingDTO row : entry.getValue()) {
                LocalDateTime requestedAt = row.getId() != null ? times.get(row.getId()) : null;
                row.setRetestRequestedAt(requestedAt);
                row.setRetestPending(isRetestPending(row.getStatus(), requestedAt, scans));
            }
        }
    }

    /* ═══════════════════ 工具 ═══════════════════ */

    private static String normalizeStatus(String status) {
        return status == null ? null : status.trim().toLowerCase(Locale.ROOT);
    }

    private static Long longValue(Object value) {
        return value instanceof Number ? ((Number) value).longValue() : null;
    }

    /** 聚合列经 JDBC 可能以 Timestamp 返回（Mockito 单测里也可能直接给 LocalDateTime），归一处理。 */
    public static LocalDateTime toLocalDateTime(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof LocalDateTime) {
            return (LocalDateTime) value;
        }
        if (value instanceof java.sql.Timestamp) {
            return ((java.sql.Timestamp) value).toLocalDateTime();
        }
        if (value instanceof java.util.Date) {
            return new java.sql.Timestamp(((java.util.Date) value).getTime()).toLocalDateTime();
        }
        if (value instanceof String) {
            try {
                return LocalDateTime.parse((String) value);
            } catch (Exception ignored) {
                return null;
            }
        }
        return null;
    }
}
