package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.GovernanceQueryRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * 跨项目台账（结果体验 v2 TODO-240，设计稿 §6.1「全局页『扫描漏洞』改为跨项目台账」）：
 * 管理层与安全负责人跨项目找「高危没修的」。行 = 单项目同形的 {@link ProjectFindingDTO}
 * （经 {@link FindingRowEnhancer} 增强 + 复测派生），逐行再带 projectName / systemName /
 * notifyApplicable / aiAuditEnabled——各项目不同，不能放响应层。
 *
 * <p>权限口径与 {@code GET /api/vulnerabilities} 一致（登录即可读）；默认排序与单项目 light 视图一致
 * （严重程度升序、最近出现降序）。非法枚举参数 400（不静默忽略）。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class FindingLedgerCrossProjectService {

    private static final String ORDER_LAST_SEEN = "lastSeen";
    private static final String ORDER_FIRST_SEEN = "firstSeen";
    private static final String ORDER_SEVERITY = "severity";
    private static final String ORDER_DUE_DATE = "dueDate";

    private static final String STATUS_OPEN = FindingStatus.OPEN.getValue();
    private static final String STATUS_CONFIRMED = FindingStatus.CONFIRMED.getValue();
    private static final String STATUS_FIXED_CANDIDATE = FindingStatus.FIXED_CANDIDATE.getValue();

    /** 未关闭 = 待处理 / 已确认 / 疑似已修复（与治理面板 NOT_CLOSED 同口径）。 */
    private static final Set<String> NOT_CLOSED = new LinkedHashSet<String>(Arrays.asList(
            STATUS_OPEN, STATUS_CONFIRMED, STATUS_FIXED_CANDIDATE));

    /** openBySeverity 的固定键（未知等级归 UNKNOWN）。 */
    private static final List<String> SEVERITY_KEYS = Arrays.asList("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN");

    /** severity 多值过滤允许的输入（含别名），一律归一成 CRITICAL/HIGH/MEDIUM/LOW/INFO/UNKNOWN。 */
    private static final Map<String, String> SEVERITY_ALIASES;

    static {
        Map<String, String> aliases = new LinkedHashMap<String, String>();
        aliases.put("CRITICAL", "CRITICAL");
        aliases.put("HIGH", "HIGH");
        aliases.put("MEDIUM", "MEDIUM");
        aliases.put("LOW", "LOW");
        aliases.put("INFO", "INFO");
        aliases.put("INFORMATIONAL", "INFO");
        aliases.put("UNKNOWN", "UNKNOWN");
        aliases.put("MODERATE", "MEDIUM");
        aliases.put("严重", "CRITICAL");
        aliases.put("高危", "HIGH");
        aliases.put("中危", "MEDIUM");
        aliases.put("低危", "LOW");
        SEVERITY_ALIASES = Collections.unmodifiableMap(aliases);
    }

    private final ProjectFindingRepository projectFindingRepository;
    private final GovernanceQueryRepository governanceQueryRepository;
    private final ProjectRepository projectRepository;
    private final SystemRepository systemRepository;
    private final ProjectConfigService projectConfigService;
    private final FindingQueryService findingQueryService;
    private final FindingRowEnhancer rowEnhancer;
    private final FindingFollowUpFacts followUpFacts;
    private final AuditTaskRepository auditTaskRepository;
    private final ObjectMapper objectMapper;

    /* ═══════════════════ 跨项目列表 ═══════════════════ */

    public Map<String, Object> listFindings(CrossProjectQuery query) {
        // 枚举参数先归一（非法值 400），后续读取的已是归一值
        normalizeOptions(query);
        Scope scope = resolveScope(query);
        int size = Math.min(Math.max(query.getSize(), 1), FindingListQuery.MAX_PAGE_SIZE);
        int page = Math.max(query.getPage(), 0);
        if (scope.projectIds.isEmpty()) {
            return emptyResponse(page, size);
        }

        ScopeFacts facts = loadScopeFacts(scope);

        Set<Long> matched = null;
        if (query.getNextStep() != null) {
            matched = findingIdsByStep(scope, facts, query.getNextStep());
            if (matched.isEmpty()) {
                return emptyResponse(page, size);
            }
        }

        GlobalFilter filter = new GlobalFilter();
        filter.projectIds = scope.projectIds;
        filter.kind = trimToNull(query.getKind());
        List<String> statuses = normalizeStatuses(query);
        filter.statusesFlag = statuses.isEmpty() ? 0 : 1;
        filter.statuses = statuses.isEmpty() ? Collections.singletonList("") : statuses;
        List<String> severities = normalizeSeverities(query);
        filter.severitiesFlag = severities.isEmpty() ? 0 : 1;
        filter.severities = severities.isEmpty() ? Collections.singletonList("") : severities;
        filter.assigneeUserId = query.getAssigneeUserId();
        filter.overdueFlag = Boolean.TRUE.equals(query.getOverdue()) ? 1 : 0;
        filter.keywordPattern = FindingLedgerQueryService.likeContains(query.getKeyword());
        if (query.getAiConclusion() != null) {
            filter.aiVulnerableFlag = NextStepResolver.AI_VULNERABLE.equals(query.getAiConclusion()) ? 1 : 0;
            filter.aiNotVulnerableFlag = NextStepResolver.AI_NOT_VULNERABLE.equals(query.getAiConclusion()) ? 1 : 0;
            filter.aiUnauditedFlag = NextStepResolver.AI_UNAUDITED.equals(query.getAiConclusion()) ? 1 : 0;
        }
        if (matched != null) {
            filter.idsFlag = 1;
            filter.ids = new ArrayList<Long>(matched);
        } else {
            // 占位：:ids 必须是非空集合（IN () 在 MySQL 上是语法错误），idsFlag=0 时不参与过滤
            filter.ids = Collections.singletonList(-1L);
        }
        String orderBy = query.getOrderBy() == null ? ORDER_SEVERITY : query.getOrderBy();
        filter.orderBy = orderBy;

        Page<com.codeaudit.code_audit_backend.model.ProjectFinding> result = fetch(filter, page, size);
        List<ProjectFindingDTO> items = result.getContent().stream()
                .map(findingQueryService::toDto)
                .collect(Collectors.<ProjectFindingDTO>toList());
        if (FindingListQuery.VIEW_LIGHT.equals(query.getView())) {
            items.forEach(item -> item.setAiAuditResult(null));
        }
        rowEnhancer.enrich(items);
        applyScopeFields(items, scope, facts);

        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("page", page);
        response.put("size", size);
        response.put("total", result.getTotalElements());
        response.put("items", items);
        return response;
    }

    /* ═══════════════════ 跨项目下一步计数 ═══════════════════ */

    public Map<String, Object> nextStepCounts(CrossProjectQuery query) {
        Scope scope = resolveScope(query);
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        Map<String, Integer> groups = zeroed(NextStepResolver.ALL_STEPS);
        Map<String, Integer> reasonBuckets = zeroed(NextStepResolver.ALL_REASONS);
        Map<String, Integer> openBySeverity = zeroed(SEVERITY_KEYS);
        int scopeTotal = 0;
        int overdue = 0;
        if (!scope.projectIds.isEmpty()) {
            ScopeFacts facts = loadScopeFacts(scope);
            List<FindingLightRow> rows = lightRows(scope.projectIds);
            Map<Long, FindingSnapshotFacts> snapshotFacts = rowEnhancer.snapshotFacts(idsOf(rows));
            LocalDate today = LocalDate.now();
            scopeTotal = rows.size();
            for (FindingLightRow row : rows) {
                ProjectFacts projectFacts = facts.byProject(row.getProjectId());
                NextStepResolver.Result step = resolveStep(row, snapshotFacts, projectFacts, facts);
                increment(groups, step.getStep());
                if (NextStepResolver.STEP_NEEDS_HUMAN.equals(step.getStep())) {
                    increment(reasonBuckets, step.getReasonBucket());
                }
                String status = row.getStatus() == null ? "" : row.getStatus().trim().toLowerCase(Locale.ROOT);
                if (NOT_CLOSED.contains(status)) {
                    increment(openBySeverity, severityKey(row.getSeverity()));
                }
                if (FindingLedgerQueryService.isOverdue(row, today)) {
                    overdue++;
                }
            }
        }
        response.put("groups", groups);
        response.put("reasonBuckets", reasonBuckets);
        response.put("scopeTotal", scopeTotal);
        response.put("openBySeverity", openBySeverity);
        response.put("overdue", overdue);
        return response;
    }

    /* ═══════════════════ 查询参数（TODO-240 B8）═══════════════════ */

    /** 跨项目台账的查询入参（controller 逐项归一后传入；非法枚举已在归一阶段 400）。 */
    public static final class CrossProjectQuery {
        private Long projectId;
        private int page;
        private int size;
        private String view;
        private String kind;
        private String severity;
        private String severities;
        private String status;
        private String statuses;
        private String aiConclusion;
        private Long assigneeUserId;
        private Boolean overdue;
        private String keyword;
        private String nextStep;
        private String orderBy;
        private List<Long> projectIds;
        private Long businessLineId;
        private Long systemId;

        public Long getProjectId() {
            return projectId;
        }

        public int getPage() {
            return page;
        }

        public int getSize() {
            return size;
        }

        public String getView() {
            return view;
        }

        public String getKind() {
            return kind;
        }

        public String getSeverity() {
            return severity;
        }

        public String getSeverities() {
            return severities;
        }

        public String getStatus() {
            return status;
        }

        public String getStatuses() {
            return statuses;
        }

        public String getAiConclusion() {
            return aiConclusion;
        }

        public Long getAssigneeUserId() {
            return assigneeUserId;
        }

        public Boolean getOverdue() {
            return overdue;
        }

        public String getKeyword() {
            return keyword;
        }

        public String getNextStep() {
            return nextStep;
        }

        public String getOrderBy() {
            return orderBy;
        }

        public List<Long> getProjectIds() {
            return projectIds;
        }

        public Long getBusinessLineId() {
            return businessLineId;
        }

        public Long getSystemId() {
            return systemId;
        }

        /* 以下 setter 仅供 controller 组装入参（字段私有的只读载体）。 */

        public void setPage(int page) {
            this.page = page;
        }

        public void setSize(int size) {
            this.size = size;
        }

        public void setView(String view) {
            this.view = view;
        }

        public void setKind(String kind) {
            this.kind = kind;
        }

        public void setSeverity(String severity) {
            this.severity = severity;
        }

        public void setSeverities(String severities) {
            this.severities = severities;
        }

        public void setStatus(String status) {
            this.status = status;
        }

        public void setStatuses(String statuses) {
            this.statuses = statuses;
        }

        public void setAiConclusion(String aiConclusion) {
            this.aiConclusion = aiConclusion;
        }

        public void setAssigneeUserId(Long assigneeUserId) {
            this.assigneeUserId = assigneeUserId;
        }

        public void setOverdue(Boolean overdue) {
            this.overdue = overdue;
        }

        public void setKeyword(String keyword) {
            this.keyword = keyword;
        }

        public void setNextStep(String nextStep) {
            this.nextStep = nextStep;
        }

        public void setOrderBy(String orderBy) {
            this.orderBy = orderBy;
        }

        public void setProjectIds(List<Long> projectIds) {
            this.projectIds = projectIds;
        }

        public void setBusinessLineId(Long businessLineId) {
            this.businessLineId = businessLineId;
        }

        public void setSystemId(Long systemId) {
            this.systemId = systemId;
        }
    }

    /* ═══════════════════ 内部：范围 ═══════════════════ */

    /** 范围内项目：显式 projectIds（校验存在）→ 业务线 / 系统筛选 → 全部项目。 */
    private Scope resolveScope(CrossProjectQuery query) {
        Scope scope = new Scope();
        if (query.getProjectIds() != null && !query.getProjectIds().isEmpty()) {
            Set<Long> distinct = new LinkedHashSet<Long>(query.getProjectIds());
            distinct.remove(null);
            Map<Long, Project> projects = new HashMap<Long, Project>();
            for (Project project : projectRepository.findAllById(distinct)) {
                if (project != null && project.getId() != null) {
                    projects.put(project.getId(), project);
                }
            }
            List<Long> missing = new ArrayList<Long>();
            for (Long projectId : distinct) {
                Project project = projects.get(projectId);
                if (project == null) {
                    missing.add(projectId);
                } else {
                    scope.add(project);
                }
            }
            if (!missing.isEmpty()) {
                throw bad("项目不存在: " + missing);
            }
            return scope;
        }
        if (query.getBusinessLineId() != null || query.getSystemId() != null) {
            // 与治理面板同一映射：systems.business_line_id、projects.system_id
            for (GovernanceQueryRepository.SystemRow system
                    : governanceQueryRepository.findSystemsInScope(query.getBusinessLineId(), query.getSystemId())) {
                scope.systemNames.put(system.getSystemId(), system.getSystemName());
            }
            if (!scope.systemNames.isEmpty()) {
                for (GovernanceQueryRepository.ProjectRow row
                        : governanceQueryRepository.findProjectsInSystems(scope.systemNames.keySet())) {
                    appendProject(scope, row.getProjectId(), row.getSystemId());
                }
            }
            return scope;
        }
        // 不限范围 = 全部项目
        for (Project project : projectRepository.findAll()) {
            if (project != null && project.getId() != null) {
                scope.add(project);
            }
        }
        return scope;
    }

    private void appendProject(Scope scope, Long projectId, Long systemId) {
        if (projectId == null) {
            return;
        }
        scope.projectIds.add(projectId);
        if (systemId != null) {
            scope.systemByProject.put(projectId, systemId);
        }
    }

    /** 系统名（按 scope 内出现的 systemId 补查 systems 表；业务线 / 系统路径已带名称的跳过）。 */
    private void loadSystemNames(Scope scope) {
        Set<Long> missing = new LinkedHashSet<Long>();
        for (Long systemId : scope.systemByProject.values()) {
            if (systemId != null && !scope.systemNames.containsKey(systemId)) {
                missing.add(systemId);
            }
        }
        if (missing.isEmpty()) {
            return;
        }
        try {
            for (System system : systemRepository.findAllById(missing)) {
                if (system != null && system.getId() != null) {
                    scope.systemNames.put(system.getId(), system.getSystemName());
                }
            }
        } catch (Exception ex) {
            log.warn("跨项目台账读取系统名称失败: {}", ex.getMessage());
        }
    }

    /** 项目名（scope.projectIds 里没取到名称的项目按需补查 projects 表）。 */
    private void loadProjectNames(Scope scope) {
        if (scope.projectNames.size() >= scope.projectIds.size()) {
            return;
        }
        List<Long> missing = new ArrayList<Long>();
        for (Long projectId : scope.projectIds) {
            if (!scope.projectNames.containsKey(projectId)) {
                missing.add(projectId);
            }
        }
        try {
            for (Project project : projectRepository.findAllById(missing)) {
                if (project != null && project.getId() != null) {
                    scope.projectNames.put(project.getId(), project.getName());
                    if (project.getSystemId() != null) {
                        scope.systemByProject.put(project.getId(), project.getSystemId());
                    }
                }
            }
        } catch (Exception ex) {
            log.warn("跨项目台账读取项目名称失败: {}", ex.getMessage());
        }
    }

    /** 每个项目的差异事实：AI 审计开关、通报适用、复测请求时间、成功扫描时间轴。 */
    private ScopeFacts loadScopeFacts(Scope scope) {
        loadProjectNames(scope);
        loadSystemNames(scope);
        ScopeFacts facts = new ScopeFacts();
        for (Long projectId : scope.projectIds) {
            facts.aiAuditEnabled.put(projectId, isAiAuditEnabled(projectId));
        }
        facts.notifyApplicable.putAll(followUpFacts.notifyApplicableByProjects(scope.projectIds));
        facts.retestTimes.putAll(followUpFacts.latestRetestRequestsByProjects(scope.projectIds));
        try {
            List<Object[]> scanRows = auditTaskRepository.findScanStartTimesByProjectIds(
                    scope.projectIds, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN);
            if (scanRows != null) {
                for (Object[] row : scanRows) {
                    if (row == null || row.length < 2) {
                        continue;
                    }
                    Long projectId = row[0] instanceof Number ? ((Number) row[0]).longValue() : null;
                    LocalDateTime startedAt = FindingFollowUpFacts.toLocalDateTime(row[1]);
                    if (projectId != null && startedAt != null) {
                        List<LocalDateTime> starts = facts.scanStarts.get(projectId);
                        if (starts == null) {
                            starts = new ArrayList<LocalDateTime>();
                            facts.scanStarts.put(projectId, starts);
                        }
                        starts.add(startedAt);
                    }
                }
            }
        } catch (Exception ex) {
            log.warn("跨项目台账读取成功扫描时间失败: {}", ex.getMessage());
        }
        return facts;
    }

    /* ═══════════════════ 内部：行与判定 ═══════════════════ */

    private List<FindingLightRow> lightRows(Collection<Long> projectIds) {
        List<FindingLightRow> rows = new ArrayList<FindingLightRow>();
        try {
            List<Object[]> columns = projectFindingRepository.findLightRowsByProjectIdIn(projectIds);
            if (columns != null) {
                for (Object[] column : columns) {
                    Long projectId = column.length > 12 && column[12] instanceof Number
                            ? ((Number) column[12]).longValue() : null;
                    FindingLightRow row = FindingLedgerQueryService.toLightRow(column, objectMapper, projectId);
                    if (row != null) {
                        rows.add(row);
                    }
                }
            }
        } catch (Exception ex) {
            log.warn("跨项目台账读取轻量投影失败: {}", ex.getMessage());
        }
        return rows;
    }

    /** 跨项目「下一步」等于 step 的台账 id（服务端 nextStep 过滤；与计数同一套派生）。 */
    private Set<Long> findingIdsByStep(Scope scope, ScopeFacts facts, String step) {
        List<FindingLightRow> rows = lightRows(scope.projectIds);
        Map<Long, FindingSnapshotFacts> snapshotFacts = rowEnhancer.snapshotFacts(idsOf(rows));
        Set<Long> matched = new LinkedHashSet<Long>();
        for (FindingLightRow row : rows) {
            if (step.equals(resolveStep(row, snapshotFacts, facts.byProject(row.getProjectId()), facts).getStep())) {
                matched.add(row.getId());
            }
        }
        return matched;
    }

    private NextStepResolver.Result resolveStep(FindingLightRow row,
                                                Map<Long, FindingSnapshotFacts> snapshotFacts,
                                                ProjectFacts projectFacts,
                                                ScopeFacts facts) {
        FindingSnapshotFacts factsOfOne = snapshotFacts.get(row.getId());
        LocalDateTime requestedAt = facts.retestTimes.get(row.getId());
        return NextStepResolver.resolve(new NextStepResolver.Input()
                .status(row.getStatus())
                .resolutionType(row.getResolutionType())
                .aiAuditConclusion(row.getAiAuditConclusion())
                .reviewReasonCode(row.getReviewReasonCode())
                .proofStatus(factsOfOne == null ? null : factsOfOne.getEngineVerdict())
                .hit(factsOfOne == null ? null : factsOfOne.getHit())
                .requiresLlmScreening(factsOfOne != null && factsOfOne.isRequiresLlmScreening())
                .aiAuditEnabled(projectFacts.aiAuditEnabled)
                .vulnOpsSyncStatus(row.getVulnOpsSyncStatus())
                .notifyApplicable(projectFacts.notifyApplicable)
                .retestPending(retestPending(row, requestedAt, facts)));
    }

    private boolean retestPending(FindingLightRow row, LocalDateTime requestedAt, ScopeFacts facts) {
        return followUpFacts.isRetestPending(row.getStatus(), requestedAt,
                facts.scanStarts(row.getProjectId()));
    }

    /** 给当页行回填复测派生与跨项目字段（projectName / systemName / notifyApplicable / aiAuditEnabled）。 */
    private void applyScopeFields(List<ProjectFindingDTO> items, Scope scope, ScopeFacts facts) {
        for (ProjectFindingDTO item : items) {
            if (item == null || item.getProjectId() == null) {
                continue;
            }
            Long projectId = item.getProjectId();
            ProjectFacts projectFacts = facts.byProject(projectId);
            LocalDateTime requestedAt = facts.retestTimes.get(item.getId());
            item.setRetestRequestedAt(requestedAt);
            item.setRetestPending(followUpFacts.isRetestPending(item.getStatus(), requestedAt,
                    facts.scanStarts(projectId)));
            item.setNotifyApplicable(projectFacts.notifyApplicable);
            item.setAiAuditEnabled(projectFacts.aiAuditEnabled);
            item.setProjectName(scope.projectNames.get(projectId));
            Long systemId = scope.systemByProject.get(projectId);
            item.setSystemName(systemId != null ? scope.systemNames.get(systemId) : null);
        }
    }

    /* ═══════════════════ 内部：分页查询 ═══════════════════ */

    private Page<com.codeaudit.code_audit_backend.model.ProjectFinding> fetch(GlobalFilter filter, int page, int size) {
        List<Long> ids = filter.idsFlag == 0
                ? Collections.<Long>emptyList() : new ArrayList<Long>(filter.ids);
        if (ids.size() <= FindingLedgerQueryService.IN_CLAUSE_LIMIT) {
            return pageQuery(filter).run(PageRequest.of(page, size));
        }
        // id 集过大（nextStep 命中过多）：分片查询后在内存按同一排序规则归并，再切当前页
        List<com.codeaudit.code_audit_backend.model.ProjectFinding> merged = new ArrayList<com.codeaudit.code_audit_backend.model.ProjectFinding>();
        long total = 0;
        for (List<Long> chunk : FindingRowEnhancer.partition(ids, FindingLedgerQueryService.IN_CLAUSE_LIMIT)) {
            GlobalFilter part = filter.copy();
            part.ids = chunk;
            Page<com.codeaudit.code_audit_backend.model.ProjectFinding> piece = pageQuery(part).run(PageRequest.of(0, chunk.size()));
            merged.addAll(piece.getContent());
            total += piece.getTotalElements();
        }
        merged.sort(order(filter.orderBy));
        int from = (int) Math.min((long) page * size, merged.size());
        List<com.codeaudit.code_audit_backend.model.ProjectFinding> slice = new ArrayList<com.codeaudit.code_audit_backend.model.ProjectFinding>(
                merged.subList(from, Math.min(from + size, merged.size())));
        return new PageImpl<com.codeaudit.code_audit_backend.model.ProjectFinding>(slice, PageRequest.of(page, size), total);
    }

    /** 排序策略：severity / dueDate 用仓储固定排序；缺省 severity（同单项目 light 视图）。 */
    private GlobalPage pageQuery(GlobalFilter f) {
        if (ORDER_DUE_DATE.equals(f.orderBy)) {
            return pageable -> projectFindingRepository.findByGlobalLedgerFiltersDueDateFirst(
                    f.projectIds, f.kind, f.statusesFlag, f.statuses, f.severitiesFlag, f.severities,
                    f.assigneeUserId, f.overdueFlag, f.keywordPattern,
                    f.aiVulnerableFlag, f.aiNotVulnerableFlag, f.aiUnauditedFlag, f.idsFlag, f.ids, pageable);
        }
        if (ORDER_FIRST_SEEN.equals(f.orderBy) || ORDER_LAST_SEEN.equals(f.orderBy)) {
            Sort sort = Sort.by(Sort.Direction.DESC,
                    ORDER_FIRST_SEEN.equals(f.orderBy) ? "firstSeenAt" : "lastSeenAt");
            return pageable -> projectFindingRepository.findByGlobalLedgerFilters(
                    f.projectIds, f.kind, f.statusesFlag, f.statuses, f.severitiesFlag, f.severities,
                    f.assigneeUserId, f.overdueFlag, f.keywordPattern,
                    f.aiVulnerableFlag, f.aiNotVulnerableFlag, f.aiUnauditedFlag, f.idsFlag, f.ids,
                    PageRequest.of(pageable.getPageNumber(), pageable.getPageSize(), sort));
        }
        return pageable -> projectFindingRepository.findByGlobalLedgerFiltersSeverityFirst(
                f.projectIds, f.kind, f.statusesFlag, f.statuses, f.severitiesFlag, f.severities,
                f.assigneeUserId, f.overdueFlag, f.keywordPattern,
                f.aiVulnerableFlag, f.aiNotVulnerableFlag, f.aiUnauditedFlag, f.idsFlag, f.ids, pageable);
    }

    /** 与 SQL 侧 SEVERITY_FIRST_ORDER 逐列对应（内存归并排序用）。 */
    private static Comparator<com.codeaudit.code_audit_backend.model.ProjectFinding> order(String orderBy) {
        Comparator<com.codeaudit.code_audit_backend.model.ProjectFinding> lastSeenDesc = Comparator.comparing(com.codeaudit.code_audit_backend.model.ProjectFinding::getLastSeenAt,
                Comparator.nullsLast(Comparator.<LocalDateTime>reverseOrder()));
        Comparator<com.codeaudit.code_audit_backend.model.ProjectFinding> byId = Comparator.comparing(com.codeaudit.code_audit_backend.model.ProjectFinding::getId,
                Comparator.nullsLast(Comparator.<Long>naturalOrder()));
        if (ORDER_DUE_DATE.equals(orderBy)) {
            return Comparator.comparing(com.codeaudit.code_audit_backend.model.ProjectFinding::getDueDate,
                    Comparator.nullsLast(Comparator.<LocalDate>naturalOrder()))
                    .thenComparing(lastSeenDesc).thenComparing(byId);
        }
        if (ORDER_FIRST_SEEN.equals(orderBy)) {
            return Comparator.comparing(com.codeaudit.code_audit_backend.model.ProjectFinding::getFirstSeenAt,
                    Comparator.nullsLast(Comparator.<LocalDateTime>reverseOrder())).thenComparing(byId);
        }
        if (ORDER_LAST_SEEN.equals(orderBy)) {
            return lastSeenDesc.thenComparing(byId);
        }
        return Comparator.comparingInt((com.codeaudit.code_audit_backend.model.ProjectFinding f) -> FindingLedgerQueryService.severityRank(f.getSeverity()))
                .thenComparing(lastSeenDesc).thenComparing(byId);
    }

    /* ═══════════════════ 内部：参数归一 ═══════════════════ */

    /** status / statuses 合并去重并校验七值枚举；非法值 400。 */
    private List<String> normalizeStatuses(CrossProjectQuery query) {
        List<String> raw = new ArrayList<String>();
        if (hasText(query.getStatus())) {
            raw.add(query.getStatus());
        }
        if (hasText(query.getStatuses())) {
            for (String part : query.getStatuses().split(",")) {
                if (hasText(part)) {
                    raw.add(part);
                }
            }
        }
        List<String> normalized = new ArrayList<String>();
        for (String value : raw) {
            String candidate = value.trim().toLowerCase(Locale.ROOT);
            if (!FindingStatus.isValid(candidate)) {
                throw bad("status 取值不支持: " + value.trim());
            }
            if (!normalized.contains(candidate)) {
                normalized.add(candidate);
            }
        }
        return normalized;
    }

    /** severity / severities 合并去重并按别名归一；非法值 400。 */
    private List<String> normalizeSeverities(CrossProjectQuery query) {
        List<String> raw = new ArrayList<String>();
        if (hasText(query.getSeverity())) {
            raw.add(query.getSeverity());
        }
        if (hasText(query.getSeverities())) {
            for (String part : query.getSeverities().split(",")) {
                if (hasText(part)) {
                    raw.add(part);
                }
            }
        }
        List<String> normalized = new ArrayList<String>();
        for (String value : raw) {
            String key = SEVERITY_ALIASES.get(value.trim().toUpperCase(Locale.ROOT));
            if (key == null) {
                key = SEVERITY_ALIASES.get(value.trim());
            }
            if (key == null) {
                throw bad("severity 取值不支持: " + value.trim());
            }
            if (!normalized.contains(key)) {
                normalized.add(key);
            }
        }
        return normalized;
    }

    /** nextStep / aiConclusion / view / orderBy 的枚举归一（与单项目列表同一套取值）。 */
    public void normalizeOptions(CrossProjectQuery query) {
        query.view = option(query.view, "view", FindingListQuery.VIEW_LIGHT);
        query.aiConclusion = option(query.aiConclusion, "aiConclusion",
                NextStepResolver.AI_VULNERABLE, NextStepResolver.AI_NOT_VULNERABLE, NextStepResolver.AI_UNAUDITED);
        query.nextStep = option(query.nextStep, "nextStep",
                NextStepResolver.ALL_STEPS.toArray(new String[0]));
        query.orderBy = option(query.orderBy, "orderBy",
                ORDER_SEVERITY, ORDER_FIRST_SEEN, ORDER_LAST_SEEN, ORDER_DUE_DATE);
    }

    private boolean isAiAuditEnabled(Long projectId) {
        // NULL 按开启，与单项目列表同口径
        try {
            com.codeaudit.code_audit_backend.dto.ProjectConfigDTO config =
                    projectConfigService.getProjectConfigByProjectId(projectId);
            return config == null || !Boolean.FALSE.equals(config.getAiAuditEnabled());
        } catch (Exception ex) {
            log.warn("跨项目台账读取项目配置失败 projectId={}: {}", projectId, ex.getMessage());
            return true;
        }
    }

    private static Map<String, Integer> zeroed(Collection<String> keys) {
        Map<String, Integer> counts = new LinkedHashMap<String, Integer>();
        for (String key : keys) {
            counts.put(key, 0);
        }
        return counts;
    }

    private static void increment(Map<String, Integer> counts, String key) {
        Integer current = counts.get(key);
        counts.put(key, current == null ? 1 : current + 1);
    }

    /** 与 FindingLedgerQueryService#severityKey 同口径：小写 / MODERATE 归一，未知返回 null。 */
    private static String severityKey(String severity) {
        if (!hasText(severity)) {
            return "UNKNOWN";
        }
        String key = severity.trim().toUpperCase(Locale.ROOT);
        if ("MODERATE".equals(key)) {
            return "MEDIUM";
        }
        return SEVERITY_KEYS.contains(key) ? key : "UNKNOWN";
    }

    private static Set<Long> idsOf(List<FindingLightRow> rows) {
        Set<Long> ids = new LinkedHashSet<Long>();
        for (FindingLightRow row : rows) {
            if (row.getId() != null) {
                ids.add(row.getId());
            }
        }
        return ids;
    }

    private static Map<String, Object> emptyResponse(int page, int size) {
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("page", page);
        response.put("size", size);
        response.put("total", 0L);
        response.put("items", new ArrayList<ProjectFindingDTO>());
        return response;
    }

    private static String option(String raw, String name, String... allowed) {
        if (!hasText(raw)) {
            return null;
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        for (String candidate : allowed) {
            if (candidate.toLowerCase(Locale.ROOT).equals(normalized)) {
                return candidate;
            }
        }
        throw bad(name + " 取值不支持: " + raw.trim());
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private static String trimToNull(String value) {
        return hasText(value) ? value.trim() : null;
    }

    private static FindingTriageService.FindingTriageException bad(String message) {
        return new FindingTriageService.FindingTriageException(400, message);
    }

    /* ═══════════════════ 内部：结构 ═══════════════════ */

    /** 范围内项目与名称映射。 */
    private static final class Scope {
        private final Set<Long> projectIds = new LinkedHashSet<Long>();
        private final Map<Long, Long> systemByProject = new HashMap<Long, Long>();
        private final Map<Long, String> systemNames = new LinkedHashMap<Long, String>();
        private final Map<Long, String> projectNames = new LinkedHashMap<Long, String>();

        private void add(Project project) {
            projectIds.add(project.getId());
            projectNames.put(project.getId(), project.getName());
            if (project.getSystemId() != null) {
                systemByProject.put(project.getId(), project.getSystemId());
            }
        }
    }

    /** 一个项目在跨项目口径下的差异事实。 */
    private static final class ProjectFacts {
        private boolean aiAuditEnabled = true;
        private boolean notifyApplicable = false;
    }

    /** 整个范围一次取好的差异事实（每个项目最多 2 次查询 + 2 条聚合）。 */
    private static final class ScopeFacts {
        private final Map<Long, ProjectFacts> projectFacts = new HashMap<Long, ProjectFacts>();
        private final Map<Long, Boolean> aiAuditEnabled = new HashMap<Long, Boolean>();
        private final Map<Long, Boolean> notifyApplicable = new HashMap<Long, Boolean>();
        private final Map<Long, LocalDateTime> retestTimes = new HashMap<Long, LocalDateTime>();
        private final Map<Long, List<LocalDateTime>> scanStarts = new HashMap<Long, List<LocalDateTime>>();

        private ProjectFacts byProject(Long projectId) {
            ProjectFacts facts = projectFacts.get(projectId);
            if (facts == null) {
                facts = new ProjectFacts();
                Boolean ai = aiAuditEnabled.get(projectId);
                facts.aiAuditEnabled = ai == null || ai;
                facts.notifyApplicable = Boolean.TRUE.equals(notifyApplicable.get(projectId));
                projectFacts.put(projectId, facts);
            }
            return facts;
        }

        private List<LocalDateTime> scanStarts(Long projectId) {
            List<LocalDateTime> starts = scanStarts.get(projectId);
            return starts != null ? starts : Collections.<LocalDateTime>emptyList();
        }
    }

    /** 全局台账筛选（多值 status / severity 变体；开关参数为 0 时集合不参与过滤）。 */
    private static final class GlobalFilter {
        private Collection<Long> projectIds;
        private String kind;
        private int statusesFlag;
        private Collection<String> statuses;
        private int severitiesFlag;
        private Collection<String> severities;
        private Long assigneeUserId;
        private int overdueFlag;
        private String keywordPattern;
        private int aiVulnerableFlag;
        private int aiNotVulnerableFlag;
        private int aiUnauditedFlag;
        private int idsFlag;
        private Collection<Long> ids;
        private String orderBy;

        private GlobalFilter copy() {
            GlobalFilter copy = new GlobalFilter();
            copy.projectIds = projectIds;
            copy.kind = kind;
            copy.statusesFlag = statusesFlag;
            copy.statuses = statuses;
            copy.severitiesFlag = severitiesFlag;
            copy.severities = severities;
            copy.assigneeUserId = assigneeUserId;
            copy.overdueFlag = overdueFlag;
            copy.keywordPattern = keywordPattern;
            copy.aiVulnerableFlag = aiVulnerableFlag;
            copy.aiNotVulnerableFlag = aiNotVulnerableFlag;
            copy.aiUnauditedFlag = aiUnauditedFlag;
            copy.idsFlag = idsFlag;
            copy.ids = ids;
            copy.orderBy = orderBy;
            return copy;
        }
    }

    private interface GlobalPage {
        Page<com.codeaudit.code_audit_backend.model.ProjectFinding> run(Pageable pageable);
    }
}
