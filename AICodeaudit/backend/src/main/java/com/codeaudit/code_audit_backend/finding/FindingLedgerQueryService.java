package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.AssignableUserDTO;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.FindingTaskPresenceRepository;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.fasterxml.jackson.databind.JsonNode;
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
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * 台账查询面（结果体验重做）：工作队列、扫描概览、详情页就地处置都读这里。
 *
 * <ul>
 *   <li>列表：既有 kind/status/severity/page/size 之外，增量支持 view=light、seenInTaskId（含历史任务回退）、
 *       ids、aiConclusion、assigneeUserId、overdue、keyword、nextStep、orderBy；筛选与分页全部落在 SQL；</li>
 *   <li>行增强：{@link FindingRowEnhancer} 按当页 findingId 批量回查，固定次数查询；</li>
 *   <li>聚合：下一步计数（判定规则与前端逐条同源的 {@link NextStepResolver}）、修复点聚类，
 *       供超过 3000 条、前端切到服务端模式时使用。</li>
 * </ul>
 *
 * <p>范围口径（设计文档 §9.1）：「本次扫描检出」= 在该任务出现记录里的台账；任务早于出现记录机制时
 * 回退为任务快照行关联的台账。任务范围 = 本次扫描检出 ∪ 项目内全部 fixed_candidate。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class FindingLedgerQueryService {

    public static final String SCOPE_TASK = "task";
    public static final String SCOPE_ALL = "all";

    /** 显式 ids 的数量上限：局部刷新一次最多 200 条，2000 已远超需要，只为约束 IN 列表长度。 */
    static final int MAX_EXPLICIT_IDS = 2000;
    /** nextStep 过滤得到的 id 集超过它就分片查询后在内存归并排序（MySQL 预编译语句占位符上限 65535）。 */
    static final int IN_CLAUSE_LIMIT = 10000;
    /** 修复点聚合每组最多返回的台账 id 数。 */
    static final int CLUSTER_FINDING_IDS_LIMIT = 50;

    private static final String ORDER_LAST_SEEN = "lastSeen";
    private static final String ORDER_FIRST_SEEN = "firstSeen";
    private static final String ORDER_SEVERITY = "severity";
    private static final String ORDER_DUE_DATE = "dueDate";

    private static final String STATUS_OPEN = FindingStatus.OPEN.getValue();
    private static final String STATUS_CONFIRMED = FindingStatus.CONFIRMED.getValue();
    private static final String STATUS_FIXED_CANDIDATE = FindingStatus.FIXED_CANDIDATE.getValue();

    private static final List<String> SEVERITY_ORDER = Arrays.asList("CRITICAL", "HIGH", "MEDIUM", "LOW");
    private static final String SEVERITY_UNKNOWN_KEY = "UNKNOWN";
    private static final String CLUSTER_RULE_UNKNOWN = "unknown";
    private static final String CLUSTER_FILE_NONE = "no-file";
    private static final String REASON_NONE_KEY = NextStepResolver.REASON_NONE;

    private final ProjectFindingRepository projectFindingRepository;
    private final FindingTaskPresenceRepository presenceRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final FindingQueryService findingQueryService;
    private final FindingRowEnhancer rowEnhancer;
    private final ProjectService projectService;
    private final ProjectConfigService projectConfigService;
    private final UserRepository userRepository;
    private final ObjectMapper objectMapper;
    /** 「确认之后」的两站事实（通报适用 / 待复测派生，TODO-240）。 */
    private final FindingFollowUpFacts followUpFacts;

    /* ═════════════════════════ 列表 ═════════════════════════ */

    public Map<String, Object> listFindings(FindingListQuery query) {
        if (query == null || query.getProjectId() == null) {
            throw bad("projectId 不能为空");
        }
        Long projectId = query.getProjectId();
        projectService.getProjectEntityById(projectId);

        boolean light = FindingListQuery.VIEW_LIGHT.equals(
                option(query.getView(), "view", FindingListQuery.VIEW_LIGHT));
        String aiConclusion = option(query.getAiConclusion(), "aiConclusion",
                NextStepResolver.AI_VULNERABLE, NextStepResolver.AI_NOT_VULNERABLE, NextStepResolver.AI_UNAUDITED);
        String orderBy = option(query.getOrderBy(), "orderBy",
                ORDER_SEVERITY, ORDER_FIRST_SEEN, ORDER_LAST_SEEN, ORDER_DUE_DATE);
        String nextStep = option(query.getNextStep(), "nextStep",
                NextStepResolver.ALL_STEPS.toArray(new String[0]));
        boolean aiAuditEnabled = isAiAuditEnabled(projectId);
        // 「确认之后」的两站事实：通报适用与复测派生（TODO-240）。
        // 过滤（nextStep）与行字段必须用同一套派生，否则「待通报 / 待复测」筛选与行上的标记会互相矛盾
        RetestFacts retestFacts = loadRetestFacts(projectId);
        int size = Math.min(Math.max(query.getSize(), 1), FindingListQuery.MAX_PAGE_SIZE);
        int page = Math.max(query.getPage(), 0);

        LedgerFilter filter = new LedgerFilter();
        filter.projectId = projectId;
        filter.kind = trimToNull(query.getKind());
        filter.status = trimToNull(query.getStatus());
        filter.severity = trimToNull(query.getSeverity());
        filter.assigneeUserId = query.getAssigneeUserId();
        filter.overdueFlag = Boolean.TRUE.equals(query.getOverdue()) ? 1 : 0;
        filter.keywordPattern = likeContains(query.getKeyword());
        if (aiConclusion != null) {
            filter.aiVulnerableFlag = NextStepResolver.AI_VULNERABLE.equals(aiConclusion) ? 1 : 0;
            filter.aiNotVulnerableFlag = NextStepResolver.AI_NOT_VULNERABLE.equals(aiConclusion) ? 1 : 0;
            filter.aiUnauditedFlag = NextStepResolver.AI_UNAUDITED.equals(aiConclusion) ? 1 : 0;
        }
        if (query.getSeenInTaskId() != null) {
            filter.seenTaskId = query.getSeenInTaskId();
            filter.seenMode = resolveSeenMode(query.getSeenInTaskId());
        }
        filter.orderBy = orderBy == null ? ORDER_LAST_SEEN : orderBy;

        List<Long> ids = distinct(query.getIds());
        if (ids.size() > MAX_EXPLICIT_IDS) {
            throw bad("ids 数量不能超过 " + MAX_EXPLICIT_IDS);
        }
        if (!ids.isEmpty()) {
            // 显式 ids 忽略分页语义：页码归零，一次取回这些行（行数仍受 size 约束）
            page = 0;
        }
        boolean emptyScope = filter.seenMode < 0;
        if (nextStep != null) {
            // 走公开的 findingIdsByStep（内部自取同一套复测事实）：它也是跨实现的判定入口，口径只有一份
            Set<Long> matched = findingIdsByStep(projectId, nextStep, aiAuditEnabled);
            if (ids.isEmpty()) {
                ids = new ArrayList<Long>(matched);
            } else {
                ids.retainAll(matched);
            }
            emptyScope = ids.isEmpty();
        }
        filter.idsFlag = ids.isEmpty() ? 0 : 1;
        // 占位：:ids 必须是非空集合（IN () 在 MySQL 上是语法错误），idsFlag=0 时不参与过滤
        filter.ids = ids.isEmpty() ? Collections.<Long>singletonList(-1L) : ids;

        Page<ProjectFinding> result = emptyScope
                ? emptyPage(page, size)
                : fetch(filter, page, size);
        List<ProjectFindingDTO> items = result.getContent().stream()
                .map(findingQueryService::toDto)
                .collect(Collectors.<ProjectFindingDTO>toList());
        if (light) {
            // 轻量行：其余字段照常，只是不带 AI 审计全文（详情按 id 单独取）
            items.forEach(item -> item.setAiAuditResult(null));
        }
        rowEnhancer.enrich(items);
        applyRetestFacts(items, retestFacts);

        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("projectId", projectId);
        response.put("page", page);
        response.put("size", size);
        response.put("total", result.getTotalElements());
        response.put("items", items);
        response.put("aiAuditEnabled", aiAuditEnabled);
        response.put("notifyApplicable", retestFacts.notifyApplicable);
        return response;
    }

    /* ═════════════════════════ 待复核（疑似已修复）列表 ═════════════════════════ */

    /**
     * view=light：不带 aiAuditResult，按严重程度（CRITICAL→LOW）升序、再按 lastAbsentAt 降序。
     * 不带 view：保持既有行为（完整行、数据库顺序），只补轻量增强字段。
     */
    public List<ProjectFindingDTO> listPendingAutoClose(Long projectId, String view) {
        boolean light = FindingListQuery.VIEW_LIGHT.equals(
                option(view, "view", FindingListQuery.VIEW_LIGHT));
        if (!light) {
            List<ProjectFindingDTO> rows = findingQueryService.listPendingAutoClose(projectId);
            rowEnhancer.enrich(rows);
            return rows;
        }
        projectService.getProjectEntityById(projectId);
        List<ProjectFindingDTO> rows = projectFindingRepository
                .findByProject_IdAndResolutionType(projectId, FindingResolutionTypes.PENDING_CODE_FIXED)
                .stream()
                .map(findingQueryService::toDto)
                .collect(Collectors.<ProjectFindingDTO>toList());
        rows.forEach(row -> row.setAiAuditResult(null));
        Comparator<ProjectFindingDTO> bySeverity = Comparator.comparingInt(row -> severityRank(row.getSeverity()));
        Comparator<ProjectFindingDTO> byLastAbsent = Comparator.comparing(row -> row.getLastAbsentAt(),
                Comparator.nullsLast(Comparator.<LocalDateTime>reverseOrder()));
        Comparator<ProjectFindingDTO> byId = Comparator.comparing(row -> row.getId(),
                Comparator.nullsLast(Comparator.<Long>naturalOrder()));
        rows.sort(bySeverity.thenComparing(byLastAbsent).thenComparing(byId));
        rowEnhancer.enrich(rows);
        return rows;
    }

    /* ═════════════════════════ 可指派用户 ═════════════════════════ */

    /** 可被指派的用户 = 启用状态的用户；只回 id 与用户名，不回邮箱、角色等其它信息。 */
    public List<AssignableUserDTO> listAssignableUsers() {
        List<AssignableUserDTO> users = new ArrayList<AssignableUserDTO>();
        List<User> enabled = userRepository.findByStatusOrderByUsernameAsc(User.UserStatus.active);
        if (enabled == null) {
            return users;
        }
        for (User user : enabled) {
            if (user != null && user.getId() != null) {
                // 用户表没有显示名列：displayName 恒为 null，前端回退显示用户名
                users.add(new AssignableUserDTO(user.getId(), user.getUsername(), null));
            }
        }
        return users;
    }

    /* ═════════════════════════ 下一步计数 ═════════════════════════ */

    /**
     * 下一步计数。scope 缺省：给了 taskId 按 task（本次扫描检出 ∪ 待复核），否则按 all（全部台账）。
     * 分组、分桶、矩阵与前端客户端判定同源（同一个 {@link NextStepResolver}），
     * 所以「超过 3000 条切服务端」前后概览与队列的数字一致。
     */
    public Map<String, Object> nextStepCounts(Long projectId, Long taskId, String scope) {
        requireProject(projectId);
        String resolvedScope = resolveScope(scope, taskId);
        boolean aiAuditEnabled = isAiAuditEnabled(projectId);
        RetestFacts retestFacts = loadRetestFacts(projectId);
        List<FindingLightRow> rows = scopeRows(projectId, resolvedScope, taskId);
        Map<Long, FindingSnapshotFacts> facts = rowEnhancer.snapshotFacts(idsOf(rows));

        Map<String, Integer> groups = zeroed(NextStepResolver.ALL_STEPS);
        Map<String, Integer> reasonBuckets = zeroed(NextStepResolver.ALL_REASONS);
        Map<String, Integer> matrix = new LinkedHashMap<String, Integer>();
        Map<String, Integer> severityCounts = zeroed(SEVERITY_ORDER);
        LocalDate today = LocalDate.now();
        int overdue = 0;
        for (FindingLightRow row : rows) {
            NextStepResolver.Result step = resolveStep(row, facts, aiAuditEnabled, retestFacts);
            increment(groups, step.getStep());
            if (NextStepResolver.STEP_NEEDS_HUMAN.equals(step.getStep())) {
                // needs_human 里不按复核原因细分的（豁免、项目关 AI 且未鉴别）记在 none 下，有才出现
                increment(reasonBuckets, step.getReasonBucket());
            }
            increment(matrix, step.getAi() + "|" + step.getEngine());
            String severityKey = severityKey(row.getSeverity());
            if (severityKey != null) {
                increment(severityCounts, severityKey);
            }
            if (isOverdue(row, today)) {
                overdue++;
            }
        }

        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("projectId", projectId);
        response.put("taskId", taskId);
        response.put("scopeTotal", rows.size());
        response.put("aiAuditEnabled", aiAuditEnabled);
        response.put("notifyApplicable", retestFacts.notifyApplicable);
        response.put("groups", groups);
        response.put("reasonBuckets", reasonBuckets);
        response.put("matrix", matrix);
        response.put("severityCounts", severityCounts);
        response.put("overdue", overdue);
        return response;
    }

    /** 项目内「下一步」等于 step 的台账 id（服务端 nextStep 过滤用）。 */
    public Set<Long> findingIdsByStep(Long projectId, String step, boolean aiAuditEnabled) {
        return findingIdsByStep(projectId, step, aiAuditEnabled, loadRetestFacts(projectId));
    }

    /** 同上，复测事实已取好的内部变体（列表的 nextStep 过滤与计数共用同一套派生，TODO-240）。 */
    private Set<Long> findingIdsByStep(Long projectId, String step, boolean aiAuditEnabled, RetestFacts retestFacts) {
        List<FindingLightRow> rows = lightRows(projectId);
        Map<Long, FindingSnapshotFacts> facts = rowEnhancer.snapshotFacts(idsOf(rows));
        Set<Long> matched = new LinkedHashSet<Long>();
        for (FindingLightRow row : rows) {
            if (step.equals(resolveStep(row, facts, aiAuditEnabled, retestFacts).getStep())) {
                matched.add(row.getId());
            }
        }
        return matched;
    }

    /* ═════════════════════════ 修复点聚类 ═════════════════════════ */

    /**
     * 按「修复点」聚合：key = 漏洞类型码 | 落点文件（没有类型码时用标题里第一个 ":L" 之前的类名，
     * 与前端 fixCluster.ts 的 fixClusterKeyOf 一致）。返回按组内条数降序的
     * { key, rule, file, count, severity, findingIds(≤50), sampleFindingId }；范围同下一步计数。
     */
    public List<Map<String, Object>> fixClusters(Long projectId, Long taskId, String scope) {
        requireProject(projectId);
        String resolvedScope = resolveScope(scope, taskId);
        List<FindingLightRow> rows = new ArrayList<FindingLightRow>(scopeRows(projectId, resolvedScope, taskId));
        // 先按 id 排序：组的代表信息与 findingIds 的先后不随数据库返回顺序漂移
        Comparator<FindingLightRow> byId = Comparator.comparing(FindingLightRow::getId,
                Comparator.nullsLast(Comparator.<Long>naturalOrder()));
        rows.sort(byId);
        Map<Long, FindingSnapshotFacts> facts = rowEnhancer.snapshotFacts(idsOf(rows));

        Map<String, Cluster> clusters = new LinkedHashMap<String, Cluster>();
        for (FindingLightRow row : rows) {
            FindingSnapshotFacts factsOfOne = facts.get(row.getId());
            String rule = clusterRule(factsOfOne == null ? null : factsOfOne.getVulnType(), row.getTitle());
            String file = NextStepResolver.jsTrim(row.getLastSeenFile());
            String key = rule + "|" + (file.isEmpty() ? CLUSTER_FILE_NONE : file);
            Cluster cluster = clusters.get(key);
            if (cluster == null) {
                cluster = new Cluster(key, rule, file);
                clusters.put(key, cluster);
            }
            cluster.add(row.getId(), row.getSeverity());
        }

        List<Cluster> ordered = new ArrayList<Cluster>(clusters.values());
        ordered.sort(Comparator.comparingInt((Cluster cluster) -> -cluster.count)
                .thenComparing(cluster -> cluster.key));
        List<Map<String, Object>> response = new ArrayList<Map<String, Object>>();
        for (Cluster cluster : ordered) {
            Map<String, Object> item = new LinkedHashMap<String, Object>();
            item.put("key", cluster.key);
            item.put("rule", cluster.rule);
            item.put("file", cluster.file);
            item.put("count", cluster.count);
            item.put("severity", cluster.severity);
            item.put("findingIds", new ArrayList<Long>(cluster.findingIds));
            item.put("sampleFindingId", cluster.findingIds.isEmpty() ? null : cluster.findingIds.get(0));
            response.add(item);
        }
        return response;
    }

    /** 与前端 ruleOfTitle 一致：取第一个「:L」之前的类名，再去掉方法；没有类型码时也没有「.」就返回标题。 */
    static String ruleOfTitle(String title) {
        String text = NextStepResolver.jsTrim(title);
        if (text.isEmpty()) {
            return "";
        }
        int colon = text.indexOf(":L");
        String head = colon > 0 ? text.substring(0, colon) : text;
        int dot = head.indexOf('.');
        return dot > 0 ? head.substring(0, dot) : head;
    }

    /** 与前端 (row.vulnType || ruleOfTitle(row.title) || 'unknown').trim() 一致。 */
    static String clusterRule(String vulnType, String title) {
        String base = vulnType != null && !vulnType.isEmpty() ? vulnType : ruleOfTitle(title);
        return NextStepResolver.jsTrim(base != null && !base.isEmpty() ? base : CLUSTER_RULE_UNKNOWN);
    }

    /* ═════════════════════════ 内部：范围 ═════════════════════════ */

    /** 1 = 出现记录；2 = 历史任务回退（快照行关联的台账）；-1 = 两者都没有（该任务没有任何台账）。 */
    private int resolveSeenMode(Long taskId) {
        Set<Long> presence = presenceRepository.findFindingIdsByTaskId(taskId);
        if (presence != null && !presence.isEmpty()) {
            return 1;
        }
        List<Long> linked = vulnerabilityRepository.findFindingIdsByAuditTaskId(taskId);
        return linked != null && !linked.isEmpty() ? 2 : -1;
    }

    /** 本次扫描检出的台账 id（出现记录优先，历史任务回退到快照行）；两者都没有返回空集。 */
    private Set<Long> seenFindingIds(Long taskId) {
        Set<Long> presence = presenceRepository.findFindingIdsByTaskId(taskId);
        if (presence != null && !presence.isEmpty()) {
            return presence;
        }
        List<Long> linked = vulnerabilityRepository.findFindingIdsByAuditTaskId(taskId);
        return linked == null ? Collections.<Long>emptySet() : new HashSet<Long>(linked);
    }

    private List<FindingLightRow> scopeRows(Long projectId, String scope, Long taskId) {
        if (!SCOPE_TASK.equals(scope) || taskId == null) {
            return lightRows(projectId);
        }
        Set<Long> seen = seenFindingIds(taskId);
        List<FindingLightRow> rows = new ArrayList<FindingLightRow>();
        for (FindingLightRow row : lightRows(projectId)) {
            if (seen.contains(row.getId()) || STATUS_FIXED_CANDIDATE.equals(row.getStatus())) {
                rows.add(row);
            }
        }
        return rows;
    }

    /** scope 缺省：给了 taskId 按 task，否则按 all。 */
    private static String resolveScope(String scope, Long taskId) {
        if (!hasText(scope)) {
            return taskId != null ? SCOPE_TASK : SCOPE_ALL;
        }
        String normalized = scope.trim().toLowerCase(Locale.ROOT);
        if (SCOPE_TASK.equals(normalized) || SCOPE_ALL.equals(normalized)) {
            return normalized;
        }
        throw bad("scope 取值不支持: " + scope + "（可选 task / all）");
    }

    private List<FindingLightRow> lightRows(Long projectId) {
        List<Object[]> columns = projectFindingRepository.findLightRowsByProjectId(projectId);
        List<FindingLightRow> rows = new ArrayList<FindingLightRow>();
        if (columns == null) {
            return rows;
        }
        for (Object[] column : columns) {
            FindingLightRow row = toLightRow(column, objectMapper);
            if (row != null) {
                rows.add(row);
            }
        }
        return rows;
    }

    /* ═════════════════════════ 内部：查询 ═════════════════════════ */

    private Page<ProjectFinding> fetch(LedgerFilter filter, int page, int size) {
        List<Long> ids = filter.idsFlag == 0
                ? Collections.<Long>emptyList() : new ArrayList<Long>(filter.ids);
        if (ids.size() <= IN_CLAUSE_LIMIT) {
            return pageQuery(filter).run(PageRequest.of(page, size));
        }
        // id 集过大：分片查询后在内存按同一排序规则归并，再切出当前页（总数为各片之和）
        List<ProjectFinding> merged = new ArrayList<ProjectFinding>();
        long total = 0;
        for (List<Long> chunk : FindingRowEnhancer.partition(ids, IN_CLAUSE_LIMIT)) {
            LedgerFilter part = filter.copy();
            part.ids = chunk;
            Page<ProjectFinding> piece = pageQuery(part).run(PageRequest.of(0, chunk.size()));
            merged.addAll(piece.getContent());
            total += piece.getTotalElements();
        }
        merged.sort(order(filter.orderBy));
        int from = (int) Math.min((long) page * size, merged.size());
        List<ProjectFinding> slice = new ArrayList<ProjectFinding>(
                merged.subList(from, Math.min(from + size, merged.size())));
        return new PageImpl<ProjectFinding>(slice, PageRequest.of(page, size), total);
    }

    /** 排序策略：severity / dueDate 用仓储里的固定排序；lastSeen / firstSeen 由 Pageable 携带。 */
    private LedgerPage pageQuery(LedgerFilter f) {
        if (ORDER_SEVERITY.equals(f.orderBy)) {
            return pageable -> projectFindingRepository.findByLedgerFiltersSeverityFirst(
                    f.projectId, f.kind, f.status, f.severity, f.assigneeUserId, f.overdueFlag,
                    f.keywordPattern, f.aiVulnerableFlag, f.aiNotVulnerableFlag, f.aiUnauditedFlag,
                    f.seenMode, f.seenTaskId, f.idsFlag, f.ids, pageable);
        }
        if (ORDER_DUE_DATE.equals(f.orderBy)) {
            return pageable -> projectFindingRepository.findByLedgerFiltersDueDateFirst(
                    f.projectId, f.kind, f.status, f.severity, f.assigneeUserId, f.overdueFlag,
                    f.keywordPattern, f.aiVulnerableFlag, f.aiNotVulnerableFlag, f.aiUnauditedFlag,
                    f.seenMode, f.seenTaskId, f.idsFlag, f.ids, pageable);
        }
        Sort sort = Sort.by(Sort.Direction.DESC,
                ORDER_FIRST_SEEN.equals(f.orderBy) ? "firstSeenAt" : "lastSeenAt");
        return pageable -> projectFindingRepository.findByLedgerFilters(
                f.projectId, f.kind, f.status, f.severity, f.assigneeUserId, f.overdueFlag,
                f.keywordPattern, f.aiVulnerableFlag, f.aiNotVulnerableFlag, f.aiUnauditedFlag,
                f.seenMode, f.seenTaskId, f.idsFlag, f.ids,
                PageRequest.of(pageable.getPageNumber(), pageable.getPageSize(), sort));
    }

    /* ═════════════════════════ 内部：判定与归一 ═════════════════════════ */

    /**
     * 「确认之后」的两站事实（TODO-240）：通报适用 + 各台账最近复测请求 + 项目成功正式扫描时间轴。
     * 一次取好、过滤与行字段共用，避免两处派生漂移。
     */
    private RetestFacts loadRetestFacts(Long projectId) {
        RetestFacts facts = new RetestFacts();
        facts.notifyApplicable = followUpFacts.isNotifyApplicable(projectId);
        facts.retestTimes = followUpFacts.latestRetestRequests(projectId);
        facts.completedScans = followUpFacts.completedFormalScans(projectId);
        return facts;
    }

    /** 给当页行回填 retestRequestedAt / retestPending（列表、单条响应共用）。 */
    private void applyRetestFacts(List<ProjectFindingDTO> rows, RetestFacts retestFacts) {
        if (rows == null) {
            return;
        }
        for (ProjectFindingDTO row : rows) {
            if (row == null) {
                continue;
            }
            LocalDateTime requestedAt = row.getId() != null
                    ? retestFacts.retestTimes.get(row.getId()) : null;
            row.setRetestRequestedAt(requestedAt);
            row.setRetestPending(followUpFacts.isRetestPending(row.getStatus(), requestedAt,
                    retestFacts.completedScans));
        }
    }

    private NextStepResolver.Result resolveStep(FindingLightRow row,
                                                Map<Long, FindingSnapshotFacts> facts,
                                                boolean aiAuditEnabled,
                                                RetestFacts retestFacts) {
        FindingSnapshotFacts factsOfOne = facts.get(row.getId());
        LocalDateTime requestedAt = row.getId() != null
                ? retestFacts.retestTimes.get(row.getId()) : null;
        return NextStepResolver.resolve(new NextStepResolver.Input()
                .status(row.getStatus())
                .resolutionType(row.getResolutionType())
                .aiAuditConclusion(row.getAiAuditConclusion())
                .reviewReasonCode(row.getReviewReasonCode())
                .proofStatus(factsOfOne == null ? null : factsOfOne.getEngineVerdict())
                .hit(factsOfOne == null ? null : factsOfOne.getHit())
                .requiresLlmScreening(factsOfOne != null && factsOfOne.isRequiresLlmScreening())
                .aiAuditEnabled(aiAuditEnabled)
                .vulnOpsSyncStatus(row.getVulnOpsSyncStatus())
                .notifyApplicable(retestFacts.notifyApplicable)
                .retestPending(followUpFacts.isRetestPending(row.getStatus(), requestedAt,
                        retestFacts.completedScans)));
    }

    /** 与 SQL 侧 SEVERITY_FIRST_ORDER 同序：CRITICAL→LOW，小写/别名归一后参与，未知等级排最后。 */
    static int severityRank(String severity) {
        String key = severityKey(severity);
        if (key == null) {
            return SEVERITY_ORDER.size();
        }
        int rank = SEVERITY_ORDER.indexOf(key);
        return rank < 0 ? SEVERITY_ORDER.size() : rank;
    }

    private static String severityKey(String severity) {
        if (!hasText(severity)) {
            return null;
        }
        String key = severity.trim().toUpperCase(Locale.ROOT);
        return "MODERATE".equals(key) ? "MEDIUM" : key;
    }

    /** 与 SQL 侧排序逐列对应：严重程度/截止日期升序（空值在后），时间字段倒序（空值在后）。 */
    private static Comparator<ProjectFinding> order(String orderBy) {
        Comparator<ProjectFinding> lastSeenDesc = Comparator.comparing(ProjectFinding::getLastSeenAt,
                Comparator.nullsLast(Comparator.<LocalDateTime>reverseOrder()));
        Comparator<ProjectFinding> byId = Comparator.comparing(ProjectFinding::getId,
                Comparator.nullsLast(Comparator.<Long>naturalOrder()));
        if (ORDER_SEVERITY.equals(orderBy)) {
            return Comparator.comparingInt((ProjectFinding f) -> severityRank(f.getSeverity()))
                    .thenComparing(lastSeenDesc).thenComparing(byId);
        }
        if (ORDER_DUE_DATE.equals(orderBy)) {
            return Comparator.comparing(ProjectFinding::getDueDate,
                    Comparator.nullsLast(Comparator.<LocalDate>naturalOrder()))
                    .thenComparing(lastSeenDesc).thenComparing(byId);
        }
        if (ORDER_FIRST_SEEN.equals(orderBy)) {
            return Comparator.comparing(ProjectFinding::getFirstSeenAt,
                    Comparator.nullsLast(Comparator.<LocalDateTime>reverseOrder())).thenComparing(byId);
        }
        return lastSeenDesc.thenComparing(byId);
    }

    /** 与前端 isOverdue 同口径：截止日期早于今天，且状态是待处理或已确认。 */
    static boolean isOverdue(FindingLightRow row, LocalDate today) {
        if (row.getDueDate() == null) {
            return false;
        }
        String status = row.getStatus() == null ? "" : row.getStatus().trim().toLowerCase(Locale.ROOT);
        return row.getDueDate().isBefore(today) && (STATUS_OPEN.equals(status) || STATUS_CONFIRMED.equals(status));
    }

    private boolean isAiAuditEnabled(Long projectId) {
        // NULL 按开启，与 ProjectConfigServiceImpl 读取归一化同口径
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        return config == null || !Boolean.FALSE.equals(config.getAiAuditEnabled());
    }

    private void requireProject(Long projectId) {
        if (projectId == null) {
            throw bad("projectId 不能为空");
        }
        projectService.getProjectEntityById(projectId);
    }

    /* ═════════════════════════ 内部：参数归一 ═════════════════════════ */

    /** 空白 → null（不过滤）；否则 trim + 小写并校验取值，不支持的取值返回 400 而不是静默忽略。 */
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

    /** LIKE 包含匹配的参数值：转小写并转义 % _ \（MySQL 的 LIKE 默认以反斜杠转义，与漏洞列表口径一致）。 */
    static String likeContains(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        StringBuilder pattern = new StringBuilder(lower.length() + 8);
        pattern.append('%');
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            if (c == '%' || c == '_' || c == '\\') {
                pattern.append('\\');
            }
            pattern.append(c);
        }
        pattern.append('%');
        return pattern.toString();
    }

    private static List<Long> distinct(List<Long> values) {
        if (values == null) {
            return new ArrayList<Long>();
        }
        List<Long> distinct = new ArrayList<Long>();
        for (Long value : values) {
            if (value != null && !distinct.contains(value)) {
                distinct.add(value);
            }
        }
        return distinct;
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

    /** 轻量投影行构造（列序同 findLightRowsByProjectId）；跨项目台账与 AI 校准共用，TODO-240。 */
    static FindingLightRow toLightRow(Object[] column, ObjectMapper objectMapper) {
        return toLightRow(column, objectMapper, null);
    }

    /** 同上，带归属项目（跨项目投影的第 13 列；单项目传 null）。 */
    static FindingLightRow toLightRow(Object[] column, ObjectMapper objectMapper, Long projectId) {
        if (column == null || column.length < 12 || column[0] == null) {
            return null;
        }
        return new FindingLightRow(
                ((Number) column[0]).longValue(),
                text(column[1]),
                text(column[2]),
                text(column[3]),
                text(column[4]),
                text(column[5]),
                text(column[6]),
                text(column[7]),
                locationFile(objectMapper, text(column[8])),
                toLocalDate(column[9]),
                column[10] instanceof Number ? ((Number) column[10]).longValue() : null,
                text(column[11]),
                projectId);
    }

    /** 位置快照 JSON（lastSeenLocation）里的 file；没有快照或解析失败为 null。 */
    private static String locationFile(ObjectMapper objectMapper, String json) {
        if (!hasText(json)) {
            return null;
        }
        try {
            JsonNode file = objectMapper.readTree(json).path("file");
            return file.isValueNode() && !file.isNull() ? file.asText() : null;
        } catch (Exception ex) {
            return null;
        }
    }

    private static LocalDate toLocalDate(Object value) {
        if (value instanceof LocalDate) {
            return (LocalDate) value;
        }
        if (value instanceof java.sql.Timestamp) {
            return ((java.sql.Timestamp) value).toLocalDateTime().toLocalDate();
        }
        if (value instanceof java.sql.Date) {
            return ((java.sql.Date) value).toLocalDate();
        }
        if (value instanceof java.util.Date) {
            return new java.sql.Date(((java.util.Date) value).getTime()).toLocalDate();
        }
        return null;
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

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private static String trimToNull(String value) {
        return hasText(value) ? value.trim() : null;
    }

    private static String text(Object value) {
        return value != null ? String.valueOf(value) : null;
    }

    private static FindingTriageService.FindingTriageException bad(String message) {
        return new FindingTriageService.FindingTriageException(400, message);
    }

    private static Page<ProjectFinding> emptyPage(int page, int size) {
        return new PageImpl<ProjectFinding>(Collections.<ProjectFinding>emptyList(),
                PageRequest.of(page, size), 0);
    }

    /* ═════════════════════════ 内部：结构 ═════════════════════════ */

    private interface LedgerPage {
        Page<ProjectFinding> run(Pageable pageable);
    }

    /** 一次查询里取好的「确认之后」两站事实：通报适用 + 复测请求时间 + 成功扫描时间轴。 */
    private static final class RetestFacts {
        private boolean notifyApplicable;
        private Map<Long, LocalDateTime> retestTimes = Collections.emptyMap();
        private List<com.codeaudit.code_audit_backend.model.AuditTask> completedScans =
                Collections.emptyList();
    }

    private static final class LedgerFilter {
        private Long projectId;
        private String kind;
        private String status;
        private String severity;
        private Long assigneeUserId;
        private int overdueFlag;
        private String keywordPattern;
        private int aiVulnerableFlag;
        private int aiNotVulnerableFlag;
        private int aiUnauditedFlag;
        private int seenMode;
        private Long seenTaskId;
        private int idsFlag;
        private Collection<Long> ids;
        private String orderBy;

        private LedgerFilter copy() {
            LedgerFilter copy = new LedgerFilter();
            copy.projectId = projectId;
            copy.kind = kind;
            copy.status = status;
            copy.severity = severity;
            copy.assigneeUserId = assigneeUserId;
            copy.overdueFlag = overdueFlag;
            copy.keywordPattern = keywordPattern;
            copy.aiVulnerableFlag = aiVulnerableFlag;
            copy.aiNotVulnerableFlag = aiNotVulnerableFlag;
            copy.aiUnauditedFlag = aiUnauditedFlag;
            copy.seenMode = seenMode;
            copy.seenTaskId = seenTaskId;
            copy.idsFlag = idsFlag;
            copy.ids = ids;
            copy.orderBy = orderBy;
            return copy;
        }
    }

    private static final class Cluster {
        private final String key;
        private final String rule;
        private final String file;
        private int count;
        /** 组内最高严重程度；没有任何可识别等级时与前端一致取 LOW。 */
        private String severity = "LOW";
        private int severityRank = SEVERITY_ORDER.size() + 1;
        private final List<Long> findingIds = new ArrayList<Long>();

        private Cluster(String key, String rule, String file) {
            this.key = key;
            this.rule = rule;
            this.file = file;
        }

        private void add(Long findingId, String severity) {
            count++;
            if (findingId != null && findingIds.size() < CLUSTER_FINDING_IDS_LIMIT) {
                findingIds.add(findingId);
            }
            String severityKey = severityKey(severity);
            if (severityKey != null) {
                int rank = SEVERITY_ORDER.indexOf(severityKey);
                if (rank >= 0 && rank < severityRank) {
                    severityRank = rank;
                    this.severity = severityKey;
                }
            }
        }
    }
}
