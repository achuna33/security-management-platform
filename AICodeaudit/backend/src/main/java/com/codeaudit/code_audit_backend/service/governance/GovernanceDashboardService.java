package com.codeaudit.code_audit_backend.service.governance;

import com.codeaudit.code_audit_backend.dto.GovernanceDashboardDTO;
import com.codeaudit.code_audit_backend.entity.BusinessLine;
import com.codeaudit.code_audit_backend.finding.AiCalibrationService;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.BusinessLineRepository;
import com.codeaudit.code_audit_backend.repository.GovernanceQueryRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.util.ScanCompleteness;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 管理视角聚合（设计稿 §7.5「管理视角」）：仪表盘默认显示所辖业务线的<b>台账口径</b>——
 * 高危未关闭、逾期、7 日内到期、较上次新增、扫描不完整的系统数；平台毛数（/api/dashboard/stats）降为次级，
 * 本服务不动它。
 *
 * <p>口径（与 {@link com.codeaudit.code_audit_backend.dto.GovernanceDashboardDTO} 的字段说明一致）：</p>
 * <ul>
 * <li>未关闭 = 处理状态 ∈ {open, confirmed, fixed_candidate}；</li>
 * <li>criticalOpen / highOpen = 未关闭且严重程度 = CRITICAL / HIGH；</li>
 * <li>overdue = 有截止日期早于今天且状态 ∈ {open, confirmed}；dueWithin7Days 同理，今天起 7 天内（含两端）；</li>
 * <li>newSincePrevious = 各项目最近一次成功正式扫描的 {@link FindingDiffService#diffFromPrevious}
 * {@code .summary.added} 之和；取不到按 0，并用 {@code diffAvailable} 标明；</li>
 * <li>incompleteScans = 最近一次成功扫描的 {@code resultSummary.completeness} 不是 COMPLETE、
 * 或带截断 / 超时 / 解析失败类告警的系统数（系统内任一项目的最近扫描不完整即计入）；</li>
 * <li>riskAccepted = 状态 risk_accepted 的条数；pendingReverify = 状态 fixed_candidate 的条数。</li>
 * </ul>
 *
 * <p>性能：台账只走聚合查询（sum + group by，按项目分组），系统 / 项目 / 扫描任务走窄列投影，
 * 台账行不进内存。「较上次新增」是唯一的重活：逐项目调用台账域的版本对比，结果受其自带的短期缓存保护；
 * 单个项目失败只把该项目记成「取不到」，不让整个仪表盘失败。</p>
 *
 * <p>数据权限：与 /api/dashboard/stats、/api/systems/{id}/overview 一致——登录即可读，没有用户级数据范围。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class GovernanceDashboardService {

    private static final DateTimeFormatter DATE_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss");

    private final GovernanceQueryRepository repository;
    private final BusinessLineRepository businessLineRepository;
    private final FindingDiffService findingDiffService;
    /** 「确认之后」的两站事实与一致率（TODO-240 增量字段）。 */
    private final FindingFollowUpFacts followUpFacts;
    private final AiCalibrationService aiCalibrationService;
    private final ProjectFindingRepository projectFindingRepository;

    /** 一致率的统计窗口（天）：与 AI 校准端点的缺省口径一致。 */
    private static final int AI_AGREEMENT_WINDOW_DAYS = 30;

    /**
     * @param businessLineId 业务线，可空（不限）
     * @param systemId       系统，可空（不限）；两个都给时取交集
     * @return 聚合结果；系统或业务线不存在时抛 {@link IllegalArgumentException}（控制器转 404）
     */
    public GovernanceDashboardDTO get(Long businessLineId, Long systemId) {
        LocalDate today = LocalDate.now();
        LocalDate until = today.plusDays(7);

        // 1. 范围内的系统（业务线 → 系统 → 项目的映射与系统概览同一套：systems.business_line_id、projects.system_id）
        List<GovernanceQueryRepository.SystemRow> scope = repository.findSystemsInScope(businessLineId, systemId);
        if (systemId != null && scope.isEmpty()) {
            throw new IllegalArgumentException(repository.findSystemsInScope(null, systemId).isEmpty()
                    ? "系统不存在: " + systemId
                    : "系统 #" + systemId + " 不在业务线 #" + businessLineId + " 下");
        }
        String loneBusinessLineName = null;
        if (businessLineId != null && scope.isEmpty()) {
            loneBusinessLineName = businessLineRepository.findById(businessLineId)
                    .map(BusinessLine::getName)
                    .orElseThrow(() -> new IllegalArgumentException("业务线不存在: " + businessLineId));
        }

        // 2. 系统下的项目
        Map<Long, List<Long>> projectIdsBySystem = new LinkedHashMap<Long, List<Long>>();
        for (GovernanceQueryRepository.SystemRow system : scope) {
            projectIdsBySystem.put(system.getSystemId(), new ArrayList<Long>());
        }
        List<Long> projectIds = new ArrayList<Long>();
        if (!projectIdsBySystem.isEmpty()) {
            for (GovernanceQueryRepository.ProjectRow row : repository.findProjectsInSystems(projectIdsBySystem.keySet())) {
                List<Long> ids = projectIdsBySystem.get(row.getSystemId());
                if (ids != null && row.getProjectId() != null) {
                    ids.add(row.getProjectId());
                    projectIds.add(row.getProjectId());
                }
            }
        }

        // 3. 台账汇总（一条 group by）、各项目最近一次成功扫描、完整性、版本对比
        Map<Long, Ledger> ledgerByProject = new HashMap<Long, Ledger>();
        Map<Long, GovernanceQueryRepository.LatestScanRow> latestScanByProject =
                new HashMap<Long, GovernanceQueryRepository.LatestScanRow>();
        Map<Long, ScanCompleteness> completenessByProject = new HashMap<Long, ScanCompleteness>();
        Map<Long, GovernanceDashboardDTO.DiffSummary> diffByProject =
                new HashMap<Long, GovernanceDashboardDTO.DiffSummary>();
        if (!projectIds.isEmpty()) {
            for (GovernanceQueryRepository.LedgerCountRow row
                    : repository.countLedgerByProject(projectIds, today, until)) {
                ledgerByProject.put(row.getProjectId(), Ledger.of(row));
            }
            Set<Long> inScope = new HashSet<Long>(projectIds);
            for (GovernanceQueryRepository.LatestScanRow row : repository.findLatestSuccessfulScans(
                    projectIds, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN)) {
                // 只认范围内的项目：范围外的扫描不参与「较上次新增」，也不替它付版本对比的代价
                if (!inScope.contains(row.getProjectId())) {
                    continue;
                }
                GovernanceQueryRepository.LatestScanRow existing = latestScanByProject.get(row.getProjectId());
                if (existing == null || isNewer(row, existing)) {
                    latestScanByProject.put(row.getProjectId(), row);
                }
            }
            loadCompleteness(latestScanByProject, completenessByProject);
            for (Map.Entry<Long, GovernanceQueryRepository.LatestScanRow> entry : latestScanByProject.entrySet()) {
                diffByProject.put(entry.getKey(),
                        diffFromPrevious(entry.getKey(), entry.getValue().getTaskId()));
            }
        }

        // 4. 逐系统汇总，再合计、按业务线归并
        List<GovernanceDashboardDTO.SystemRow> systems = new ArrayList<GovernanceDashboardDTO.SystemRow>();
        Ledger total = new Ledger();
        int newSincePrevious = 0;
        boolean diffAvailable = true;
        int incompleteScans = 0;
        Map<Long, LineAccumulator> lines = new LinkedHashMap<Long, LineAccumulator>();
        for (GovernanceQueryRepository.SystemRow system : scope) {
            Ledger ledger = new Ledger();
            boolean hasScan = false;
            boolean complete = true;
            Set<String> reasons = new LinkedHashSet<String>();
            LocalDateTime lastScanAt = null;
            Long lastScanTaskId = null;
            int added = 0;
            int fixed = 0;
            int regressed = 0;
            boolean systemDiffAvailable = true;
            boolean baselineAvailable = false;
            for (Long projectId : projectIdsBySystem.get(system.getSystemId())) {
                Ledger projectLedger = ledgerByProject.get(projectId);
                if (projectLedger != null) {
                    ledger.add(projectLedger);
                }
                GovernanceQueryRepository.LatestScanRow scan = latestScanByProject.get(projectId);
                if (scan == null) {
                    continue;
                }
                hasScan = true;
                LocalDateTime finishedAt = scan.getEndTime() != null ? scan.getEndTime() : scan.getStartTime();
                if (finishedAt != null && (lastScanAt == null || finishedAt.compareTo(lastScanAt) >= 0)) {
                    lastScanAt = finishedAt;
                    lastScanTaskId = scan.getTaskId();
                }
                ScanCompleteness completeness = completenessByProject.get(projectId);
                if (completeness == null || completeness.isIncomplete()) {
                    // 没有完整性记录也算不完整：没有记录不能当作扫全了
                    complete = false;
                    if (completeness != null) {
                        reasons.addAll(completeness.reasonLabels());
                    }
                }
                GovernanceDashboardDTO.DiffSummary diff = diffByProject.get(projectId);
                if (diff == null) {
                    systemDiffAvailable = false;
                } else {
                    added += diff.getAdded();
                    fixed += diff.getFixed();
                    regressed += diff.getRegressed();
                    systemDiffAvailable &= diff.isDiffAvailable();
                    baselineAvailable |= diff.isBaselineAvailable();
                }
            }
            GovernanceDashboardDTO.DiffSummary diffSummary = GovernanceDashboardDTO.DiffSummary.builder()
                    .added(added).fixed(fixed).regressed(regressed)
                    .diffAvailable(systemDiffAvailable).baselineAvailable(baselineAvailable).build();
            systems.add(GovernanceDashboardDTO.SystemRow.builder()
                    .systemId(system.getSystemId()).systemName(system.getSystemName())
                    .businessLineId(system.getBusinessLineId()).businessLineName(system.getBusinessLineName())
                    .projectCount(projectIdsBySystem.get(system.getSystemId()).size())
                    .open(ledger.open).confirmed(ledger.confirmed)
                    .criticalOpen(ledger.criticalOpen).highOpen(ledger.highOpen)
                    .overdue(ledger.overdue).dueWithin7Days(ledger.dueSoon)
                    .pendingReverify(ledger.pendingReverify).riskAccepted(ledger.riskAccepted)
                    .lastScanAt(lastScanAt == null ? null : DATE_TIME.format(lastScanAt))
                    .lastScanTaskId(lastScanTaskId)
                    .lastScanComplete(hasScan && complete)
                    .incompleteReasons(new ArrayList<String>(reasons))
                    .diffFromPrevious(diffSummary)
                    .build());

            total.add(ledger);
            newSincePrevious += added;
            diffAvailable &= systemDiffAvailable;
            if (hasScan && !complete) {
                incompleteScans++;
            }
            LineAccumulator line = lines.get(system.getBusinessLineId());
            if (line == null) {
                line = new LineAccumulator(system.getBusinessLineId(), system.getBusinessLineName());
                lines.put(system.getBusinessLineId(), line);
            }
            line.add(ledger);
        }
        if (loneBusinessLineName != null) {
            lines.put(businessLineId, new LineAccumulator(businessLineId, loneBusinessLineName));
        }

        systems.sort(SYSTEM_ORDER);
        List<GovernanceDashboardDTO.BusinessLineRow> businessLines = new ArrayList<GovernanceDashboardDTO.BusinessLineRow>();
        for (LineAccumulator line : lines.values()) {
            businessLines.add(line.toRow());
        }
        businessLines.sort(LINE_ORDER);

        // TODO-240 增量：待通报 / 待复测 / 首次结论时延中位数 / 一致率（全部有界聚合，不按项目循环查全量）
        FollowUp followUp = projectIds.isEmpty()
                ? new FollowUp(null, 0, 0, null)
                : computeFollowUpTotals(projectIds);

        return GovernanceDashboardDTO.builder()
                .totals(GovernanceDashboardDTO.Totals.builder()
                        .systems(systems.size())
                        .projects(projectIds.size())
                        .open(total.open).criticalOpen(total.criticalOpen).highOpen(total.highOpen)
                        .overdue(total.overdue).dueWithin7Days(total.dueSoon)
                        .newSincePrevious(newSincePrevious).diffAvailable(diffAvailable)
                        .incompleteScans(incompleteScans)
                        .pendingReverify(total.pendingReverify).riskAccepted(total.riskAccepted)
                        .firstConclusionMedianHours(followUp.firstConclusionMedianHours)
                        .pendingNotify(followUp.pendingNotify)
                        .pendingRetest(followUp.pendingRetest)
                        .aiAgreement(followUp.aiAgreement)
                        .build())
                .systems(systems)
                .businessLines(businessLines)
                .build();
    }

    /** TODO-240 增量字段的聚合（范围内全部项目一次取齐）。 */
    private FollowUp computeFollowUpTotals(List<Long> projectIds) {
        // 待复测：一条聚合（已确认+有复测请求）+ 一条投影（成功扫描时间轴）
        int pendingRetest = followUpFacts.pendingRetestCount(projectIds);

        // 待通报：台账一条 group by（已确认且未 synced）× 逐项目通报适用
        int pendingNotify = 0;
        Map<Long, Boolean> notifyApplicable = followUpFacts.notifyApplicableByProjects(projectIds);
        try {
            for (GovernanceQueryRepository.ProjectCountRow row
                    : repository.countConfirmedNotSyncedByProject(projectIds)) {
                if (row.getProjectId() != null && row.getCnt() != null
                        && Boolean.TRUE.equals(notifyApplicable.get(row.getProjectId()))) {
                    pendingNotify += row.getCnt().intValue();
                }
            }
        } catch (Exception e) {
            log.warn("管理视角聚合：待通报计数取不到，按 0 计：{}", e.getMessage());
        }

        // 首次结论时延中位数：首次出现（一条投影）× 第一条人工结论（一条流水投影）
        Double medianHours = null;
        try {
            Map<Long, Map<Long, LocalDateTime>> conclusionByProject =
                    followUpFacts.firstManualConclusionTimes(projectIds);
            List<Long> hours = new ArrayList<Long>();
            for (Object[] row : projectFindingRepository.findIdAndFirstSeenByProjectIdIn(projectIds)) {
                if (row == null || row.length < 2) {
                    continue;
                }
                Long findingId = row[0] instanceof Number ? ((Number) row[0]).longValue() : null;
                LocalDateTime firstSeenAt = FindingFollowUpFacts.toLocalDateTime(row[1]);
                LocalDateTime conclusionTime = findingId == null || firstSeenAt == null
                        ? null : firstConclusion(conclusionByProject, findingId);
                if (conclusionTime == null) {
                    continue;
                }
                // 负值按 0：出现记录晚于流水（补录）不代表立刻处置
                hours.add(Math.max(ChronoUnit.HOURS.between(firstSeenAt, conclusionTime), 0));
            }
            if (!hours.isEmpty()) {
                java.util.Collections.sort(hours);
                int size = hours.size();
                medianHours = size % 2 == 1
                        ? (double) hours.get(size / 2)
                        : (hours.get(size / 2 - 1) + hours.get(size / 2)) / 2.0;
            }
        } catch (Exception e) {
            log.warn("管理视角聚合：首次结论时延取不到，按 null 计：{}", e.getMessage());
        }

        // 一致率：各项目样本相加后再判阈值
        GovernanceDashboardDTO.AiAgreement aiAgreement = null;
        try {
            AiCalibrationService.Overall overall =
                    aiCalibrationService.overall(projectIds, AI_AGREEMENT_WINDOW_DAYS);
            aiAgreement = GovernanceDashboardDTO.AiAgreement.builder()
                    .samples(overall.getSamples())
                    .agree(overall.getAgree())
                    .rate(overall.getSamples() >= AiCalibrationService.MIN_SAMPLES
                            ? Math.round(overall.getAgree() * 100.0 / overall.getSamples()) / 100.0
                            : null)
                    .build();
        } catch (Exception e) {
            log.warn("管理视角聚合：一致率取不到，按 null 计：{}", e.getMessage());
        }

        return new FollowUp(medianHours, pendingNotify, pendingRetest, aiAgreement);
    }

    /** 跨项目人工结论映射里按 findingId 找第一条人工结论时间。 */
    private static LocalDateTime firstConclusion(Map<Long, Map<Long, LocalDateTime>> conclusionByProject,
                                                 Long findingId) {
        for (Map<Long, LocalDateTime> times : conclusionByProject.values()) {
            LocalDateTime time = times.get(findingId);
            if (time != null) {
                return time;
            }
        }
        return null;
    }

    /** TODO-240 增量字段的聚合结果（取不到为 null / 0，不中断仪表盘）。 */
    private static final class FollowUp {
        private final Double firstConclusionMedianHours;
        private final Integer pendingNotify;
        private final Integer pendingRetest;
        private final GovernanceDashboardDTO.AiAgreement aiAgreement;

        private FollowUp(Double firstConclusionMedianHours, Integer pendingNotify,
                         Integer pendingRetest, GovernanceDashboardDTO.AiAgreement aiAgreement) {
            this.firstConclusionMedianHours = firstConclusionMedianHours;
            this.pendingNotify = pendingNotify;
            this.pendingRetest = pendingRetest;
            this.aiAgreement = aiAgreement;
        }
    }

    /**
     * 各项目最近一次成功扫描的完整性：优先读卡片摘要（有界，完整性 + 前几条告警，足够判类别）；
     * 老任务没有卡片时才按需取完整摘要。没有扫描任务的项目不在这里出现。
     */
    private void loadCompleteness(Map<Long, GovernanceQueryRepository.LatestScanRow> latestScanByProject,
                                  Map<Long, ScanCompleteness> completenessByProject) {
        Map<Long, String> fullSummaries = new HashMap<Long, String>();
        List<Long> missingCard = new ArrayList<Long>();
        for (GovernanceQueryRepository.LatestScanRow row : latestScanByProject.values()) {
            if (row.getResultSummaryCard() == null || row.getResultSummaryCard().trim().isEmpty()) {
                missingCard.add(row.getTaskId());
            }
        }
        if (!missingCard.isEmpty()) {
            for (GovernanceQueryRepository.SummaryRow row : repository.findResultSummaries(missingCard)) {
                fullSummaries.put(row.getTaskId(), row.getResultSummary());
            }
        }
        for (Map.Entry<Long, GovernanceQueryRepository.LatestScanRow> entry : latestScanByProject.entrySet()) {
            GovernanceQueryRepository.LatestScanRow row = entry.getValue();
            completenessByProject.put(entry.getKey(), ScanCompleteness.parse(
                    row.getResultSummaryCard() != null && !row.getResultSummaryCard().trim().isEmpty()
                            ? row.getResultSummaryCard() : fullSummaries.get(row.getTaskId()),
                    row.getTaskId()));
        }
    }

    /**
     * 两个成功扫描谁更新：先比完成时间（没有完成时间用开始时间，都没有按最早），相同再比 id。
     * 查询本身已经按「每项目最新」去重，这里只是对同一项目出现多行时的兜底。
     */
    private static boolean isNewer(GovernanceQueryRepository.LatestScanRow candidate,
                                   GovernanceQueryRepository.LatestScanRow current) {
        LocalDateTime candidateTime = candidate.getEndTime() != null ? candidate.getEndTime() : candidate.getStartTime();
        LocalDateTime currentTime = current.getEndTime() != null ? current.getEndTime() : current.getStartTime();
        int byTime = Comparator.nullsFirst(Comparator.<LocalDateTime>naturalOrder())
                .compare(candidateTime, currentTime);
        if (byTime != 0) {
            return byTime > 0;
        }
        return Long.compare(candidate.getTaskId() == null ? Long.MIN_VALUE : candidate.getTaskId(),
                current.getTaskId() == null ? Long.MIN_VALUE : current.getTaskId()) > 0;
    }

    /**
     * 一个项目的「较上次新增」：取台账域的版本对比（最近一次成功扫描 对 上一次同引擎扫描）。
     * 取不到（没有可比任务、对比抛错、返回不完整）一律按 0 并标记 {@code diffAvailable=false}，
     * 不中断整个仪表盘。
     */
    private GovernanceDashboardDTO.DiffSummary diffFromPrevious(Long projectId, Long taskId) {
        Map<String, Object> diff;
        try {
            diff = findingDiffService.diffFromPrevious(projectId, taskId);
        } catch (Exception e) {
            log.warn("管理视角聚合：版本对比取不到，按 0 计 projectId={} taskId={}：{}", projectId, taskId, e.getMessage());
            return unavailableDiff(false);
        }
        if (diff == null || !(diff.get("summary") instanceof Map)) {
            return unavailableDiff(false);
        }
        Map<?, ?> summary = (Map<?, ?>) diff.get("summary");
        return GovernanceDashboardDTO.DiffSummary.builder()
                .added(number(summary.get("added")))
                .fixed(number(summary.get("fixed")))
                .regressed(number(summary.get("regressed")))
                .diffAvailable(true)
                .baselineAvailable(Boolean.TRUE.equals(diff.get("baselineAvailable")))
                .build();
    }

    private static GovernanceDashboardDTO.DiffSummary unavailableDiff(boolean baselineAvailable) {
        return GovernanceDashboardDTO.DiffSummary.builder()
                .added(0).fixed(0).regressed(0).diffAvailable(false).baselineAvailable(baselineAvailable).build();
    }

    private static int number(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        if (value instanceof String) {
            try {
                return Integer.parseInt(((String) value).trim());
            } catch (NumberFormatException ignored) {
                return 0;
            }
        }
        return 0;
    }

    /** 风险从高到低：严重未关闭 → 高危未关闭 → 逾期 → 7 日内到期 → systemId。 */
    private static final Comparator<GovernanceDashboardDTO.SystemRow> SYSTEM_ORDER = Comparator
            .comparingInt(GovernanceDashboardDTO.SystemRow::getCriticalOpen).reversed()
            .thenComparing(Comparator.comparingInt(GovernanceDashboardDTO.SystemRow::getHighOpen).reversed())
            .thenComparing(Comparator.comparingInt(GovernanceDashboardDTO.SystemRow::getOverdue).reversed())
            .thenComparing(Comparator.comparingInt(GovernanceDashboardDTO.SystemRow::getDueWithin7Days).reversed())
            .thenComparing(GovernanceDashboardDTO.SystemRow::getSystemId,
                    Comparator.nullsLast(Comparator.<Long>naturalOrder()));

    private static final Comparator<GovernanceDashboardDTO.BusinessLineRow> LINE_ORDER = Comparator
            .comparingInt(GovernanceDashboardDTO.BusinessLineRow::getCriticalOpen).reversed()
            .thenComparing(Comparator.comparingInt(GovernanceDashboardDTO.BusinessLineRow::getHighOpen).reversed())
            .thenComparing(Comparator.comparingInt(GovernanceDashboardDTO.BusinessLineRow::getOverdue).reversed())
            .thenComparing(Comparator.comparingInt(GovernanceDashboardDTO.BusinessLineRow::getDueWithin7Days).reversed())
            .thenComparing(GovernanceDashboardDTO.BusinessLineRow::getBusinessLineId,
                    Comparator.nullsLast(Comparator.<Long>naturalOrder()));

    /** 一组台账计数的累加器；初始全 0。 */
    private static final class Ledger {
        int open;
        int confirmed;
        int criticalOpen;
        int highOpen;
        int overdue;
        int dueSoon;
        int pendingReverify;
        int riskAccepted;

        static Ledger of(GovernanceQueryRepository.LedgerCountRow row) {
            Ledger ledger = new Ledger();
            ledger.open = zero(row.getOpenCount());
            ledger.confirmed = zero(row.getConfirmedCount());
            ledger.criticalOpen = zero(row.getCriticalOpenCount());
            ledger.highOpen = zero(row.getHighOpenCount());
            ledger.overdue = zero(row.getOverdueCount());
            ledger.dueSoon = zero(row.getDueSoonCount());
            ledger.pendingReverify = zero(row.getPendingReverifyCount());
            ledger.riskAccepted = zero(row.getRiskAcceptedCount());
            return ledger;
        }

        void add(Ledger other) {
            open += other.open;
            confirmed += other.confirmed;
            criticalOpen += other.criticalOpen;
            highOpen += other.highOpen;
            overdue += other.overdue;
            dueSoon += other.dueSoon;
            pendingReverify += other.pendingReverify;
            riskAccepted += other.riskAccepted;
        }

        private static int zero(Long value) {
            return value == null ? 0 : value.intValue();
        }
    }

    /** 一条业务线下各系统的累加。 */
    private static final class LineAccumulator {
        private final Long businessLineId;
        private final String businessLineName;
        private int systemCount;
        private final Ledger ledger = new Ledger();

        LineAccumulator(Long businessLineId, String businessLineName) {
            this.businessLineId = businessLineId;
            this.businessLineName = businessLineName;
        }

        void add(Ledger systemLedger) {
            systemCount++;
            ledger.add(systemLedger);
        }

        GovernanceDashboardDTO.BusinessLineRow toRow() {
            return GovernanceDashboardDTO.BusinessLineRow.builder()
                    .businessLineId(businessLineId).businessLineName(businessLineName)
                    .systemCount(systemCount).criticalOpen(ledger.criticalOpen).highOpen(ledger.highOpen)
                    .overdue(ledger.overdue).dueWithin7Days(ledger.dueSoon).build();
        }
    }
}
