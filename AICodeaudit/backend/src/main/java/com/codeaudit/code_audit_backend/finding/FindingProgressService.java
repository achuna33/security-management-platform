package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.OpsMetricsResponse;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 处置进度（结果体验 v2 TODO-240，设计稿 §6.4）：回答「当天处理不完，还要多久」。
 * 只读聚合，随 {@code GET /api/projects/{id}/ops-metrics} 的 {@code progress} 字段下发。
 *
 * <ul>
 *   <li>pending = 「待你处理」八个分组之和（scope=all，用 {@link NextStepResolver} 同一套派生：
 *       total − follow_up − disposed，两者相加恰为八个活动分组）；</li>
 *   <li>handledToday / dailyAverage7d = 今天（近 7 天）第一次拿到人工结论的条数；
 *       人工结论口径见 {@link FindingFollowUpFacts#firstManualConclusionTimes}；</li>
 *   <li>daysRemaining = pending &gt; 0 且日均 &gt; 0 时 pending / 日均，pending = 0 时为 0，其余 null；</li>
 *   <li>overdue 沿用 ops-metrics 的 sla.overdue（截止日期早于今天且状态 open / confirmed）；</li>
 *   <li>firstConclusionMedianHours = 首次出现（firstSeenAt）→ 第一条人工结论 的时延中位数（小时，
 *       负值按 0）；无样本为 null。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class FindingProgressService {

    private final FindingLedgerQueryService ledgerQueryService;
    private final FindingFollowUpFacts followUpFacts;
    private final ProjectFindingRepository projectFindingRepository;

    @SuppressWarnings("unchecked")
    public OpsMetricsResponse.Progress progress(Long projectId, Integer slaOverdue) {
        OpsMetricsResponse.Progress progress = new OpsMetricsResponse.Progress();
        progress.setOverdue(slaOverdue != null ? slaOverdue : 0);

        // 1. 待你处理 = 全部台账里八个活动分组之和（用列表计数同一套派生，scope=all）
        long pending = 0;
        try {
            Map<String, Object> counts = ledgerQueryService.nextStepCounts(projectId, null, FindingLedgerQueryService.SCOPE_ALL);
            Object groupsObj = counts.get("groups");
            if (groupsObj instanceof Map) {
                Map<String, Integer> groups = (Map<String, Integer>) groupsObj;
                for (String step : NextStepResolver.ALL_STEPS) {
                    if (NextStepResolver.STEP_FOLLOW_UP.equals(step)
                            || NextStepResolver.STEP_DISPOSED.equals(step)) {
                        continue;
                    }
                    Integer count = groups.get(step);
                    if (count != null) {
                        pending += count;
                    }
                }
            }
        } catch (Exception ex) {
            log.warn("处置进度统计待处理数失败 projectId={}: {}", projectId, ex.getMessage());
            return progress; // pending 等取不到就保持 null（overdue 已有值），不补 0
        }
        progress.setPending(pending);

        // 2. 首次人工结论时间（一条流水投影 + 解析）
        Map<Long, LocalDateTime> conclusionTimes = followUpFacts.firstManualConclusionTimes(projectId);
        LocalDate today = LocalDate.now();
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime sevenDaysAgo = now.minusDays(7);
        long handledToday = 0;
        long handled7d = 0;
        for (LocalDateTime time : conclusionTimes.values()) {
            if (time.isAfter(now)) {
                continue;
            }
            if (today.equals(time.toLocalDate())) {
                handledToday++;
            }
            if (time.isAfter(sevenDaysAgo)) {
                handled7d++;
            }
        }
        progress.setHandledToday(handledToday);
        // 日均保留一位小数；daysRemaining 用同一个「展示口径」的日均算（与界面数字自洽，14/0.4=35 而不是 32.7）
        double dailyAverage = round1(handled7d / 7.0);
        progress.setDailyAverage7d(dailyAverage);
        // pending=0 时为 0（已经清完了）；pending>0 但日均=0 / 无数据时 null（算不出还要多久）
        if (pending == 0) {
            progress.setDaysRemaining(0.0);
        } else if (dailyAverage > 0) {
            progress.setDaysRemaining(round1(pending / dailyAverage));
        }

        // 3. 首次出现 → 第一条人工结论的时延中位数（小时；负值按 0）
        List<Long> hours = new ArrayList<Long>();
        try {
            for (Object[] row : projectFindingRepository.findIdAndFirstSeenByProjectId(projectId)) {
                if (row == null || row.length < 2) {
                    continue;
                }
                Long findingId = row[0] instanceof Number ? ((Number) row[0]).longValue() : null;
                LocalDateTime firstSeenAt = FindingFollowUpFacts.toLocalDateTime(row[1]);
                LocalDateTime conclusionTime = findingId != null ? conclusionTimes.get(findingId) : null;
                if (findingId == null || firstSeenAt == null || conclusionTime == null) {
                    continue;
                }
                long hoursBetween = ChronoUnit.HOURS.between(firstSeenAt, conclusionTime);
                hours.add(Math.max(hoursBetween, 0));
            }
        } catch (Exception ex) {
            log.warn("处置进度读取首次出现时间失败 projectId={}: {}", projectId, ex.getMessage());
        }
        progress.setFirstConclusionSamples((long) hours.size());
        progress.setFirstConclusionMedianHours(hours.isEmpty() ? null : round1(median(hours)));
        return progress;
    }

    /** 中位数：偶数个样本取中间两数的均值。 */
    static double median(List<Long> values) {
        List<Long> sorted = new ArrayList<Long>(values);
        Collections.sort(sorted);
        int size = sorted.size();
        if (size == 0) {
            return 0;
        }
        if (size % 2 == 1) {
            return sorted.get(size / 2);
        }
        return (sorted.get(size / 2 - 1) + sorted.get(size / 2)) / 2.0;
    }

    private static Double round1(double value) {
        return Math.round(value * 10.0) / 10.0;
    }
}
