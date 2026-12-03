package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.OpsMetricsResponse;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.when;

/**
 * 处置进度（TODO-240 B5）：pending = 八个「待你处理」分组之和；今日 / 近 7 日日均按第一次人工结论口径；
 * daysRemaining 的三态；首次结论时延中位数（负值按 0、无样本为 null）。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class FindingProgressServiceTest {

    private static final Long PROJECT_ID = 7L;

    @Mock
    private FindingLedgerQueryService ledgerQueryService;
    @Mock
    private FindingFollowUpFacts followUpFacts;
    @Mock
    private ProjectFindingRepository projectFindingRepository;

    private FindingProgressService service;

    private final Map<Long, LocalDateTime> conclusionTimes = new LinkedHashMap<Long, LocalDateTime>();
    private final List<Object[]> firstSeenRows = new ArrayList<Object[]>();

    @BeforeEach
    void setUp() {
        service = new FindingProgressService(ledgerQueryService, followUpFacts, projectFindingRepository);
        when(followUpFacts.firstManualConclusionTimes(PROJECT_ID)).thenReturn(conclusionTimes);
        when(projectFindingRepository.findIdAndFirstSeenByProjectId(PROJECT_ID)).thenReturn(firstSeenRows);
    }

    @Test
    void pendingIsTheSumOfTheEightActiveGroups() {
        // 10 个分组各 1 条（follow_up=10、disposed=5）：pending = 八个活动分组之和
        Map<String, Integer> groups = new LinkedHashMap<String, Integer>();
        for (String step : NextStepResolver.ALL_STEPS) {
            groups.put(step, 1);
        }
        groups.put(NextStepResolver.STEP_FOLLOW_UP, 10);
        groups.put(NextStepResolver.STEP_DISPOSED, 5);
        when(ledgerQueryService.nextStepCounts(PROJECT_ID, null, FindingLedgerQueryService.SCOPE_ALL))
                .thenReturn(counts(groups));

        OpsMetricsResponse.Progress progress = service.progress(PROJECT_ID, 3);

        assertEquals(8L, progress.getPending(), "八个「待你处理」分组之和（follow_up / disposed 除外）");
        assertEquals(Integer.valueOf(3), progress.getOverdue(), "overdue 沿用 sla.overdue");
    }

    @Test
    void handledTodayAndDailyAverageAndDaysRemaining() {
        stubPending(14);
        LocalDateTime now = LocalDateTime.now();
        conclusionTimes.put(1L, now.minusHours(1));            // 今天
        conclusionTimes.put(2L, now.minusHours(2));            // 今天
        conclusionTimes.put(3L, now.minusDays(2));             // 7 天内
        conclusionTimes.put(4L, now.minusDays(30));            // 窗口外
        conclusionTimes.put(5L, now.plusHours(1));             // 未来时间戳（脏数据）：跳过

        OpsMetricsResponse.Progress progress = service.progress(PROJECT_ID, 0);

        assertEquals(2L, progress.getHandledToday());
        assertEquals(Double.valueOf(0.4), progress.getDailyAverage7d(), "3 条 / 7 天");
        assertEquals(Double.valueOf(35.0), progress.getDaysRemaining(), "14 / 0.4");
    }

    @Test
    void pendingZeroMeansDone_dailyAverageZeroMeansNull() {
        stubPending(0);
        OpsMetricsResponse.Progress progress = service.progress(PROJECT_ID, 0);
        assertEquals(Double.valueOf(0.0), progress.getDaysRemaining(), "pending=0：已经清完");

        stubPending(9);
        OpsMetricsResponse.Progress noData = service.progress(PROJECT_ID, 0);
        assertNull(noData.getDaysRemaining(), "pending>0 但日均=0：算不出还要多久，为 null");
    }

    @Test
    void firstConclusionMedianHours_clampsNegativesToZero_andIsNullWithoutSamples() {
        stubPending(0);
        LocalDateTime now = LocalDateTime.now();
        // 时延：出现 → 结论；[3, 1(负→0), 2] → 中位数 2；负值（流水晚于出现，补录形态）按 0
        firstSeenRows.add(row(1L, now.minusHours(10)));
        conclusionTimes.put(1L, now.minusHours(7));
        firstSeenRows.add(row(2L, now.minusHours(1)));
        conclusionTimes.put(2L, now.minusHours(2));
        firstSeenRows.add(row(3L, now.minusHours(4)));
        conclusionTimes.put(3L, now.minusHours(2));

        OpsMetricsResponse.Progress progress = service.progress(PROJECT_ID, 0);
        assertEquals(Long.valueOf(3), progress.getFirstConclusionSamples());
        assertEquals(Double.valueOf(2.0), progress.getFirstConclusionMedianHours());
    }

    @Test
    void firstConclusionMedianHoursIsNullWithoutSamples() {
        stubPending(0);
        OpsMetricsResponse.Progress progress = service.progress(PROJECT_ID, 0);
        assertNull(progress.getFirstConclusionMedianHours(), "没有样本：null，不补 0");
        assertEquals(Long.valueOf(0), progress.getFirstConclusionSamples());
    }

    /* ═══════════════════ 工具 ═══════════════════ */

    /** 计数响应：priority_confirm = pending（活动分组之一），其余全 0 → 八组之和恰为 pending。 */
    private void stubPending(long pending) {
        Map<String, Integer> groups = new LinkedHashMap<String, Integer>();
        for (String step : NextStepResolver.ALL_STEPS) {
            groups.put(step, 0);
        }
        groups.put(NextStepResolver.STEP_PRIORITY_CONFIRM, (int) pending);
        when(ledgerQueryService.nextStepCounts(PROJECT_ID, null, FindingLedgerQueryService.SCOPE_ALL))
                .thenReturn(counts(groups));
    }

    private static Map<String, Object> counts(Map<String, Integer> groups) {
        Map<String, Object> counts = new LinkedHashMap<String, Object>();
        counts.put("groups", groups);
        return counts;
    }

    private static Object[] row(Long findingId, LocalDateTime firstSeenAt) {
        return new Object[]{findingId, Timestamp.valueOf(firstSeenAt)};
    }
}
