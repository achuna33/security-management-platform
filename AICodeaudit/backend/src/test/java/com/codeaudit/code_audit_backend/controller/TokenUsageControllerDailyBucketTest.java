package com.codeaudit.code_audit_backend.controller;

import org.junit.jupiter.api.Test;

import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * TODO-241 部署复测发现：Token 用量「按日趋势」原来在 SQL 里用 DATE(created_at) 分组。
 * 库内时间实际按 UTC 存（实测本地 13:29 的登录库里记 05:29），得到的是 UTC 日，而标签按服务器本地日生成——
 * 本地 0～8 点的调用被画到前一天，首日这段时间的还会因日期键对不上被丢弃（30 天窗口少 613 次）。
 * 这里锁定改为本地日分桶后的行为。
 */
class TokenUsageControllerDailyBucketTest {

    private static final LocalDate FROM = LocalDate.parse("2026-11-04");

    @Test
    void earlyMorningCallsStayOnTheirOwnLocalDay() {
        List<Object[]> rows = Arrays.asList(
                row(LocalDateTime.parse("2026-11-06T00:30:00"), 10L, 1L),
                row(LocalDateTime.parse("2026-11-06T07:59:59"), 10L, 1L),
                row(LocalDateTime.parse("2026-11-06T08:00:00"), 10L, 1L),
                row(LocalDateTime.parse("2026-11-05T23:59:59"), 10L, 1L));

        Map<String, long[]> buckets = TokenUsageController.bucketByLocalDay(rows, FROM, LocalDate.parse("2026-11-08"));

        assertArrayEquals(new long[]{1, 10, 1}, buckets.get("2026-11-05"), "前一天最后一分钟的调用仍属于前一天");
        assertArrayEquals(new long[]{3, 30, 3}, buckets.get("2026-11-06"), "本地 0～8 点的调用不再被挪到前一天");
    }

    @Test
    void callsOnTheFirstDayBeforeEightAreKeptSoTheDailySumMatchesTheSummary() {
        List<Object[]> rows = Arrays.asList(
                row(LocalDateTime.parse("2026-11-04T00:10:00"), 5L, 5L),
                row(LocalDateTime.parse("2026-11-05T03:00:00"), 7L, 3L),
                row(LocalDateTime.parse("2026-11-03T23:50:00"), 999L, 999L));

        Map<String, long[]> buckets = TokenUsageController.bucketByLocalDay(rows, FROM, LocalDate.parse("2026-11-06"));

        assertArrayEquals(new long[]{1, 5, 5}, buckets.get("2026-11-04"), "首日凌晨的调用不再被丢弃");
        assertArrayEquals(new long[]{1, 7, 3}, buckets.get("2026-11-05"));
        long total = 0;
        for (long[] slot : buckets.values()) {
            total += slot[0];
        }
        assertEquals(2, total, "按日合计应等于窗口内的调用数（窗口外的行不计）");
    }

    @Test
    void missingDaysAreZeroFilledInOrderAndNullRowsGiveAnEmptyTrend() {
        Map<String, long[]> buckets = TokenUsageController.bucketByLocalDay(null, FROM, LocalDate.parse("2026-11-07"));

        assertEquals(Arrays.asList("2026-11-04", "2026-11-05", "2026-11-06"), new ArrayList<String>(buckets.keySet()));
        for (long[] slot : buckets.values()) {
            assertArrayEquals(new long[]{0, 0, 0}, slot);
        }
    }

    @Test
    void acceptsJdbcTimestampsAndTreatsMissingTokensAsZero() {
        List<Object[]> rows = new ArrayList<Object[]>();
        rows.add(new Object[]{Timestamp.valueOf(LocalDateTime.parse("2026-11-05T00:30:00")), null, null});
        rows.add(new Object[]{Timestamp.valueOf(LocalDateTime.parse("2026-11-05T00:31:00")), 4L, 2L});

        Map<String, long[]> buckets = TokenUsageController.bucketByLocalDay(rows, FROM, LocalDate.parse("2026-11-06"));

        assertArrayEquals(new long[]{2, 4, 2}, buckets.get("2026-11-05"));
    }

    private static Object[] row(LocalDateTime createdAt, Long promptTokens, Long completionTokens) {
        return new Object[]{createdAt, promptTokens, completionTokens};
    }
}
