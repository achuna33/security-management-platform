package com.codeaudit.code_audit_backend.export.report;

import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 报告文案：引擎中文名、耗时、文件大小、代码规模的展示。 */
class ReportLabelsTest {

    @Test
    void engine_usesTheSameChineseNamesAsTheFrontend() {
        assertEquals("Java 深度引擎", ReportLabels.engine("JAVA_DEEP"));
        assertEquals("Go AST 引擎", ReportLabels.engine("GO_DEEP"));
        assertEquals("C# 内置引擎", ReportLabels.engine("csharp_sast"));
        assertEquals("C/C++ 内置引擎", ReportLabels.engine("CPP_SAST"));
        assertEquals("CodeQL 引擎（实验性）", ReportLabels.engine("CODEQL"));
        assertEquals("默认引擎", ReportLabels.engine("INTERNAL"));
        assertEquals("默认引擎", ReportLabels.engine("  "));
        // 未收录的码原样输出，不猜
        assertEquals("SOME_NEW_ENGINE", ReportLabels.engine("SOME_NEW_ENGINE"));
    }

    @Test
    void formatDuration_readsNaturallyAtEveryMagnitude() {
        assertEquals("45 秒", ReportLabels.formatDuration(time(0, 0, 0), time(0, 0, 45)));
        assertEquals("12 分", ReportLabels.formatDuration(time(0, 0, 0), time(0, 12, 0)));
        assertEquals("12 分 30 秒", ReportLabels.formatDuration(time(0, 0, 0), time(0, 12, 30)));
        assertEquals("1 小时", ReportLabels.formatDuration(time(0, 0, 0), time(1, 0, 0)));
        assertEquals("1 小时 2 分", ReportLabels.formatDuration(time(0, 0, 0), time(1, 2, 5)));
        assertNull(ReportLabels.formatDuration(time(0, 1, 0), time(0, 0, 0)), "起止倒挂不给耗时");
        assertNull(ReportLabels.formatDuration(null, time(0, 0, 1)));
        assertNull(ReportLabels.formatDuration(time(0, 0, 0), null));
    }

    @Test
    void formatBytes_picksAReadableUnit() {
        assertEquals("512 B", ReportLabels.formatBytes(512));
        assertEquals("1.0 KB", ReportLabels.formatBytes(1024));
        assertEquals("48.2 MB", ReportLabels.formatBytes(50_541_376L));
        assertEquals("2.0 GB", ReportLabels.formatBytes(2L * 1024 * 1024 * 1024));
    }

    @Test
    void codeStats_textDistinguishesCountedEmptyUnavailableAndTruncated() {
        assertEquals("源文件 1,286 个 · 156,420 行",
                new ProjectCodeStats(true, null, 1286, 156420, 131207, 5_000_000L, false).scaleText());
        assertEquals("源文件 1,286 个，共 156,420 行，其中非空 131,207 行",
                new ProjectCodeStats(true, null, 1286, 156420, 131207, 5_000_000L, false).detailText());

        // 统计了但代码包里没有源码：如实说「未发现」，不是 0 行代码
        assertEquals("未发现源码文件", new ProjectCodeStats(true, null, 0, 0, 0, 0, false).scaleText());

        // 统计不出来：给原因
        assertEquals("—（项目代码包不存在或无法读取）", ProjectCodeStats.unavailable("项目代码包不存在或无法读取").scaleText());

        String truncated = new ProjectCodeStats(true, null, 300_000, 9_000_000, 8_000_000, 2_147_483_648L, true).detailText();
        assertTrue(truncated.endsWith("（超出读取上限，结果不完整）"), truncated);
    }

    private static LocalDateTime time(int hours, int minutes, int seconds) {
        return LocalDateTime.of(2026, 11, 24, hours, minutes, seconds);
    }
}
