package com.codeaudit.code_audit_backend.util;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 扫描完整性解读：取 {@code audit_tasks.result_summary} 的 {@code completeness} 与 {@code warnings[]}，
 * 口径与前端 CodeAuditPage 的扫描完成通知一致（截断 / 超时 / 解析失败类告警都算没扫全）。
 * 报告的「扫描完整性」小节与仪表盘的「扫描不完整的系统数」共用这一份解读。
 */
class ScanCompletenessTest {

    @Test
    void parse_readsCompletenessAndWarnings() {
        ScanCompleteness summary = ScanCompleteness.parse("{\"completeness\":\"PARTIAL\",\"warnings\":["
                + "{\"code\":\"TAINT_QUERY_TRUNCATED\",\"message\":\"查询被截断\",\"count\":12},"
                + "{\"code\":\"PHP_PARSE_ERRORS\",\"count\":3},"
                + "{\"code\":\"PHP_PARSE_ERRORS\",\"count\":4}]}", 99L);

        assertEquals(ScanCompleteness.Level.PARTIAL, summary.getLevel());
        assertEquals(3, summary.getWarnings().size());
        assertEquals("TAINT_QUERY_TRUNCATED", summary.getWarnings().get(0).getCode());
        assertEquals(Integer.valueOf(12), summary.getWarnings().get(0).getCount());
        assertEquals(Long.valueOf(99L), summary.getTaskId());
        assertTrue(summary.isIncomplete());
        // 类别中文化；同类合并、计数相加
        assertEquals(Arrays.asList("调用链查询被截断", "部分文件解析失败"), summary.reasonLabels());
        assertEquals(Integer.valueOf(12), summary.reasonCount("调用链查询被截断"));
        assertEquals(Integer.valueOf(7), summary.reasonCount("部分文件解析失败"));
    }

    @Test
    void parse_treatsTruncationAndParseWarningsAsIncompleteEvenWhenMarkedComplete() {
        // 引擎把 completeness 写成 COMPLETE，但带着截断类告警：仍按没扫全处理
        ScanCompleteness truncated = ScanCompleteness.parse(
                "{\"completeness\":\"COMPLETE\",\"warnings\":[{\"code\":\"TAINT_QUERY_TIMEOUT\"}]}", 1L);
        assertTrue(truncated.isIncomplete());
        assertEquals(Arrays.asList("调用链查询超时"), truncated.reasonLabels());

        ScanCompleteness parseErrors = ScanCompleteness.parse(
                "{\"completeness\":\"COMPLETE\",\"warnings\":[{\"code\":\"PARSE_ERROR\",\"count\":2}]}", 1L);
        assertTrue(parseErrors.isIncomplete());
        assertEquals(Arrays.asList("部分文件解析失败"), parseErrors.reasonLabels());
    }

    @Test
    void parse_keepsACompleteScanCompleteWhenWarningsAreInformational() {
        ScanCompleteness summary = ScanCompleteness.parse("{\"completeness\":\"COMPLETE\",\"warnings\":["
                + "{\"code\":\"PHP_HTTP_TO_CLI\",\"message\":\"CLI 模式\"},"
                + "{\"code\":\"SAST_FAKE_CHAIN_PRUNED\"}]}", 1L);

        assertFalse(summary.isIncomplete());
        assertTrue(summary.reasonLabels().isEmpty(), "提示类告警不构成「未完成的类别」");
        assertEquals(2, summary.getWarnings().size(), "告警本身照常保留");
    }

    @Test
    void parse_isHonestWhenTheSummaryIsMissingOrUnreadable() {
        assertEquals(ScanCompleteness.Level.UNKNOWN, ScanCompleteness.parse(null, 7L).getLevel());
        assertEquals(ScanCompleteness.Level.UNKNOWN, ScanCompleteness.parse("   ", 7L).getLevel());
        assertEquals(ScanCompleteness.Level.UNKNOWN, ScanCompleteness.parse("not json", 7L).getLevel());
        assertEquals(ScanCompleteness.Level.UNKNOWN, ScanCompleteness.parse("{\"totalVulnerabilities\":5}", 7L).getLevel());
        assertEquals(ScanCompleteness.Level.FAILED,
                ScanCompleteness.parse("{\"completeness\":\"failed\"}", 7L).getLevel(),
                "大小写宽容");

        ScanCompleteness unknown = ScanCompleteness.parse(null, 7L);
        assertTrue(unknown.isIncomplete(), "没有记录不能当作扫全了");
        assertEquals(Arrays.asList("未记录扫描完整性"), unknown.reasonLabels());
        assertNull(ScanCompleteness.parse(null, 7L).getParseError());
    }

    @Test
    void parse_namesAPartialScanWithoutWarningsAndUnrecognisedCodes() {
        // PARTIAL 却没带告警：仍然要给出一个类别，不能因为读不到原因就说完整
        ScanCompleteness silent = ScanCompleteness.parse("{\"completeness\":\"PARTIAL\",\"warnings\":[]}", 1L);
        assertTrue(silent.isIncomplete());
        assertEquals(Arrays.asList("未说明的未完成类别"), silent.reasonLabels());

        // 未收录的码：优先用告警自带的说明，其次用原始码，不猜测
        ScanCompleteness unknownCode = ScanCompleteness.parse("{\"completeness\":\"PARTIAL\",\"warnings\":["
                + "{\"code\":\"SOME_NEW_CODE\",\"message\":\"新引擎的未完成原因\"},"
                + "{\"code\":\"ANOTHER_NEW_CODE\"}]}", 1L);
        assertEquals(Arrays.asList("新引擎的未完成原因", "ANOTHER_NEW_CODE"), unknownCode.reasonLabels());
        assertEquals(Integer.valueOf(1), unknownCode.reasonCount("ANOTHER_NEW_CODE"), "没有 count 就按条数计");
    }

    @Test
    void parse_toleratesWarningShapesOtherThanObjects() {
        ScanCompleteness summary = ScanCompleteness.parse("{\"completeness\":\"PARTIAL\",\"warnings\":["
                + "\"调用链查询被截断\", 42, null, true, {\"message\":\"只有说明\"}]}", 1L);

        assertNotNull(summary);
        assertEquals(ScanCompleteness.Level.PARTIAL, summary.getLevel());
        // 纯文本告警与只带说明的对象照常解读；数字 / 布尔 / 空项不构成告警
        assertEquals(2, summary.getWarnings().size());
        assertNull(summary.getWarnings().get(0).getCode());
        assertEquals("调用链查询被截断", summary.getWarnings().get(0).getMessage());
        List<String> reasons = summary.reasonLabels();
        assertEquals(Arrays.asList("调用链查询被截断", "只有说明"), reasons);
    }

    @Test
    void isIncomplete_isFalseOnlyForACleanCompleteScan() {
        assertFalse(ScanCompleteness.parse("{\"completeness\":\"COMPLETE\"}", 1L).isIncomplete());
        assertFalse(ScanCompleteness.parse("{\"completeness\":\"complete\",\"warnings\":null}", 1L).isIncomplete());
        assertTrue(ScanCompleteness.parse("{\"completeness\":\"FAILED\"}", 1L).isIncomplete());
        assertTrue(ScanCompleteness.parse("{\"completeness\":\"FAILED\"}", 1L).isFailed());
        assertFalse(ScanCompleteness.parse("{\"completeness\":\"PARTIAL\"}", 1L).isFailed());
    }

    @Test
    void categoryLabel_coversTheCodesTheEnginesWrite() {
        assertEquals("调用链查询被截断", ScanCompleteness.categoryLabel("TAINT_QUERY_TRUNCATED", null));
        assertEquals("调用链查询超时", ScanCompleteness.categoryLabel("TAINT_QUERY_TIMEOUT", null));
        assertEquals("部分文件解析失败", ScanCompleteness.categoryLabel("PHP_PARSE_ERRORS", null));
        assertEquals("部分文件解析失败", ScanCompleteness.categoryLabel("PARSE_ERROR", null));
        assertEquals("调用图不完整", ScanCompleteness.categoryLabel("CALL_GRAPH_INCOMPLETE", null));
        assertEquals("污点追踪执行失败", ScanCompleteness.categoryLabel("TAINT_TRACKING_FAILED", null));
        assertEquals("部分发现未能落库", ScanCompleteness.categoryLabel("SAST_FINDING_PERSIST_FAILURES_OMITTED", null));
        assertEquals("AI 巡检覆盖不完整", ScanCompleteness.categoryLabel("AI_MEM_COVERAGE_PARTIAL", null));
        // 未收录的码：有说明用说明，没有就原样返回
        assertEquals("说明文字", ScanCompleteness.categoryLabel("BRAND_NEW", " 说明文字 "));
        assertEquals("BRAND_NEW", ScanCompleteness.categoryLabel("BRAND_NEW", "  "));
    }

    @Test
    void isIncompleteWarningCode_matchesOnlyCodesThatMeanUnanalysedScope() {
        assertTrue(ScanCompleteness.isIncompleteWarningCode("TAINT_QUERY_TRUNCATED"));
        assertTrue(ScanCompleteness.isIncompleteWarningCode("SAST_RULE_STAGE_TIMEOUT"));
        assertTrue(ScanCompleteness.isIncompleteWarningCode("PHP_PARSE_ERRORS"));
        assertTrue(ScanCompleteness.isIncompleteWarningCode("ARTIFACT_EVIDENCE_PERSIST_FAILED"));
        assertTrue(ScanCompleteness.isIncompleteWarningCode("AI_MEM_COVERAGE_MISSING"));
        // 提示类告警不代表有未分析的范围
        assertFalse(ScanCompleteness.isIncompleteWarningCode("PHP_HTTP_TO_CLI"));
        assertFalse(ScanCompleteness.isIncompleteWarningCode("JAVA_DEEP_COMPAT_FALLBACK"));
        assertFalse(ScanCompleteness.isIncompleteWarningCode("SAST_FAKE_CHAIN_PRUNED"));
        assertFalse(ScanCompleteness.isIncompleteWarningCode("PHP_BASELINE_SUPPRESSED"));
        assertFalse(ScanCompleteness.isIncompleteWarningCode(null));
        assertFalse(ScanCompleteness.isIncompleteWarningCode(""));
    }
}
