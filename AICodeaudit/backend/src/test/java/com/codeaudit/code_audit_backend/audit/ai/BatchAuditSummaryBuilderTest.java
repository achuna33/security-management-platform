package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 批量审计收尾总结（纯函数，不进 LLM）：按缺陷分桶与报告同口径、多路径只计一次、
 * 结论优先于路径问题、取消时的未处理计数、清单上限与截断计数、空批次、耗时与模型。
 */
class BatchAuditSummaryBuilderTest {

    private static VulnerabilityDTO vuln(String name, String type, String severity, String file, String line) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setName(name);
        dto.setType(type);
        dto.setSeverity(severity);
        dto.setFile(file);
        dto.setLine(line);
        return dto;
    }

    private static HitDefectAuditSavedPayload defectSaved(long id, String conclusion, VulnerabilityDTO dto) {
        return HitDefectAuditSavedPayload.builder()
                .defectId(id).status("saved").aiAuditConclusion(conclusion).defect(dto).build();
    }

    private static HitDefectAuditSavedPayload pathSaved(long id, int index, int count, String conclusion) {
        return HitDefectAuditSavedPayload.builder()
                .defectId(id).pathId(100L + id * 10 + index).pathIndex(index).pathCount(count)
                .status("saved").aiAuditConclusion(conclusion).build();
    }

    private static HitDefectAuditIssuePayload issue(long id, boolean failed, String code, String message) {
        return HitDefectAuditIssuePayload.builder()
                .defectId(id).status(failed ? "failed" : "skipped").code(code).message(message).build();
    }

    private static Map<String, Object> candidate(long id, String name, String severity) {
        Map<String, Object> m = new HashMap<>();
        m.put("id", id);
        m.put("name", name);
        m.put("severity", severity);
        m.put("file", "F" + id + ".java");
        m.put("lineNumber", id);
        return m;
    }

    private static HitDefectAuditBatchResult result(String status, int total, int processed, int skipped, int failed,
                                                    List<Map<String, Object>> defects) {
        return HitDefectAuditBatchResult.builder()
                .status(status).total(total).processed(processed).skippedCount(skipped).failedCount(failed)
                .defects(defects).build();
    }

    private static HitDefectAuditBatchResult result(int count) {
        List<Map<String, Object>> defects = new ArrayList<>();
        for (long i = 1; i <= count; i++) {
            defects.add(candidate(i, "C" + i, "HIGH"));
        }
        return result("done", count, count, 0, 0, defects);
    }

    private static BatchAuditSummaryBuilder.Built build(HitDefectAuditBatchResult result,
                                                        BatchAuditSummaryBuilder.OutcomeTally tally) {
        return BatchAuditSummaryBuilder.build(result, tally, 240L, 1_000_000L, 1_750_000L);
    }

    private static Map<?, ?> section(BatchAuditSummaryBuilder.Built built, String key) {
        return (Map<?, ?>) built.summary.get(key);
    }

    private static int count(BatchAuditSummaryBuilder.Built built, String key) {
        return ((Number) section(built, "counts").get(key)).intValue();
    }

    private static List<?> list(BatchAuditSummaryBuilder.Built built, String key) {
        return (List<?>) built.summary.get(key);
    }

    private static long idOf(Object entry) {
        return ((Number) ((Map<?, ?>) entry).get("defectId")).longValue();
    }

    @Test
    void 按缺陷级结论分桶_确认清单按严重级排序_正文首行是批次结束计数() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.saved(defectSaved(3, "存在漏洞", vuln("C", "sqli", "MEDIUM", "c.java", "3")));
        tally.saved(defectSaved(1, "存在漏洞：可未授权访问管理接口", vuln("A", "auth", "CRITICAL", "a.java", "1")));
        tally.saved(defectSaved(2, "存在漏洞", vuln("B", "xss", "HIGH", "b.java", "2")));
        tally.saved(defectSaved(4, "需要复核", vuln("D", "idor", "LOW", "d.java", "4")));
        tally.saved(defectSaved(5, "不是漏洞", vuln("E", "rce", "HIGH", "e.java", "5")));

        BatchAuditSummaryBuilder.Built built = build(result(5), tally);

        assertEquals("batch_summary/1", built.summary.get("schema"));
        assertEquals("done", built.summary.get("status"));
        assertEquals(5, count(built, "defectTotal"));
        assertEquals(3, count(built, "confirmed"));
        assertEquals(1, count(built, "review"));
        assertEquals(1, count(built, "falsePositive"));
        assertEquals(0, count(built, "skipped"));
        assertEquals(0, count(built, "failed"));
        assertEquals(0, count(built, "unprocessed"));

        List<?> confirmed = list(built, "confirmed");
        assertEquals(Arrays.asList(1L, 2L, 3L),
                Arrays.asList(idOf(confirmed.get(0)), idOf(confirmed.get(1)), idOf(confirmed.get(2))));
        Map<?, ?> first = (Map<?, ?>) confirmed.get(0);
        assertEquals("A", first.get("name"));
        assertEquals("auth", first.get("type"));
        assertEquals("CRITICAL", first.get("severity"));
        assertEquals("a.java", first.get("file"));
        assertEquals("1", String.valueOf(first.get("line")));
        assertEquals("存在漏洞：可未授权访问管理接口", first.get("conclusion"));

        Map<?, ?> confirmedSeverity = (Map<?, ?>) section(built, "severity").get("confirmed");
        assertEquals(1, ((Number) confirmedSeverity.get("critical")).intValue());
        assertEquals(1, ((Number) confirmedSeverity.get("high")).intValue());
        assertEquals(1, ((Number) confirmedSeverity.get("medium")).intValue());
        assertEquals(0, ((Number) confirmedSeverity.get("low")).intValue());

        assertEquals(5, ((Number) section(built, "targets").get("total")).intValue());
        assertNull(built.summary.get("model"), "没有模型快照时不输出 model");

        String[] lines = built.text.split("\n");
        assertEquals("🏁 批次结束：完成 5 / 跳过 0 / 失败 0 / 总数 5", lines[0]);
        assertEquals("结论分布（按缺陷 5 个）：确认 3 · 需复核 1 · 误报 1 · 跳过 0 · 失败 0", lines[1]);
        assertEquals("确认漏洞严重级：严重 1 / 高 1 / 中 1 / 低 0", lines[2]);
        assertEquals("确认漏洞：", lines[3]);
        assertEquals("- [严重] #1 A（a.java:1）", lines[4]);
        assertTrue(built.text.contains("- [高] #2 B（b.java:2）"));
        assertTrue(built.text.contains("\n需复核：#4 D"));
        assertTrue(built.text.contains("耗时 12 分 30 秒"));
    }

    /** 2026-12-04（批次 #229 实例）：INV-1 守门失败 onDone(status=failed) 的会话总结——首行带「（未完成）」、metadata status=failed。 */
    @Test
    void failedStatusMarksSummaryUnfinished() {
        BatchAuditSummaryBuilder.Built built = build(
                result("failed", 21, 16, 0, 5, new ArrayList<Map<String, Object>>()),
                new BatchAuditSummaryBuilder.OutcomeTally());
        assertEquals("failed", built.summary.get("status"));
        assertTrue(built.text.startsWith("🏁 批次结束（未完成）：完成 16 / 跳过 0 / 失败 5 / 总数 21"),
                "首行应带未完成标记，实际：" + built.text.split("\n")[0]);
        assertEquals("🏁 批次结束（未完成）：完成 16 / 跳过 0 / 失败 5 / 总数 21",
                BatchAuditSummaryBuilder.finishLine(result("failed", 21, 16, 0, 5, null)));
    }

    @Test
    void 分桶与报告同口径() {
        assertEquals("CONFIRMED", com.codeaudit.code_audit_backend.audit.ai.report.BatchAuditReportService
                .conclusionBucket("存在漏洞"));
        assertEquals("NEEDS_REVIEW", com.codeaudit.code_audit_backend.audit.ai.report.BatchAuditReportService
                .conclusionBucket("需要复核"));
        assertEquals("NEEDS_REVIEW", com.codeaudit.code_audit_backend.audit.ai.report.BatchAuditReportService
                .conclusionBucket("人工复核"));
        assertEquals("FALSE_POSITIVE", com.codeaudit.code_audit_backend.audit.ai.report.BatchAuditReportService
                .conclusionBucket("不是漏洞"));
        assertEquals("FALSE_POSITIVE", com.codeaudit.code_audit_backend.audit.ai.report.BatchAuditReportService
                .conclusionBucket("误报"));
    }

    @Test
    void 多路径_路径级事件不给结论_聚合事件只计一次() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.saved(pathSaved(7, 1, 2, "存在漏洞"));
        tally.saved(pathSaved(7, 2, 2, "存在漏洞"));
        tally.saved(defectSaved(7, "存在漏洞", vuln("多路径", "idor", "HIGH", "m.java", "7")));

        BatchAuditSummaryBuilder.Built built = build(
                result("done", 2, 2, 0, 0, Arrays.asList(candidate(7, "C7", "HIGH"))), tally);

        assertEquals(1, count(built, "defectTotal"));
        assertEquals(1, count(built, "confirmed"));
        assertEquals(1, list(built, "confirmed").size());
        // 两条路径各算一个审计目标：目标计数不受按缺陷去重影响
        assertEquals(2, ((Number) section(built, "targets").get("processed")).intValue());
    }

    @Test
    void 只有路径级事件没有聚合_按未处理计() {
        // 取消批次：某缺陷的一条路径审完、聚合尚未发出，不能当成已出结论
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.saved(pathSaved(7, 1, 2, "存在漏洞"));

        BatchAuditSummaryBuilder.Built built = build(
                result("cancelled", 2, 1, 0, 0, Arrays.asList(candidate(7, "C7", "HIGH"))), tally);

        assertEquals(1, count(built, "unprocessed"));
        assertEquals(0, count(built, "confirmed"));
        assertTrue(list(built, "confirmed").isEmpty());
    }

    @Test
    void 缺陷级结论优先于早先的路径失败_只有失败则计入失败并带原因() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.issue(issue(1, true, "HTTP_429", "上游限流"), true);
        tally.saved(defectSaved(1, "存在漏洞", vuln("C1", "sqli", "HIGH", "F1.java", "1")));
        tally.issue(issue(2, true, "HTTP_500", "模型调用失败"), true);

        BatchAuditSummaryBuilder.Built built = build(result(2), tally);

        assertEquals(1, count(built, "confirmed"));
        assertEquals(1, count(built, "failed"));
        assertEquals(0, count(built, "unprocessed"));
        Map<?, ?> failed = (Map<?, ?>) list(built, "failed").get(0);
        assertEquals(2L, ((Number) failed.get("defectId")).longValue());
        assertEquals("HTTP_500", failed.get("code"));
        assertEquals("模型调用失败", failed.get("message"));
        // 失败条目的名称取自批次开始时的候选快照
        assertEquals("C2", failed.get("name"));
        assertTrue(built.text.contains("审计失败：#2 C2（HTTP_500）"));
    }

    @Test
    void 跳过登记原因_互斥跳过计入跳过() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.issue(issue(3, false, "DEFECT_AUDIT_IN_FLIGHT", "该漏洞正在被另一审计任务处理"), false);

        BatchAuditSummaryBuilder.Built built = build(result(3), tally);

        assertEquals(1, count(built, "skipped"));
        assertEquals(2, count(built, "unprocessed"), "没有终态事件的候选计为未处理");
        Map<?, ?> skipped = (Map<?, ?>) list(built, "skipped").get(0);
        assertEquals("DEFECT_AUDIT_IN_FLIGHT", skipped.get("code"));
    }

    @Test
    void 取消批次_未到达的候选计为未处理() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.saved(defectSaved(1, "存在漏洞", vuln("C1", "sqli", "HIGH", "F1.java", "1")));
        tally.saved(defectSaved(2, "不是漏洞", vuln("C2", "xss", "LOW", "F2.java", "2")));

        BatchAuditSummaryBuilder.Built built = build(
                result("cancelled", 5, 2, 0, 0, result(5).getDefects()), tally);

        assertEquals("cancelled", built.summary.get("status"));
        assertEquals(3, count(built, "unprocessed"));
        assertEquals(1, count(built, "confirmed"));
        assertEquals(1, count(built, "falsePositive"));
        assertTrue(built.text.startsWith("🏁 批次结束（已取消）：完成 2 / 跳过 0 / 失败 0 / 总数 5"));
        assertTrue(built.text.contains("· 未处理 3"));
    }

    @Test
    void 清单超上限_截断并计数() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        for (long i = 1; i <= 120; i++) {
            tally.saved(defectSaved(i, "存在漏洞", vuln("C" + i, "sqli", "HIGH", "F" + i + ".java", "1")));
        }
        for (long i = 1000; i < 1060; i++) {
            tally.issue(issue(i, true, "HTTP_500", "模型调用失败 " + i), true);
        }

        BatchAuditSummaryBuilder.Built built = build(result(120), tally);

        assertEquals(120, count(built, "confirmed"), "计数不受清单上限影响");
        assertEquals(BatchAuditSummaryBuilder.MAX_FINDINGS_LISTED, list(built, "confirmed").size());
        assertEquals(BatchAuditSummaryBuilder.MAX_ISSUES_LISTED, list(built, "failed").size());
        Map<?, ?> truncated = section(built, "truncated");
        assertEquals(20, ((Number) truncated.get("confirmed")).intValue());
        assertEquals(10, ((Number) truncated.get("failed")).intValue());
        assertEquals(0, ((Number) truncated.get("review")).intValue());
        // 正文只列前 20 条确认漏洞，其余指明去向
        assertTrue(built.text.contains("…另有 100 条，见漏洞审计页"));
        assertFalse(built.text.contains("- [高] #21 "));
    }

    @Test
    void 结论摘要压成单行并截断() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        StringBuilder longConclusion = new StringBuilder("第一段结论");
        for (int i = 0; i < 40; i++) {
            longConclusion.append("\n  补充说明").append(i);
        }
        tally.saved(defectSaved(1, longConclusion.toString(), vuln("C1", "sqli", "HIGH", "F1.java", "1")));

        Map<?, ?> entry = (Map<?, ?>) list(build(result(1), tally), "confirmed").get(0);
        String conclusion = (String) entry.get("conclusion");
        assertEquals(BatchAuditSummaryBuilder.SNIPPET_CHARS + 1, conclusion.length());
        assertTrue(conclusion.endsWith("…"));
        assertFalse(conclusion.contains("\n"));
    }

    @Test
    void 空批次_提示没有可审计的缺陷() {
        BatchAuditSummaryBuilder.Built built = build(result("done", 0, 0, 0, 0, new ArrayList<Map<String, Object>>()),
                new BatchAuditSummaryBuilder.OutcomeTally());

        assertEquals(0, count(built, "defectTotal"));
        assertTrue(list(built, "confirmed").isEmpty());
        assertTrue(built.text.contains("\n本批次没有可审计的缺陷"));
    }

    @Test
    void 空结论的已审计缺陷_归入需复核() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.saved(defectSaved(11, "   ", vuln("C11", "sqli", "HIGH", "F11.java", "11")));

        BatchAuditSummaryBuilder.Built built = build(
                result("done", 1, 1, 0, 0, Arrays.asList(candidate(11, "C11", "HIGH"))), tally);

        assertEquals(1, count(built, "review"));
        assertEquals(0, count(built, "confirmed"));
        assertEquals(0, count(built, "unprocessed"), "已审计过，不算未处理");
        assertNull(((Map<?, ?>) list(built, "review").get(0)).get("conclusion"));
    }

    @Test
    void 耗时与模型_模型取首个带模型的快照() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.saved(HitDefectAuditSavedPayload.builder()
                .defectId(1L).status("saved").aiAuditConclusion("存在漏洞")
                .defect(vuln("C1", "sqli", "HIGH", "F1.java", "1"))
                .modelSnapshot(HitDefectAuditModelSnapshot.builder()
                        .llmModelAudit("deepseek-v3").llmModelAuditProvider("openai").build())
                .build());

        BatchAuditSummaryBuilder.Built built = build(result(1), tally);

        assertEquals(750_000L, ((Number) built.summary.get("durationMs")).longValue());
        Map<?, ?> model = (Map<?, ?>) built.summary.get("model");
        assertEquals("deepseek-v3", model.get("llmModelAudit"));
        assertEquals("openai", model.get("llmModelAuditProvider"));
        assertTrue(built.text.endsWith("耗时 12 分 30 秒 · 模型 deepseek-v3"));

        // 未经 onStart 直接结束：没有耗时可报，模型单独成行
        BatchAuditSummaryBuilder.Built noStart = BatchAuditSummaryBuilder.build(
                result(1), tally, 240L, null, 1_750_000L);
        assertNull(noStart.summary.get("durationMs"));
        assertFalse(noStart.text.contains("耗时"));
        assertTrue(noStart.text.endsWith("\n模型 deepseek-v3"));
    }

    @Test
    void 候选快照缺席_仍按终态事件统计() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.saved(defectSaved(1, "不是漏洞", vuln("C1", "rce", "HIGH", "F1.java", "1")));

        BatchAuditSummaryBuilder.Built built = build(result("done", 1, 1, 0, 0, null), tally);

        assertEquals(1, count(built, "defectTotal"));
        assertEquals(1, count(built, "falsePositive"));
    }

    @Test
    void 耗时格式_小时与秒() {
        assertEquals("1 小时 2 分", BatchAuditSummaryBuilder.formatDuration(3_725_000L));
        assertEquals("45 秒", BatchAuditSummaryBuilder.formatDuration(45_000L));
        assertEquals("0 秒", BatchAuditSummaryBuilder.formatDuration(-5L));
    }
}
