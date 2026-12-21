package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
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

    /** 2026-12-21：未完成原因写进总结（status=failed 时），总结卡据此说明为什么没完成；其它终态没有这个字段。 */
    @Test
    void failedStatusCarriesTheIncompleteReason() {
        String reason = "本批有 1 个必检项未完成审计（本批没有目标审计失败，它们是计划里尚未审计的单元，如 [vuln:162693]）；"
                + "重新执行批量审计将自动补审未完成项并收口计划";
        HitDefectAuditBatchResult failed = HitDefectAuditBatchResult.builder()
                .sessionId("s1").total(1).processed(1).status("failed").reason(reason).build();

        assertEquals(reason, build(failed, new BatchAuditSummaryBuilder.OutcomeTally()).summary.get("reason"));
        assertNull(build(result("done", 1, 1, 0, 0, new ArrayList<Map<String, Object>>()),
                new BatchAuditSummaryBuilder.OutcomeTally()).summary.get("reason"), "正常收尾没有这个字段");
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
    void 误报清单带结论摘要() {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.saved(defectSaved(5, "不是漏洞\n参数已绑定，无拼接", vuln("E", "rce", "HIGH", "e.java", "5")));

        Map<?, ?> entry = (Map<?, ?>) list(build(result(1), tally), "falsePositive").get(0);

        assertEquals("不是漏洞 参数已绑定，无拼接", entry.get("conclusion"));
    }

    // ── 误报理由 ───────────────────────────────────────────────────────
    // 线上结论字段是归一化标签（恒为「不是漏洞！」），理由要从模型回答里取：优先取逐链否决原因
    // （chains[].refuteReason），没有逐链原因的回答退回取为「否」的问句证据首句。
    // 下面的文本取自项目 64 批次 #249 的三条真实误报（有删节）。

    private static final String SINK_EV_162687 = "类型—语义错配。三处 file_put_contents Sink 的第一参数（写入路径）均为固定拼接的可信常量："
            + "config_path() . self::$dbConfigFileName(='database.php')、root_path() . '.env-example'、"
            + "public_path() . self::$lockFileName——路径完全不含 $databaseParam 污点，不存在『任意路径写』。"
            + "污点仅出现在 file_put_contents 的第二参数（写入内容/配置值）。";

    /** 单条路径的模型回答（与漏洞表 pathResults[].aiAuditResult 同构） */
    private static String pathAnswer(String sourceOk, String sourceEv, String sinkOk, String sinkEv,
                                     String sanitizerOk, String sanitizerEv) throws Exception {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("is_vulnerable", "不是漏洞！");
        m.put("taint_source_ok", sourceOk);
        m.put("taint_source_evidence", sourceEv);
        m.put("reaches_sink_ok", sinkOk);
        m.put("reaches_sink_evidence", sinkEv);
        m.put("no_effective_sanitizer_ok", sanitizerOk);
        m.put("sanitizer_evidence", sanitizerEv);
        return new ObjectMapper().writeValueAsString(m);
    }

    /** 缺陷级聚合回答（与漏洞表 aiAuditResult 同构）：pathResults[].aiAuditResult 是二次编码的路径回答 */
    private static String aggregate(String... pathAnswers) throws Exception {
        List<Map<String, Object>> paths = new ArrayList<>();
        int index = 0;
        for (String answer : pathAnswers) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("pathIndex", ++index);
            row.put("aiAuditConclusion", "不是漏洞！");
            row.put("aiAuditResult", answer);
            paths.add(row);
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("is_vulnerable", "不是漏洞！");
        root.put("decision", "ALL_PATHS_NOT_VULNERABLE");
        root.put("pathResults", paths);
        return new ObjectMapper().writeValueAsString(root);
    }

    /** 路径回答外加逐链判定（chains[]：verdict + refuteReason） */
    private static String pathAnswerWithChains(String answer, Object... chainIdVerdictReason) throws Exception {
        Map<String, Object> root = new ObjectMapper().readValue(answer, Map.class);
        List<Map<String, Object>> chains = new ArrayList<>();
        for (int i = 0; i < chainIdVerdictReason.length; i += 3) {
            Map<String, Object> chain = new LinkedHashMap<>();
            chain.put("chainId", chainIdVerdictReason[i]);
            chain.put("verdict", chainIdVerdictReason[i + 1]);
            chain.put("refuteReason", chainIdVerdictReason[i + 2]);
            chains.add(chain);
        }
        root.put("chains", chains);
        return new ObjectMapper().writeValueAsString(root);
    }

    private static Map<?, ?> falsePositiveEntry(HitDefectAuditSavedPayload saved) {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.saved(saved);
        return (Map<?, ?>) list(build(result(1), tally), "falsePositive").get(0);
    }

    private static HitDefectAuditSavedPayload defectSavedWithResult(long id, String result, VulnerabilityDTO dto) {
        return HitDefectAuditSavedPayload.builder()
                .defectId(id).status("saved").aiAuditConclusion("不是漏洞！").aiAuditResult(result).defect(dto).build();
    }

    @Test
    void 误报条目带理由_没有逐链原因时取第一处答否的问句的证据首句() throws Exception {
        // #162687：污点源「是」、Sink「否」——取 reaches_sink_evidence；首句「类型—语义错配。」太短，续到第二句
        Map<?, ?> sink = falsePositiveEntry(defectSavedWithResult(162687, aggregate(pathAnswer(
                "是", "Install.php:455 读取请求参数。", "否", SINK_EV_162687, "否", "是针对配置写入锁的状态防护。")),
                vuln("E", "rce", "HIGH", "e.java", "5")));
        String sinkReason = String.valueOf(sink.get("reason"));
        assertTrue(sinkReason.startsWith("类型—语义错配。三处 file_put_contents Sink 的第一参数"), sinkReason);
        assertTrue(sinkReason.endsWith("不存在『任意路径写』。"), sinkReason);
        assertFalse(sinkReason.contains("污点仅出现"), sinkReason);
        assertEquals("不是漏洞！", sink.get("conclusion"));

        // #162690：污点源「否」——取 taint_source_evidence；首句够长，只取首句
        Map<?, ?> source = falsePositiveEntry(defectSavedWithResult(162690, aggregate(pathAnswer(
                "否", "本链无用户可控输入流入 proc_open 的命令参数。commandExecutionCheck()（Install.php:591-600）传给 Version::getVersion() 的实参仅为硬编码字面量。",
                "否", "Sink 未被污点数据触达。", "否", "白名单查表。")),
                vuln("E", "rce", "HIGH", "e.java", "5")));
        assertEquals("本链无用户可控输入流入 proc_open 的命令参数。", source.get("reason"));

        // #162689：源与 Sink 都「是」、无有效净化「否」——取 sanitizer_evidence；行内代码反引号去掉
        Map<?, ?> sanitizer = falsePositiveEntry(defectSavedWithResult(162689, aggregate(pathAnswer(
                "是", "HTTP 参数外部可控：extend/ba/Terminal.php:192 `$this->commandKey = request()->param('command');`",
                "是", "数据流完整：request()->param('command') → proc_open。",
                "否", "路径上存在针对命令注入的有效净化：(1) 命令白名单——Terminal.php:146/151 用 `array_key_exists` 对白名单做严格键校验；"
                        + "(2) Terminal.php:168 `$args = array_map('escapeshellarg', $args);`——extend 用户参数逐个转义。")),
                vuln("E", "rce", "HIGH", "e.java", "5")));
        assertEquals("路径上存在针对命令注入的有效净化：(1) 命令白名单——Terminal.php:146/151 用 array_key_exists 对白名单做严格键校验；"
                + "(2) Terminal.php:168 $args = array_map('escapeshellarg', $args);——extend 用户参数逐个转义。", sanitizer.get("reason"));
    }

    @Test
    void 误报理由_守门证据超长时保留首分句和末分句_结论不丢() throws Exception {
        StringBuilder longEv = new StringBuilder("本链不存在用户可控输入。");
        for (int i = 0; i < 40; i++) {
            longEv.append("第").append(i).append("处调用点的实参都是硬编码字面量，不来自任何请求参数；");
        }
        longEv.append("因此整条链都不可控。");
        String reason = BatchAuditSummaryBuilder.notVulnerableReason(pathAnswer(
                "否", longEv.toString(), "否", "未到达 Sink。", "是", "无净化。"));

        // 首句「本链不存在用户可控输入。」不足 16 字，续到第二句（整段只有末尾一个句号）；再按分号取首尾两个分句
        assertEquals("本链不存在用户可控输入。第0处调用点的实参都是硬编码字面量，不来自任何请求参数…因此整条链都不可控。", reason);
    }

    @Test
    void 误报理由_守门证据只有一整句时在最后一个全角逗号处截断() throws Exception {
        StringBuilder oneSentence = new StringBuilder("写入路径均为固定拼接的可信常量，");
        for (int i = 0; i < 12; i++) {
            oneSentence.append("第").append(i).append("处 file_put_contents 的第一参数是 config_path() 拼接的文件名，");
        }
        oneSentence.append("不构成任意文件写。");
        String reason = BatchAuditSummaryBuilder.notVulnerableReason(pathAnswer(
                "是", "参数可控。", "否", oneSentence.toString(), "否", "状态防护。"));

        assertTrue(reason.length() <= 241, reason);
        assertTrue(reason.endsWith("拼接的文件名…"), reason);
        assertFalse(reason.contains("。"), reason);
    }

    @Test
    void 误报理由_守门证据_多条路径理由相同只留一条_不同用分号连接() throws Exception {
        String noSource = pathAnswer("否", "本链无用户可控输入。", "是", "数据流完整。", "是", "无净化。");
        Map<?, ?> same = falsePositiveEntry(defectSavedWithResult(1, aggregate(noSource, noSource), vuln("A", "t", "LOW", "a.java", "1")));
        assertEquals("本链无用户可控输入。", same.get("reason"));

        String noSink = pathAnswer("是", "参数外部可控。", "否", "类型—语义错配。写入路径是固定常量，不含污点数据。", "否", "状态防护。");
        Map<?, ?> differ = falsePositiveEntry(defectSavedWithResult(2, aggregate(noSource, noSink), vuln("B", "t", "LOW", "b.java", "2")));
        assertEquals("本链无用户可控输入；类型—语义错配。写入路径是固定常量，不含污点数据。", differ.get("reason"));
    }

    @Test
    void 误报理由_优先取模型逐链否决原因_同一条链出现在多条路径里取先出现的() throws Exception {
        // #162689：两条路径各回填了同两条链，措辞不同；按链去重，取先出现的
        String chainA = "命令注入不可达：'command' 请求参数仅作为 Config::get('terminal.commands') 白名单查找键，命令主体全部来自服务器端硬编码配置。";
        String chainB = "Install::terminal 无鉴权执行窗口被安装锁门禁约束：isInstallComplete() 为真即直接 return，系统安装完成后该入口不可达。";
        String path1 = pathAnswerWithChains(pathAnswer(
                        "是", "HTTP 参数外部可控。", "是", "数据流完整。", "否", "路径上存在针对命令注入的有效净化：(1) 命令白名单。"),
                "92a5", "REFUTED", chainA, "a146", "REFUTED", chainB);
        String path2 = pathAnswerWithChains(pathAnswer(
                        "否", "Terminal.php:191 确为攻击者可控的 HTTP 参数，但仅作为白名单查找索引。", "否", "Sink 实际使用硬编码白名单命令。", "否", "双重有效防护。"),
                "92a5", "REFUTED", "app/admin/controller/Ajax.php#terminal 走 authentication=true 分支：非超管即 execError 终止。",
                "a146", "REFUTED", "app/api/controller/Install.php#terminal 在安装未完成时以 exec(false) 跳过鉴权，但命令注入不成立。");

        Map<?, ?> entry = falsePositiveEntry(defectSavedWithResult(162689, aggregate(path1, path2), vuln("E", "rce", "HIGH", "e.java", "5")));

        assertEquals(chainA.substring(0, chainA.length() - 1) + "；" + chainB, entry.get("reason"));
    }

    @Test
    void 误报理由_只取verdict为REFUTED的链_没有可用否决原因时退回守门证据() throws Exception {
        // 非 REFUTED 的链、或 REFUTED 却没写原因，都不算；退回第一处答「否」的问句证据
        String inconclusive = pathAnswerWithChains(pathAnswer(
                "否", "本链无用户可控输入流入命令参数。", "否", "未到达 Sink。", "是", "无净化。"),
                "c1", "INCONCLUSIVE", "链路不成立。", "c2", "REFUTED", "  ");
        assertEquals("本链无用户可控输入流入命令参数。",
                BatchAuditSummaryBuilder.notVulnerableReason(aggregate(inconclusive)));

        String confirmedChain = pathAnswerWithChains(pathAnswer(
                "是", "参数可控。", "否", "类型—语义错配。写入路径是固定常量，不含污点数据。", "否", "状态防护。"),
                "c1", "CONFIRMED", "链路成立。");
        assertEquals("类型—语义错配。写入路径是固定常量，不含污点数据。",
                BatchAuditSummaryBuilder.notVulnerableReason(confirmedChain));
    }

    @Test
    void 误报理由_否决原因超长且首尾拼不进上限时只留末分句_去掉开头的转折词() throws Exception {
        // #162687 的真实否决原因（331 字一句）：前半句在确认入口与污点源，结论在「但」之后
        String realReason = "权威路由清单确认入口 ANY /install/baseConfig 直接指向 Install::baseConfig（调用图零调用者为 PHP 框架路由反射调起所致，非不可达），"
                + "请求参数 hostname/username/password/hostport/database/prefix 确为可控污点；"
                + "但 Sink file_put_contents($envFile, $envFileContent) 的路径参数 $envFile = root_path() . '.env-example' 为固定常量拼接，"
                + "污点只进入写入内容第二参数，写入路径/文件名完全不可控，不构成 ARBITRARY_FILE_WRITE 的路径遍历写语义，类型错配，判否决。";
        String withChain = pathAnswerWithChains(pathAnswer("是", "参数可控。", "否", "类型—语义错配。", "否", "状态防护。"),
                "4edd", "REFUTED", realReason);

        assertEquals("Sink file_put_contents($envFile, $envFileContent) 的路径参数 $envFile = root_path() . '.env-example' 为固定常量拼接，"
                + "污点只进入写入内容第二参数，写入路径/文件名完全不可控，不构成 ARBITRARY_FILE_WRITE 的路径遍历写语义，类型错配，判否决。",
                BatchAuditSummaryBuilder.notVulnerableReason(aggregate(withChain)));
    }

    @Test
    void 误报理由_否决原因超长但首尾拼得下时写成首分句到末分句() throws Exception {
        String head = "envNpmCheck 的用户 POST 参数 manager 先经 in_array 硬编码白名单（Install.php:322）才传入 Version::getVersion（Install.php:323）";
        StringBuilder middle = new StringBuilder("；");
        for (int i = 0; i < 8; i++) {
            middle.append("第").append(i).append("层调用点都只透传白名单校验后的常量，不引入新的请求数据");
        }
        String tail = "无污点进入命令，命令注入不可达。";
        String withChain = pathAnswerWithChains(pathAnswer("否", "本链无用户可控输入。", "否", "未到达。", "是", "无净化。"),
                "dce6", "REFUTED", head + middle + "；" + tail);

        assertEquals(head + "…" + tail, BatchAuditSummaryBuilder.notVulnerableReason(aggregate(withChain)));
    }

    @Test
    void 误报理由_单路径形态_问句在根上_带思考段与代码围栏() {
        String raw = "<think>先看 {\"is_vulnerable\":\"存在漏洞！\"} 的草稿</think>\n```json\n"
                + pathAnswerNoThrows("否", "没有外部输入进入该查询。", "否", "未到达 Sink。", "是", "无净化。")
                + "\n```";
        Map<?, ?> entry = falsePositiveEntry(defectSavedWithResult(3, raw, vuln("C", "t", "LOW", "c.java", "3")));

        assertEquals("没有外部输入进入该查询。", entry.get("reason"));
    }

    @Test
    void 误报理由_回答缺失_读不出JSON_或没有答否的问句时不写该字段() throws Exception {
        assertFalse(falsePositiveEntry(defectSaved(5, "不是漏洞！", vuln("D", "t", "LOW", "d.java", "5"))).containsKey("reason"));
        assertFalse(falsePositiveEntry(defectSavedWithResult(6, "模型给了一段纯文本解释，不是 JSON。", vuln("D", "t", "LOW", "d.java", "6")))
                .containsKey("reason"));
        assertFalse(falsePositiveEntry(defectSavedWithResult(7, aggregate(pathAnswer(
                "是", "参数可控。", "是", "数据流完整。", "是", "无净化。")), vuln("D", "t", "LOW", "d.java", "7")))
                .containsKey("reason"));
        assertNull(BatchAuditSummaryBuilder.notVulnerableReason(null));
    }

    @Test
    void 误报理由_事件没带回答时从缺陷DTO取() throws Exception {
        VulnerabilityDTO dto = vuln("F", "t", "LOW", "f.java", "6");
        dto.setAiAuditResult(aggregate(pathAnswer("否", "没有外部输入进入该查询。", "否", "未到达 Sink。", "是", "无净化。")));

        Map<?, ?> entry = falsePositiveEntry(
                HitDefectAuditSavedPayload.builder().defectId(8L).status("saved").aiAuditConclusion("不是漏洞！").defect(dto).build());

        assertEquals("没有外部输入进入该查询。", entry.get("reason"));
    }

    @Test
    void 误报理由_否决原因带编号且超长_去编号_总述在首分句时接模型的收尾句() throws Exception {
        // #162689 的真实否决原因（468 字，三段编号论据 + 一句收尾）。此前只保留末分句，
        // 理由以「(3) 虽然…」开头、开头的结论「命令注入不成立」整段丢失（批次 #250 现网）
        String enumerated = "调用边真实存在（Ajax.php:221 (new Terminal())->exec()），但命令注入不成立：(1) proc_open 执行的命令主体 100% 来自 config/terminal.php 固定白名单，"
                + "SAST 标记的 param('command') 仅作 array_key_exists 白名单查找键（Terminal.php:140-152），非法键直接 return false，不拼入命令串；"
                + "(2) 唯一进入命令串的用户输入 extend 每段经 escapeshellarg 转义（Terminal.php:165-167）后才 sprintf 嵌入；"
                + "(3) 虽然路由级 noNeedLogin（Ajax.php:24）豁免登录，exec() 内部 Terminal.php:199-211 强制超管鉴权（isLogin+isSuperAdmin，失败抛 HttpResponseException），"
                + "未认证者不可达 proc_open(221)。对未认证攻击者既不可达、对已认证超管亦无可注入数据。";
        String withChain = pathAnswerWithChains(pathAnswer("是", "参数可控。", "是", "数据流完整。", "否", "有效净化。"),
                "92a5", "REFUTED", enumerated);

        assertEquals("调用边真实存在（Ajax.php:221 (new Terminal())->exec()），但命令注入不成立：proc_open 执行的命令主体 100% 来自 config/terminal.php 固定白名单，"
                        + "SAST 标记的 param('command') 仅作 array_key_exists 白名单查找键（Terminal.php:140-152），非法键直接 return false，不拼入命令串"
                        + "…对未认证攻击者既不可达、对已认证超管亦无可注入数据。",
                BatchAuditSummaryBuilder.notVulnerableReason(aggregate(withChain)));
    }

    @Test
    void 误报理由_否决原因带编号且超长_没有收尾句时末分句同样去编号() throws Exception {
        // #162689 的第二条链（392 字，没有收尾句）：退回只留末分句，但「(2)」不再带出来
        String enumerated = "Install::terminal 调用边真实存在（Install.php:95 (new Terminal())->exec(false)），但不可利用："
                + "(1) 安装完成后 public/install.lock 存在且内容为 install-end 时 isInstallComplete() 返回 true，terminal() 直接 return（Install.php:91-93、533-544），链路不可达；"
                + "(2) 安装窗口期（未完成安装）虽 exec(false) 免鉴权，命令注入仍被 getCommand 的白名单（Terminal.php:140-152）与 extend 逐段 escapeshellarg（Terminal.php:165-167）阻断，"
                + "可执行的仅是 npm/composer/ping 等固定白名单命令，属安装向导设计行为，非任意命令注入。";
        String withChain = pathAnswerWithChains(pathAnswer("是", "参数可控。", "是", "数据流完整。", "否", "有效净化。"),
                "a146", "REFUTED", enumerated);

        assertEquals("安装窗口期（未完成安装）虽 exec(false) 免鉴权，命令注入仍被 getCommand 的白名单（Terminal.php:140-152）与 extend 逐段 escapeshellarg（Terminal.php:165-167）阻断，"
                        + "可执行的仅是 npm/composer/ping 等固定白名单命令，属安装向导设计行为，非任意命令注入。",
                BatchAuditSummaryBuilder.notVulnerableReason(aggregate(withChain)));
    }

    @Test
    void 误报理由_两条链的同义否决只留先出现的() throws Exception {
        // 同一缺陷的两条链把同一个否决点各写一遍（措辞相近）：只留一条。只是主题相同、说法不同的不算重复
        String first = "命令注入不可达：'command' 请求参数仅作为 Config::get('terminal.commands') 白名单查找键，命令主体全部来自服务器端硬编码配置。";
        String paraphrase = "命令注入不可达：'command' 请求参数只作为 Config::get('terminal.commands') 白名单查找键，命令主体均来自服务器端硬编码配置。";
        String distinct = "Install::terminal 无鉴权执行窗口被安装锁门禁约束：isInstallComplete() 为真即直接 return，系统安装完成后该入口不可达。";
        assertTrue(BatchAuditSummaryBuilder.bigramSimilarity(first, paraphrase) >= BatchAuditSummaryBuilder.NEAR_DUPLICATE_SIMILARITY);
        assertTrue(BatchAuditSummaryBuilder.bigramSimilarity(first, distinct) < BatchAuditSummaryBuilder.NEAR_DUPLICATE_SIMILARITY);

        String base = pathAnswer("是", "参数可控。", "是", "数据流完整。", "否", "有效净化。");
        assertEquals(first,
                BatchAuditSummaryBuilder.notVulnerableReason(aggregate(pathAnswerWithChains(base,
                        "c1", "REFUTED", first, "c2", "REFUTED", paraphrase))));
        assertEquals(first.substring(0, first.length() - 1) + "；" + distinct,
                BatchAuditSummaryBuilder.notVulnerableReason(aggregate(pathAnswerWithChains(base,
                        "c1", "REFUTED", first, "c2", "REFUTED", distinct))));
    }

    // ── 确认 / 需复核的理由 ─────────────────────────────────────────────
    // 文本取自项目 64 批次 #250 的真实回答（有删节）。

    /** 一条已审缺陷的清单条目（bucket=confirmed / review）。 */
    private static Map<?, ?> auditedEntry(String bucket, long id, String conclusion, String result) {
        BatchAuditSummaryBuilder.OutcomeTally tally = new BatchAuditSummaryBuilder.OutcomeTally();
        tally.saved(HitDefectAuditSavedPayload.builder().defectId(id).status("saved")
                .aiAuditConclusion(conclusion).aiAuditResult(result)
                .defect(vuln("E", "rce", "HIGH", "e.java", "5")).build());
        return (Map<?, ?>) list(build(result(1), tally), bucket).get(0);
    }

    /** 聚合回答：根上的附加字段 + pathResults[]（每行二次编码一份路径回答）。 */
    private static String aggregateOf(Map<String, Object> rootExtras, Map<String, Object>... answers) throws Exception {
        List<Map<String, Object>> paths = new ArrayList<>();
        int index = 0;
        for (Map<String, Object> answer : answers) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", String.valueOf(15576 + index));
            row.put("pathIndex", ++index);
            row.put("aiAuditResult", new ObjectMapper().writeValueAsString(answer));
            paths.add(row);
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("pathResults", paths);
        root.putAll(rootExtras);
        return new ObjectMapper().writeValueAsString(root);
    }

    @Test
    void 确认条目带理由_取代表路径到达Sink的证据首句_去掉问句标签() throws Exception {
        // #162692（硬编码密钥，污点三段论不适用）：三问都是「未知」，证据以问句标签开头
        Map<String, Object> secret = new LinkedHashMap<>();
        secret.put("is_vulnerable", "存在漏洞！");
        secret.put("taint_source_ok", "未知");
        secret.put("taint_source_evidence", "本类型为秘密存在型（CWE-798/CWE-259），污点三段论不适用。");
        secret.put("reaches_sink_ok", "未知");
        secret.put("reaches_sink_evidence", "第2问 credential_usage：该值被真实用作凭证（加密内部数据）。app/common/library/token/Driver.php#L80-81 用它做会话 token 的 HMAC 密钥。");
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("is_vulnerable", "存在漏洞！");
        root.put("decision", "ANY_PATH_VULNERABLE");
        root.put("representativePathId", "15576");
        Map<?, ?> entry = auditedEntry("confirmed", 162692L, "存在漏洞！", aggregateOf(root, secret));

        assertEquals("该值被真实用作凭证（加密内部数据）。", entry.get("reason"));
        assertEquals("存在漏洞！", entry.get("conclusion"));

        // 没有「到达 Sink」的证据时依次退回污点源、净化的证据
        Map<String, Object> noSink = new LinkedHashMap<>();
        noSink.put("is_vulnerable", "存在漏洞！");
        noSink.put("taint_source_evidence", "POST 参数 database 完全由请求方控制，且最终流入 L466 的 SQL 拼接。");
        assertEquals("POST 参数 database 完全由请求方控制，且最终流入 L466 的 SQL 拼接。",
                BatchAuditSummaryBuilder.confirmedReason(aggregateOf(new LinkedHashMap<String, Object>(), noSink)));
    }

    @Test
    void 需复核条目带理由_复核原因码译成中文并接上模型原判的依据() throws Exception {
        // #162686：模型原判「存在漏洞」，PoC 请求行与入口路由不一致，被守门降级复核
        Map<String, Object> original = new LinkedHashMap<>();
        original.put("is_vulnerable", "存在漏洞！");
        original.put("reaches_sink_evidence", "Install.php:465-467 污点值 $databaseParam['database'] 被直接双引号字符串插值进 SQL 并经 PDO::exec 原样执行。到达前置条件可满足。");
        Map<String, Object> review = new LinkedHashMap<>();
        review.put("is_vulnerable", "需要人工复核");
        review.put("decision", "NEEDS_REVIEW");
        review.put("review_reason", "CONFIRMED_WITH_POC_ROUTE_MISMATCH");
        review.put("review_reason_code", "POC_ROUTE_MISMATCH");
        review.put("original_model_answer", new ObjectMapper().writeValueAsString(original));
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("is_vulnerable", "需要人工复核");
        root.put("decision", "PATH_REVIEW_REQUIRED");
        Map<?, ?> entry = auditedEntry("review", 162686L, "需要人工复核", aggregateOf(root, review));

        assertEquals("需要人工复核", entry.get("conclusion"));
        assertEquals("PoC 请求行与入口权威路由不一致（打不存在接口），已降级复核；模型原判「存在漏洞」："
                        + "Install.php:465-467 污点值 $databaseParam['database'] 被直接双引号字符串插值进 SQL 并经 PDO::exec 原样执行。",
                entry.get("reason"));

        // 模型原判不是「存在漏洞」（没给出终局结论）：只有原因码的中文，不硬凑依据
        Map<String, Object> uncertain = new LinkedHashMap<>();
        uncertain.put("is_vulnerable", "需要人工复核");
        uncertain.put("review_reason_code", "MODEL_UNCERTAIN_NOT_TERMINAL");
        assertEquals("模型未给出终局结论", BatchAuditSummaryBuilder.reviewReason(aggregateOf(
                new LinkedHashMap<String, Object>(), uncertain)));
    }

    @Test
    void 复核原因码_码表与前端同文案_方括号里的错误码附在后面_没收录的码原样给出() {
        assertEquals("路径审计失败（基础设施故障，重审可解）（STREAM_ERROR）",
                BatchAuditSummaryBuilder.reviewReasonLabel("PATH_AUDIT_FAILED[STREAM_ERROR]"));
        // 「主码;后缀归因」形态只译主码
        assertEquals("模型未给出终局结论",
                BatchAuditSummaryBuilder.reviewReasonLabel("MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_UNRESOLVED[validateFile]"));
        assertEquals("批次 token 预算熔断（未审计，可续跑）", BatchAuditSummaryBuilder.reviewReasonLabel("AI_BUDGET_EXCEEDED"));
        assertEquals("SOME_NEW_CODE", BatchAuditSummaryBuilder.reviewReasonLabel("SOME_NEW_CODE"), "码表没收录的码不吞掉");
    }

    @Test
    void 需复核条目_没有原因码时退回答未知的问句证据_回答缺失时不写理由() throws Exception {
        Map<String, Object> unknown = new LinkedHashMap<>();
        unknown.put("is_vulnerable", "需要人工复核");
        unknown.put("taint_source_ok", "是");
        unknown.put("taint_source_evidence", "参数可控。");
        unknown.put("reaches_sink_ok", "未知");
        unknown.put("reaches_sink_evidence", "第2问 reachability：补码后仍看不到 Sink 的实现，无法确认是否可达。");
        assertEquals("补码后仍看不到 Sink 的实现，无法确认是否可达。",
                BatchAuditSummaryBuilder.reviewReason(aggregateOf(new LinkedHashMap<String, Object>(), unknown)));

        // 旧消息 / 回答读不出：不写 reason 字段（前端照旧只显示标签）
        assertFalse(auditedEntry("review", 162686L, "需要人工复核", null).containsKey("reason"));
        assertFalse(auditedEntry("confirmed", 162692L, "存在漏洞！", "模型给了一段纯文本解释，不是 JSON。").containsKey("reason"));
        assertNull(BatchAuditSummaryBuilder.reviewReason(null));
        assertNull(BatchAuditSummaryBuilder.confirmedReason(null));
    }

    private static String pathAnswerNoThrows(String sourceOk, String sourceEv, String sinkOk, String sinkEv,
                                             String sanitizerOk, String sanitizerEv) {
        try {
            return pathAnswer(sourceOk, sourceEv, sinkOk, sinkEv, sanitizerOk, sanitizerEv);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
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
