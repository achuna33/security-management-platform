package com.codeaudit.code_audit_backend.audit.ai.report;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import com.codeaudit.code_audit_backend.audit.ai.debrief.AuditDebriefService;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 12-批次审计报告：模型组装——一句话结论分档（中英文严重度归一）、
 * 明细行（链路径/判定中文/链处置/逐路径证据/同点去重冲突标记）、
 * 覆盖统计对账、Markdown 渲染一致性、复盘段可跳过。
 */
class BatchAuditReportServiceTest {

    private VulnerabilityService vulnerabilityService;
    private ProjectConfigService projectConfigService;
    private AuditChainStoreService chainStoreService;
    private AuditDebriefService debriefService;
    private JdbcTemplate jdbc;
    private BatchAuditReportService service;

    @BeforeEach
    void setUp() {
        vulnerabilityService = mock(VulnerabilityService.class);
        projectConfigService = mock(ProjectConfigService.class);
        chainStoreService = mock(AuditChainStoreService.class);
        debriefService = mock(AuditDebriefService.class);
        jdbc = mock(JdbcTemplate.class);
        service = new BatchAuditReportService(vulnerabilityService, chainStoreService, debriefService, jdbc,
                projectConfigService);
    }

    private static final Long PROJECT_ID = 7L;

    /** 桩：不带引擎口径的项目行（项目没有配置引擎 / 引擎口径无任务时的回退路径）；带结论的行即已审集合。 */
    private void projectRows(List<VulnerabilityDTO> all) {
        when(vulnerabilityService.getVulnerabilitiesByProjectId(PROJECT_ID)).thenReturn(all);
    }

    private static Map<String, Object> logRow(String eventType, String createdAt) {
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("event_type", eventType);
        row.put("status", "SUCCESS");
        row.put("model_name", "m");
        row.put("detail_json", null);
        row.put("created_at", createdAt);
        return row;
    }

    @Test
    void auditedSetFollowsTheLedgerScopeOfTheProjectEngine() {
        // 不带引擎解析任务会落到其它引擎的任务（项目 #64：5 行、0 已审）；
        // 台账按项目配置引擎取「最近一次成功扫描任务」（48 行、45 行有结论）——报告与台账同范围
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setEngine(AnalysisEngineCodes.PHP_SAST);
        when(projectConfigService.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(vulnerabilityService.getVulnerabilitiesByProjectId(7L, AnalysisEngineCodes.PHP_SAST)).thenReturn(
                new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(31L, null, "high", null), vuln(21L, "存在漏洞！", "high", null))));
        when(vulnerabilityService.getVulnerabilitiesByProjectId(7L))
                .thenReturn(new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(99L, null, "high", null))));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());

        Map<String, Object> report = service.buildReport(7L, false);

        Map<?, ?> header = (Map<?, ?>) report.get("header");
        assertEquals(Integer.valueOf(1), header.get("auditedCount"));
        assertEquals(Integer.valueOf(1), header.get("confirmed"));
        // 「项目发现」与已审集合出自同一份台账范围的行（1 未审 + 1 已审），不会落回其它引擎的任务
        assertEquals(Integer.valueOf(2), header.get("projectTotal"));
        verify(vulnerabilityService, never()).getVulnerabilitiesByProjectId(7L);
    }

    @Test
    void fallsBackToAnyEngineWhenTheProjectEngineHasNoScanTask() {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setEngine(AnalysisEngineCodes.GO_DEEP);
        when(projectConfigService.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(vulnerabilityService.getVulnerabilitiesByProjectId(7L, AnalysisEngineCodes.GO_DEEP))
                .thenReturn(new ArrayList<VulnerabilityDTO>());
        projectRows(new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(5L, "误报", "低危", null))));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());

        Map<?, ?> header = (Map<?, ?>) service.buildReport(7L, false).get("header");

        assertEquals(Integer.valueOf(1), header.get("auditedCount"));
        assertEquals(Integer.valueOf(1), header.get("projectTotal"));
        assertEquals(Integer.valueOf(1), header.get("falsePositive"));
    }

    @Test
    void latestBatchIsTheNewestCompletedWindowNotTheOldest() {
        projectRows(new ArrayList<VulnerabilityDTO>());
        // 查询 ORDER BY id DESC：新→旧。12-17 一批、10-08 一批（此前取的是最早那一批）。
        // created_at 是审计日志表里的 UTC 墙上时间（#246 实际 12-17 00:07–00:44 本地时间）
        final List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>(Arrays.asList(
                logRow("BATCH_COMPLETE", "2026-12-16 16:44:15.938298"),
                logRow("BATCH_START", "2026-12-16 16:07:51.467943"),
                logRow("BATCH_COMPLETE", "2026-10-08 11:41:03"),
                logRow("BATCH_START", "2026-10-08 11:37:18")));
        when(jdbc.queryForList(org.mockito.ArgumentMatchers.argThat(
                (String sql) -> sql.contains("BATCH_START")), eq(Object.class.cast(7L))))
                .thenAnswer(inv -> new ArrayList<Map<String, Object>>(rows));

        Map<String, Object> report = service.buildReport(7L, false);

        Map<?, ?> batch = (Map<?, ?>) ((Map<?, ?>) report.get("header")).get("batch");
        assertEquals(localTextOf("2026-12-16T16:07:51.467943"), batch.get("startedAt"));
        // 换算到本地时间并截到毫秒：与 generatedAt、批次作业的 createdAt 同一时间基准、同一精度
        assertEquals(localTextOf("2026-12-16T16:44:15.938298"), batch.get("completedAt"));
        assertFalse(String.valueOf(batch.get("completedAt")).length() > 23, String.valueOf(batch.get("completedAt")));
    }

    /** UTC 墙上时间 → 本地时间文本（毫秒精度），与被测方法同一基准、独立写一遍。 */
    private static String localTextOf(String utcText) {
        return java.time.LocalDateTime.parse(utcText).atZone(java.time.ZoneOffset.UTC)
                .withZoneSameInstant(java.time.ZoneId.systemDefault()).toLocalDateTime()
                .truncatedTo(java.time.temporal.ChronoUnit.MILLIS).toString();
    }

    /** 带会话的日志行（ai_audit_logs.session_id 是审计批次/点名审计的会话 id）。 */
    private static Map<String, Object> logRow(String eventType, String createdAt, String sessionId,
                                               String model, String detailJson) {
        Map<String, Object> row = logRow(eventType, createdAt);
        row.put("session_id", sessionId);
        row.put("model_name", model);
        row.put("detail_json", detailJson);
        return row;
    }

    private Map<?, ?> batchOfReport() {
        Map<String, Object> report = service.buildReport(7L, false);
        return (Map<?, ?>) ((Map<?, ?>) report.get("header")).get("batch");
    }

    @Test
    void concurrentAuditsPairStartAndCompleteBySessionNotByAdjacency() {
        projectRows(new ArrayList<VulnerabilityDTO>());
        // 现网 2026-12-17（批次 #250）：批次 cc0c…（glm-5.3，23:00:22 起）在跑时点名审计了 #162693
        //（6b5e…，glm-4.5，23:02:42–23:19:47），两批的 START/COMPLETE 交错落库。就近配对会把窗口拼成
        // 「23:02:42 起步、模型 glm-4.5、23:30:59 结束、8/8」——起步、模型、结束、数量各来自一次审计。
        // 查询 ORDER BY id DESC：新→旧
        when(jdbc.queryForList(org.mockito.ArgumentMatchers.argThat(
                (String sql) -> sql.contains("BATCH_START")), eq(Object.class.cast(7L))))
                .thenAnswer(inv -> new ArrayList<Map<String, Object>>(Arrays.asList(
                        logRow("BATCH_COMPLETE", "2026-12-16 23:30:59.632713", "cc0c", "glm-5.3",
                                "{\"total\":8,\"processed\":8,\"failed\":0}"),
                        logRow("BATCH_COMPLETE", "2026-12-16 23:19:47.325605", "6b5e", null,
                                "{\"total\":1,\"processed\":1}"),
                        logRow("BATCH_START", "2026-12-16 23:02:42.669329", "6b5e", "glm-4.5", null),
                        logRow("BATCH_START", "2026-12-16 23:00:22.655320", "cc0c", "glm-5.3", null))));

        Map<?, ?> batch = batchOfReport();

        assertEquals(localTextOf("2026-12-16T23:00:22.655320"), batch.get("startedAt"));
        assertEquals("glm-5.3", batch.get("model"));
        assertEquals(localTextOf("2026-12-16T23:30:59.632713"), batch.get("completedAt"));
        assertEquals(8, ((Number) batch.get("total")).intValue());
    }

    @Test
    void newerCompleteOfANamedAuditIsNotStitchedOntoTheRunningBatchStart() {
        projectRows(new ArrayList<VulnerabilityDTO>());
        // 同上两个会话，这次点名审计后结束：窗口应是它自己的（23:02:42–23:19:47、glm-4.5、1 条），
        // 而不是批次的起步时间与模型
        when(jdbc.queryForList(org.mockito.ArgumentMatchers.argThat(
                (String sql) -> sql.contains("BATCH_START")), eq(Object.class.cast(7L))))
                .thenAnswer(inv -> new ArrayList<Map<String, Object>>(Arrays.asList(
                        logRow("BATCH_COMPLETE", "2026-12-16 23:33:00.000000", "6b5e", null,
                                "{\"total\":1,\"processed\":1}"),
                        logRow("BATCH_COMPLETE", "2026-12-16 23:30:59.632713", "cc0c", "glm-5.3",
                                "{\"total\":8,\"processed\":8}"),
                        logRow("BATCH_START", "2026-12-16 23:02:42.669329", "6b5e", "glm-4.5", null),
                        logRow("BATCH_START", "2026-12-16 23:00:22.655320", "cc0c", "glm-5.3", null))));

        Map<?, ?> batch = batchOfReport();

        assertEquals(localTextOf("2026-12-16T23:02:42.669329"), batch.get("startedAt"));
        assertEquals("glm-4.5", batch.get("model"));
        assertEquals(localTextOf("2026-12-16T23:33:00.000000"), batch.get("completedAt"));
        assertEquals(1, ((Number) batch.get("total")).intValue());
    }

    @Test
    void completeWhoseStartFellOutOfTheWindowIsNotStitchedOntoAnotherSession() {
        projectRows(new ArrayList<VulnerabilityDTO>());
        // 点名审计 6b5e… 最后结束，但它的 START 在 40 行窗口之外：不能把它接到批次 cc0c… 的 START 上；
        // 报告头退回最近一个拼得全的窗口（批次 cc0c…）
        when(jdbc.queryForList(org.mockito.ArgumentMatchers.argThat(
                (String sql) -> sql.contains("BATCH_START")), eq(Object.class.cast(7L))))
                .thenAnswer(inv -> new ArrayList<Map<String, Object>>(Arrays.asList(
                        logRow("BATCH_COMPLETE", "2026-12-16 23:19:47.325605", "6b5e", null,
                                "{\"total\":1,\"processed\":1}"),
                        logRow("BATCH_COMPLETE", "2026-12-16 23:10:00.000000", "cc0c", "glm-5.3",
                                "{\"total\":8,\"processed\":8}"),
                        logRow("BATCH_START", "2026-12-16 23:00:22.655320", "cc0c", "glm-5.3", null))));

        Map<?, ?> batch = batchOfReport();

        assertEquals(localTextOf("2026-12-16T23:00:22.655320"), batch.get("startedAt"));
        assertEquals("glm-5.3", batch.get("model"));
        assertEquals(localTextOf("2026-12-16T23:10:00.000000"), batch.get("completedAt"));
    }

    @Test
    void allSkippedCompletionIsNotTakenAsTheReportWindow() {
        projectRows(new ArrayList<VulnerabilityDTO>());
        // 现网 2026-12-17 11:22：一次点名审计被同缺陷的互斥锁整条跳过（一条都没审），收尾记
        // BATCH_COMPLETE status=skipped（total 1 / skipped 1）。它比批次 cc0c… 新，但不是报告窗口
        Map<String, Object> skipped = logRow("BATCH_COMPLETE", "2026-12-17 03:22:33.000000", "2f76", null,
                "{\"total\":1,\"processed\":0,\"skipped\":1,\"failed\":0,\"skippedInFlight\":1}");
        skipped.put("status", "skipped");
        when(jdbc.queryForList(org.mockito.ArgumentMatchers.argThat(
                (String sql) -> sql.contains("BATCH_START")), eq(Object.class.cast(7L))))
                .thenAnswer(inv -> new ArrayList<Map<String, Object>>(Arrays.asList(
                        skipped,
                        logRow("BATCH_START", "2026-12-17 03:22:33.000000", "2f76", null, null),
                        logRow("BATCH_COMPLETE", "2026-12-16 23:30:59.632713", "cc0c", "glm-5.3",
                                "{\"total\":8,\"processed\":8}"),
                        logRow("BATCH_START", "2026-12-16 23:00:22.655320", "cc0c", "glm-5.3", null))));

        Map<?, ?> batch = batchOfReport();

        assertEquals(localTextOf("2026-12-16T23:00:22.655320"), batch.get("startedAt"));
        assertEquals(localTextOf("2026-12-16T23:30:59.632713"), batch.get("completedAt"));
        assertEquals(8, ((Number) batch.get("total")).intValue());
    }

    @Test
    void auditLogTimesAreConvertedFromUtcAndReadFailuresPassThrough() {
        // 读不出时间：原样返回，不让一个坏时间拖垮报告
        assertEquals("not-a-time", BatchAuditReportService.logTimeToLocal("not-a-time"));
        assertEquals("null", BatchAuditReportService.logTimeToLocal(null));
        assertNull(BatchAuditReportService.localTextToLogTimeText("not-a-time"));
        // 驱动若回 Timestamp（已按本地时区换算），原样取本地时间，不再从 UTC 换一次
        assertEquals("2026-12-17T05:27:58.952", BatchAuditReportService.logTimeToLocal(
                java.sql.Timestamp.valueOf("2026-12-17 05:27:58.952765")));
        // 互逆：本地 → 日志表 UTC 文本，微秒保留
        assertEquals("2026-12-16 21:27:58.952000",
                BatchAuditReportService.localTextToLogTimeText(BatchAuditReportService.logTimeToLocal("2026-12-16 21:27:58.952765")));
    }

    @Test
    void failuresAfterBatchComparesOnTheAuditLogTimeBase() {
        projectRows(new ArrayList<VulnerabilityDTO>());
        // 现网 #162698 单条重审：日志表里是 UTC 的 21:24–21:27（本地 05:24–05:27）。查询 ORDER BY id DESC：新→旧
        final List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>(Arrays.asList(
                logRow("BATCH_COMPLETE", "2026-12-16 21:27:58.952765"),
                logRow("BATCH_START", "2026-12-16 21:24:18.609607")));
        when(jdbc.queryForList(org.mockito.ArgumentMatchers.argThat(
                (String sql) -> sql.contains("BATCH_START")), eq(Object.class.cast(7L))))
                .thenAnswer(inv -> new ArrayList<Map<String, Object>>(rows));

        service.buildReport(7L, false);

        // 界限按日志表的 UTC 文本传，而不是 Timestamp.valueOf(本地文本)——那样会被驱动再换算一次，提前 8 小时
        org.mockito.ArgumentCaptor<Object> bound = org.mockito.ArgumentCaptor.forClass(Object.class);
        verify(jdbc).queryForObject(org.mockito.ArgumentMatchers.argThat(
                (String sql) -> sql.contains("DEFECT_AUDIT_FAILED") && sql.contains("created_at >")),
                eq(Integer.class), eq(Object.class.cast(7L)), bound.capture());
        assertEquals("2026-12-16 21:27:58.952000", bound.getValue());
    }

    private static VulnerabilityDTO vuln(long id, String conclusion, String severity, String aggregate) {
        VulnerabilityDTO v = new VulnerabilityDTO();
        v.setId(id);
        v.setType("XXE");
        v.setSeverity(severity);
        v.setFile("com/flux/Foo.class");
        v.setMethodName("run");
        v.setAiAuditConclusion(conclusion);
        v.setAiAuditResult(aggregate);
        return v;
    }

    /** 同位置同类型 → 同一去重组；不同方法名 → 不同组。 */
    private static void at(VulnerabilityDTO v, String methodName) {
        v.setMethodName(methodName);
    }

    @Test
    void headerClassifiesVerdictsAndRendersLine() {
        VulnerabilityDTO confirmedHigh = vuln(1L, "确认为漏洞", "high", null);
        at(confirmedHigh, "a");
        VulnerabilityDTO confirmedCritical = vuln(2L, "存在漏洞！", "critical", null);
        at(confirmedCritical, "b");
        VulnerabilityDTO review = vuln(3L, "需要人工复核", "中危", null);
        at(review, "c");
        VulnerabilityDTO falsePositive = vuln(4L, "不是漏洞！", "低危", null);
        at(falsePositive, "d");
        projectRows(new ArrayList<VulnerabilityDTO>(
                Arrays.asList(confirmedHigh, confirmedCritical, review, falsePositive)));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());

        Map<String, Object> report = service.buildReport(7L, false);
        Map<?, ?> header = (Map<?, ?>) report.get("header");
        assertEquals(Integer.valueOf(2), header.get("confirmed"));
        assertEquals(Integer.valueOf(1), header.get("falsePositive"));
        assertEquals(Integer.valueOf(1), header.get("needsReview"));
        // 英文严重度归一：high→高、critical→严重，不再漏计成「低」
        assertEquals(Integer.valueOf(1), header.get("confirmedHigh"));
        assertEquals(Integer.valueOf(1), header.get("confirmedCritical"));
        assertEquals(Integer.valueOf(0), header.get("confirmedLow"));
        assertEquals(Integer.valueOf(1), header.get("reviewMedium"));
        String line = String.valueOf(header.get("verdictLine"));
        assertTrue(line.contains("确认 2"));
        assertTrue(line.contains("严重 1 / 高 1"));
        assertTrue(line.contains("待人工复核 1"));
        assertTrue(line.contains("误报 1"));
        // 覆盖度口径可见
        assertEquals(Integer.valueOf(4), header.get("auditedCount"));
        assertEquals(Integer.valueOf(4), header.get("projectTotal"));
    }

    @Test
    void sameSinkDuplicatesMergeIntoOneRowWithConflictFlag() {
        // 同 file#method 同类型，两条结论矛盾（待复核 vs 误报）→ 一行、结论冲突、保守计入待复核
        VulnerabilityDTO review = vuln(11L, "需要人工复核", "high", null);
        VulnerabilityDTO falsePositive = vuln(10L, "不是漏洞！", "high", null);
        VulnerabilityDTO other = vuln(9L, "不是漏洞！", "high", null);
        at(other, "elsewhere");
        projectRows(new ArrayList<VulnerabilityDTO>(
                Arrays.asList(review, falsePositive, other)));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());

        Map<String, Object> report = service.buildReport(7L, false);
        Map<?, ?> header = (Map<?, ?>) report.get("header");
        // 去重后 2 组；冲突组计入待复核，不再同时污染误报与待复核两个口径
        assertEquals(Integer.valueOf(2), header.get("groupCount"));
        assertEquals(Integer.valueOf(1), header.get("needsReview"));
        assertEquals(Integer.valueOf(1), header.get("falsePositive"));
        assertEquals(Integer.valueOf(1), header.get("conflictCount"));

        List<?> defects = (List<?>) report.get("defects");
        assertEquals(2, defects.size());
        Map<?, ?> conflictRow = defects.stream()
                .map(r -> (Map<?, ?>) r)
                .filter(r -> Boolean.TRUE.equals(r.get("conclusionConflict")))
                .findFirst().orElse(null);
        assertTrue(conflictRow != null, "应存在结论冲突行");
        assertEquals(Integer.valueOf(2), conflictRow.get("duplicateCount"));
        List<?> ids = (List<?>) conflictRow.get("duplicateIds");
        assertTrue(ids.contains(10L) && ids.contains(11L));
        // 代表条目取更严重结论（待复核 > 误报）
        assertEquals(11L, conflictRow.get("defectId"));
        // 冲突组与误报行均不生成 PoC（仅为确认漏洞生成）
        defects.forEach(r -> assertNull(((Map<?, ?>) r).get("poc"), "非确认漏洞不应有 PoC"));
        // Markdown 同步去重标记
        String md = String.valueOf(report.get("markdown"));
        assertTrue(md.contains("同点重复 2 条，结论冲突"));
    }

    @Test
    void defectRowsCarryPathDecisionEvidenceAndChainSummary() {
        // 聚合 JSON 含 ANY_PATH_VULNERABLE 判定 + 逐路径证据（嵌套 aiAuditResult）
        JSONObject innerEvidence = new JSONObject();
        innerEvidence.put("is_vulnerable", "存在漏洞！");
        innerEvidence.put("taint_source_evidence", "Install.php:455 $this->request->only(['hostname','database','username','password'])（引擎值流步骤#0，PROVEN）");
        innerEvidence.put("reaches_sink_evidence", "502 行 file_put_contents 写入（PROVEN）");
        innerEvidence.put("sanitizer_evidence", "全程无白名单/转义");
        innerEvidence.put("propagation_path", "参数 → 拼接 → 写文件");
        innerEvidence.put("core_risk_file", "app/api/controller/Install.php");

        JSONObject callGraph = new JSONObject();
        callGraph.put("relationship", "a->b");
        JSONObject nodeA = new JSONObject();
        JSONObject propsA = new JSONObject();
        propsA.put("className", "com.foo.Entry");
        propsA.put("name", "run");
        propsA.put("entryType", "controller");
        propsA.put("framework", "THINKPHP");
        nodeA.put("properties", propsA);
        JSONObject nodeB = new JSONObject();
        JSONObject propsB = new JSONObject();
        propsB.put("className", "javax.xml.parsers.DocumentBuilder");
        propsB.put("name", "parse");
        nodeB.put("properties", propsB);
        callGraph.put("a", nodeA);
        callGraph.put("b", nodeB);

        JSONObject pathResult = new JSONObject();
        pathResult.put("pathIndex", 1);
        pathResult.put("relationship", "a->b");
        pathResult.put("callGraphJson", callGraph.toJSONString());
        pathResult.put("aiAuditResult", innerEvidence.toJSONString());
        JSONObject aggregate = new JSONObject();
        aggregate.put("decision", "ANY_PATH_VULNERABLE");
        JSONArray pathResults = new JSONArray();
        pathResults.add(pathResult);
        aggregate.put("pathResults", pathResults);

        VulnerabilityDTO v = vuln(9L, "存在漏洞！", "high", aggregate.toJSONString());
        v.setType("SQL_INJECTION");
        v.setFile("app/api/controller/Install.php");
        v.setMethodName("baseConfig");
        v.setLine("502");
        v.setRecommendation("对安装参数做白名单校验");
        v.setConfidenceScore(0.87);
        projectRows(new ArrayList<VulnerabilityDTO>(Arrays.asList(v)));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());
        Map<String, Integer> chainSummary = new LinkedHashMap<String, Integer>();
        chainSummary.put("total", 2);
        chainSummary.put("CONFIRMED", 0);
        chainSummary.put("REFUTED", 2);
        chainSummary.put("INCONCLUSIVE", 0);
        chainSummary.put("undisposed", 0);
        when(chainStoreService.verdictSummary(9L)).thenReturn(chainSummary);

        Map<String, Object> report = service.buildReport(7L, false);
        List<?> defects = (List<?>) report.get("defects");
        assertEquals(1, defects.size());
        Map<?, ?> row = (Map<?, ?>) defects.get(0);
        // 判定列走统一词表（存在漏洞 / 不是漏洞 / 需人工复核 / 还不确定），不再是「判定码 ANY_PATH_VULNERABLE」
        assertEquals("存在漏洞", row.get("decision"));
        assertEquals("存在漏洞", row.get("conclusion"), "结论列不再输出「存在漏洞！」之类的原始文案");
        assertEquals("Entry.run → DocumentBuilder.parse", row.get("path"));
        assertEquals(chainSummary, row.get("chainSummary"));
        // 位置带行号；入口类型与逐路径证据可用
        assertEquals("app/api/controller/Install.php#baseConfig:502", row.get("location"));
        assertEquals("controller", row.get("entryType"));
        assertEquals("THINKPHP", row.get("framework"));
        List<?> paths = (List<?>) row.get("paths");
        assertEquals(1, paths.size());
        Map<?, ?> evidence = (Map<?, ?>) paths.get(0);
        assertEquals("Install.php:455 $this->request->only(['hostname','database','username','password'])（引擎值流步骤#0，PROVEN）", evidence.get("sourceEvidence"));
        assertEquals("502 行 file_put_contents 写入（PROVEN）", evidence.get("sinkEvidence"));
        assertEquals("参数 → 拼接 → 写文件", evidence.get("propagation"));
        assertEquals("对安装参数做白名单校验", row.get("recommendation"));
        // PoC 请求模板：确认漏洞才生成；路由按 ThinkPHP 约定推断，参数取自污点源证据
        Map<?, ?> poc = (Map<?, ?>) row.get("poc");
        assertTrue(poc != null, "确认漏洞应生成 PoC 模板");
        assertEquals(Boolean.TRUE, poc.get("inferred"));
        List<?> pocRequests = (List<?>) poc.get("requests");
        assertEquals(1, pocRequests.size());
        Map<?, ?> req = (Map<?, ?>) pocRequests.get(0);
        assertEquals("POST", req.get("method"));
        assertEquals("/api/install/baseConfig", req.get("path"));
        Map<?, ?> pocParams = (Map<?, ?>) req.get("params");
        assertTrue(pocParams.containsKey("hostname") && pocParams.containsKey("database"));
        assertEquals("poc' OR 1=1-- -", pocParams.get("hostname")); // hostname 含 name → 标识符语境
        assertTrue(String.valueOf(req.get("curl")).contains("--data-urlencode \"hostname=poc' OR 1=1-- -\""));
        assertTrue(String.valueOf(req.get("expected")).contains("SQL"));
        // 标准合规映射与引擎置信度
        assertEquals("CWE-89", row.get("cwe"));
        assertEquals("A03:2021-Injection", row.get("owasp"));
        assertEquals(Double.valueOf(0.87), row.get("confidence"));
        // Markdown 与页面字段一致 + 证据摘录段落
        String md = String.valueOf(report.get("markdown"));
        assertTrue(md.contains("# 批次审计报告"));
        assertTrue(md.contains("Entry.run → DocumentBuilder.parse"));
        assertTrue(md.contains("否决 2"));
        assertTrue(md.contains("### 证据摘录"));
        assertTrue(md.contains("污点源：Install.php:455 $this->request->only(['hostname','database','username','password'])（引擎值流步骤#0，PROVEN）"));
        assertTrue(md.contains("app/api/controller/Install.php#baseConfig:502"));
        assertTrue(md.contains("CWE-89 · A03:2021-Injection"));
        assertTrue(md.contains("引擎置信度：87%"));
        assertTrue(md.contains("PoC 请求模板"));
        assertTrue(md.contains("POST /api/install/baseConfig"));
        assertTrue(md.contains("--data-urlencode"));
    }

    @Test
    void withoutDebriefSkipsLlmSection() {
        projectRows(new ArrayList<VulnerabilityDTO>());
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());

        Map<String, Object> report = service.buildReport(7L, false);
        assertNull(report.get("debrief"));
        assertFalse(String.valueOf(report.get("markdown")).contains("系统性发现"));
    }

    @Test
    void debriefFailureDoesNotFailReport() {
        projectRows(new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(1L, "误报", "低危", null))));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());
        when(debriefService.debrief(7L)).thenThrow(new IllegalArgumentException("无已审判定"));

        Map<String, Object> report = service.buildReport(7L, true);
        assertEquals(Boolean.TRUE, report.get("success"));
        assertTrue(String.valueOf(report.get("debriefError")).contains("无已审判定"));
    }

    @Test
    void severityAndConclusionNormalization() {
        // 中英文严重度与结论三态归一（统计口径与表格口径一致的前提）
        assertEquals("critical", BatchAuditReportService.severityBucket("CRITICAL"));
        assertEquals("critical", BatchAuditReportService.severityBucket("严重"));
        assertEquals("high", BatchAuditReportService.severityBucket("high"));
        assertEquals("high", BatchAuditReportService.severityBucket("高危"));
        assertEquals("medium", BatchAuditReportService.severityBucket("MEDIUM"));
        assertEquals("low", BatchAuditReportService.severityBucket("低危"));
        assertNull(BatchAuditReportService.severityBucket(null));
        assertNull(BatchAuditReportService.severityBucket("unknown"));
        assertEquals("FALSE_POSITIVE", BatchAuditReportService.conclusionBucket("不是漏洞！"));
        assertEquals("FALSE_POSITIVE", BatchAuditReportService.conclusionBucket("误报"));
        assertEquals("NEEDS_REVIEW", BatchAuditReportService.conclusionBucket("需要人工复核"));
        assertEquals("CONFIRMED", BatchAuditReportService.conclusionBucket("存在漏洞！"));
        assertNull(BatchAuditReportService.conclusionBucket("  "));
    }

    /**
     * 明细表「结论 / 判定」两列只用统一词表：存在漏洞 / 不是漏洞 / 需人工复核 / 还不确定 / 未审计。
     * 裸英文枚举（CONFIRMED、NEEDS_REVIEW…）与「判定码 XXX」都不得出现在列里；识别不了的结论保留原文，不冒充安全。
     */
    @Test
    void defectRowsUseTheUnifiedVerdictVocabularyWithoutBareEnums() {
        VulnerabilityDTO vulnerable = vuln(1L, "存在漏洞！", "high", "{\"decision\":\"ANY_PATH_VULNERABLE\"}");
        at(vulnerable, "a");
        VulnerabilityDTO falsePositive = vuln(2L, "不是漏洞！", "high", "{\"decision\":\"ALL_PATHS_NOT_VULNERABLE\"}");
        at(falsePositive, "b");
        VulnerabilityDTO review = vuln(3L, "需要人工复核", "high", "{\"decision\":\"PATH_REVIEW_REQUIRED\"}");
        at(review, "c");
        VulnerabilityDTO waiting = vuln(4L, "还不确定～", "high", "{\"decision\":\"WAITING_FOR_PATHS\"}");
        at(waiting, "d");
        VulnerabilityDTO exempt = vuln(5L, "不适用（第三方代码豁免）", "low", "{\"decision\":\"ALL_PATHS_NOT_VULNERABLE\"}");
        at(exempt, "e");
        VulnerabilityDTO noAggregate = vuln(6L, "vulnerable", "high", null);
        at(noAggregate, "f");
        VulnerabilityDTO unrecognised = vuln(7L, "some brand-new verdict", "low", "{\"decision\":\"CONFIRMED\"}");
        at(unrecognised, "g");
        projectRows(new ArrayList<VulnerabilityDTO>(
                Arrays.asList(vulnerable, falsePositive, review, waiting, exempt, noAggregate, unrecognised)));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());
        when(chainStoreService.verdictSummary(org.mockito.ArgumentMatchers.anyLong()))
                .thenReturn(java.util.Collections.<String, Integer>emptyMap());

        Map<String, Object> report = service.buildReport(7L, false);
        List<?> defects = (List<?>) report.get("defects");

        Map<Long, Map<?, ?>> rows = new LinkedHashMap<Long, Map<?, ?>>();
        for (Object item : defects) {
            Map<?, ?> row = (Map<?, ?>) item;
            rows.put(((Number) row.get("defectId")).longValue(), row);
        }
        assertEquals("存在漏洞", rows.get(1L).get("decision"));
        assertEquals("存在漏洞", rows.get(1L).get("conclusion"));
        assertEquals("不是漏洞", rows.get(2L).get("decision"));
        assertEquals("不是漏洞", rows.get(2L).get("conclusion"));
        assertEquals("需人工复核", rows.get(3L).get("decision"));
        assertEquals("需人工复核", rows.get(3L).get("conclusion"));
        assertEquals("还不确定", rows.get(4L).get("decision"));
        assertEquals("还不确定", rows.get(4L).get("conclusion"));
        assertEquals("不是漏洞", rows.get(5L).get("decision"));
        assertEquals("不是漏洞（第三方代码豁免）", rows.get(5L).get("conclusion"));
        // 没有聚合 JSON：按模型结论归类，判定列不留空；英文结论也归进词表
        assertEquals("存在漏洞", rows.get(6L).get("decision"));
        assertEquals("存在漏洞", rows.get(6L).get("conclusion"));
        // 未收录的判定码不输出「判定码 XXX」；结论文本归不了类时保留原文，不猜成「不是漏洞」
        assertEquals("some brand-new verdict", rows.get(7L).get("decision"));
        assertEquals("some brand-new verdict", rows.get(7L).get("conclusion"));

        String markdown = String.valueOf(service.buildReport(7L, false).get("markdown"));
        assertFalse(markdown.contains("判定码 "), markdown);
        assertFalse(markdown.contains("| CONFIRMED |"), markdown);
        assertFalse(markdown.contains("任一路径判定为漏洞"), markdown);
        assertTrue(markdown.contains("| 存在漏洞 |"), markdown);
    }

    @Test
    void verdictLabelsCoverUnauditedAndClipNothingIntoABareEnum() {
        assertEquals("未审计", BatchAuditVerdictLabels.conclusionLabel(null));
        assertEquals("未审计", BatchAuditVerdictLabels.conclusionLabel("  "));
        assertEquals("未审计", BatchAuditVerdictLabels.decisionLabel(null, null));
        assertEquals("需人工复核", BatchAuditVerdictLabels.decisionLabel("NEEDS_REVIEW", "存在漏洞！"));
        assertEquals("还不确定", BatchAuditVerdictLabels.decisionLabel("WAITING_FOR_PATHS", null));
        // 码未收录：交给结论归类
        assertEquals("不是漏洞", BatchAuditVerdictLabels.decisionLabel("FIXED", "false positive"));
        assertEquals("需人工复核", BatchAuditVerdictLabels.conclusionLabel("需要人工复核"));
    }

    @Test
    void standardMappingCoversCommonTypesAndAliases() {
        // 引擎码 → CWE/OWASP
        assertMapping("SQL_INJECTION", "CWE-89", "A03:2021-Injection");
        assertMapping("COMMAND_INJECTION", "CWE-78", "A03:2021-Injection");
        assertMapping("ARBITRARY_FILE_WRITE", "CWE-73", "A01:2021-Broken Access Control");
        assertMapping("SSRF", "CWE-918", "A10:2021-SSRF");
        assertMapping("XSS", "CWE-79", "A03:2021-Injection");
        assertMapping("DESERIALIZATION", "CWE-502", "A08:2021-Software and Data Integrity Failures");
        // 中文别名与大小写不敏感
        assertMapping("sql_injection", "CWE-89", "A03:2021-Injection");
        assertMapping("任意文件写入", "CWE-73", "A01:2021-Broken Access Control");
        assertMapping("服务器请求伪造", "CWE-918", "A10:2021-SSRF");
        // 仅 CWE（无明确 OWASP 对应）
        String[] memory = VulnStandardMapping.of("BUFFER_OVERFLOW");
        assertEquals("CWE-120", memory[0]);
        assertNull(memory[1]);
        assertNull(VulnStandardMapping.of("TOTALLY_UNKNOWN_TYPE"));
        assertNull(VulnStandardMapping.of(null));
        // label 拼接
        assertEquals("CWE-89 · A03:2021-Injection", VulnStandardMapping.label("SQL_INJECTION"));
        assertEquals("CWE-120", VulnStandardMapping.label("BUFFER_OVERFLOW"));
    }

    private static void assertMapping(String type, String cwe, String owasp) {
        String[] hit = VulnStandardMapping.of(type);
        assertTrue(hit != null, "应映射 " + type);
        assertEquals(cwe, hit[0]);
        assertEquals(owasp, hit[1]);
    }

    @Test
    void pocTemplateRoutesAndPayloads() {
        // ThinkPHP 路由推断：单级/多级控制器/非控制器
        assertEquals("/api/install/baseConfig",
                PocTemplateBuilder.routeOf("app/api/controller/Install.php", "baseConfig"));
        assertEquals("/admin/routine.config/edit",
                PocTemplateBuilder.routeOf("app/admin/controller/routine/Config.php", "edit"));
        assertNull(PocTemplateBuilder.routeOf("extend/ba/TableManager.php", "getTableList"));
        // 类型化载荷（标识符/值语境、命令、文件写、SSRF）
        assertEquals("poc' OR 1=1-- -", PocTemplateBuilder.payloadFor("database", "SQL_INJECTION"));
        assertEquals("poc' OR '1'='1", PocTemplateBuilder.payloadFor("keyword", "SQL_INJECTION"));
        assertEquals(";id", PocTemplateBuilder.payloadFor("cmd", "COMMAND_INJECTION"));
        assertEquals("../../poc/poc.txt", PocTemplateBuilder.payloadFor("filePath", "ARBITRARY_FILE_WRITE"));
        assertEquals("POC_MARKER", PocTemplateBuilder.payloadFor("content", "ARBITRARY_FILE_WRITE"));
        assertEquals("http://127.0.0.1:9/poc-callback", PocTemplateBuilder.payloadFor("callbackUrl", "SSRF"));
        // 污点参数提取：only() 列表优先、$arr['key'] 兜底
        org.junit.jupiter.api.Assertions.assertEquals(
                new java.util.LinkedHashSet<>(java.util.Arrays.asList("hostname", "database")),
                PocTemplateBuilder.extractParams("$this->request->only(['hostname','database']) @ Install.php:455"));
        org.junit.jupiter.api.Assertions.assertEquals(
                new java.util.LinkedHashSet<>(java.util.Collections.singletonList("file")),
                PocTemplateBuilder.extractParams("$data['file'] 拼接进路径"));
        assertTrue(PocTemplateBuilder.extractParams("无参数信息").isEmpty());
        // 非 controller 入口且无法推断路由 → 不生成模板
        VulnerabilityDTO internal = vuln(1L, "存在漏洞！", "high", null);
        internal.setFile("extend/ba/TableManager.php");
        internal.setMethodName("getTableList");
        assertNull(PocTemplateBuilder.build(internal, null, null, null));
        // controller 入口但无证据 → 骨架模板（参数为空，路由已知）
        VulnerabilityDTO skeleton = vuln(2L, "存在漏洞！", "high", null);
        skeleton.setFile("app/api/controller/Install.php");
        skeleton.setMethodName("baseConfig");
        Map<String, Object> skeletonPoc = PocTemplateBuilder.build(skeleton, null, "controller", "THINKPHP");
        assertTrue(skeletonPoc != null);
        assertEquals(Boolean.TRUE, skeletonPoc.get("inferred"));
    }
    /**
     * 一号多路径（P1 代表口径）：报告 paths 确认路径置前并标 representative，3 行截断
     * 在排序后（确认路径排第 2 也不被挤出）；markdown 渲染【代表】标记、利用方式与
     * 可重放 http 围栏（此前 exploitationSteps/pocHttpRequest 只入结构化行不渲染）。
     */
    @org.junit.jupiter.api.Test
    void reportOrdersConfirmedPathFirstAndRendersRepresentativePoc() {
        com.alibaba.fastjson2.JSONArray pathResults = new com.alibaba.fastjson2.JSONArray();
        for (int i = 1; i <= 4; i++) {
            com.alibaba.fastjson2.JSONObject inner = new com.alibaba.fastjson2.JSONObject();
            if (i == 2) {
                inner.put("is_vulnerable", "存在漏洞！");
                inner.put("exploitation_steps", "1) POST /export 上传恶意名 2) 检查落盘");
                inner.put("poc_http_request", "POST /export HTTP/1.1\nHost: {{host}}\n\n");
            } else {
                inner.put("is_vulnerable", "需要人工复核");
            }
            com.alibaba.fastjson2.JSONObject row = new com.alibaba.fastjson2.JSONObject();
            row.put("pathIndex", i);
            row.put("aiAuditResult", inner.toJSONString());
            pathResults.add(row);
        }
        com.alibaba.fastjson2.JSONObject aggregate = new com.alibaba.fastjson2.JSONObject();
        aggregate.put("decision", "ANY_PATH_VULNERABLE");
        aggregate.put("pathResults", pathResults);

        VulnerabilityDTO v = vuln(11L, "存在漏洞！", "high", aggregate.toJSONString());
        v.setType("PATH_TRAVERSAL");
        projectRows(new ArrayList<VulnerabilityDTO>(Arrays.asList(v)));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());
        when(chainStoreService.verdictSummary(org.mockito.ArgumentMatchers.anyLong())).thenReturn(java.util.Collections.emptyMap());

        Map<String, Object> report = service.buildReport(7L, false);
        List<?> defects = (List<?>) report.get("defects");
        assertEquals(1, defects.size());
        List<?> paths = (List<?>) ((Map<?, ?>) defects.get(0)).get("paths");
        assertEquals(3, paths.size(), "排序后截断为 3 行——确认路径不再被上限挤出");
        Map<?, ?> first = (Map<?, ?>) paths.get(0);
        assertEquals(Integer.valueOf(2), first.get("pathIndex"), "确认路径（原第 2 行）置前");
        assertEquals(Boolean.TRUE, first.get("representative"), "首个确认路径标代表");
        assertEquals("存在漏洞！", first.get("vulnerable"));
        assertNull(((Map<?, ?>) paths.get(1)).get("representative"));

        String md = String.valueOf(report.get("markdown"));
        assertTrue(md.contains("【代表】"), "markdown 渲染代表标记");
        assertTrue(md.contains("利用方式：1) POST /export 上传恶意名"), "markdown 渲染利用方式");
        assertTrue(md.contains("```http"), "POC 报文用 http 围栏渲染（可复制重放）");
        assertTrue(md.contains("POST /export HTTP/1.1"));
    }
}
