package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.cpg.CPGGraph;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintFindingKeys;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class StainTrackingEngineV2DetailedTest {

    @TempDir
    Path tempDir;

    @Test
    void missingClassSourceIsInconclusiveInsteadOfNotReachable() throws Exception {
        Path artifact = tempDir.resolve("artifact.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("placeholder.txt"));
            output.write("placeholder".getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }

        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid(artifact.getFileName().toString());
        ProjectConfigService projectConfigService = mock(ProjectConfigService.class);
        when(projectConfigService.getProjectConfigByProjectId(7L)).thenReturn(config);

        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setParallelism(1);
        StainTrackingEngineV2 engine = new StainTrackingEngineV2(
                projectConfigService,
                mock(CPGFlowService.class),
                properties,
                mock(ClassDecompileCacheService.class),
                mock(ScanStageExecutorService.class),
                mock(CallGraphAdjacency.class));
        ReflectionTestUtils.setField(engine, "uploadFilePath", tempDir.toString());

        TaintTrackingReport report = engine.parseDetailed(7, relationships());

        String key = "app.Missing:entry:12";
        assertEquals(FindingVerdict.INCONCLUSIVE, report.lookupVerdict(11L, key));
        assertNull(TaintFindingKeys.lookup(report.getLegacyVerdicts(), 11L, key));
        assertTrue(report.lookupReason(11L, key).contains("app.Missing.entry"));
        // 2026-09-05 整改：缺类源码记录 MISSING_CLASS_SOURCE 断因 + 入口标 UNKNOWN（基础分 20），
        // 不再按 legacy 两档冒充 Web 入口拿 50；INCONCLUSIVE 不触发否定封顶
        assertEquals(Double.valueOf(0.2d), report.lookupConfidence(11L, key));
    }

    /**
     * H2 修复：单条链抛异常只降级该链为 INCONCLUSIVE，
     * 不再上抛导致整个污点阶段结果被丢弃，其他链正常出结论。
     */
    @Test
    void chainFailureIsIsolatedToThatChain() throws Exception {
        Map<String, String> sources = new HashMap<String, String>();
        sources.put("app/A.java", "class A {\n  void entry() {}\n}\n");
        sources.put("app/B.java",
                "class B {\n"
                        + "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                        + "    String command = request.getParameter(\"cmd\");\n"
                        + "    Runtime.getRuntime().exec(command);\n"
                        + "  }\n"
                        + "}\n");
        writeArtifact(sources);

        CPGFlowService cpgFlowService = mock(CPGFlowService.class);
        when(cpgFlowService.buildAndSaveFlowGraphFull(any(), any(), any(), any(), any(), any(), any()))
                .thenThrow(new RuntimeException("模拟链级反编译异常"));
        StainTrackingEngineV2 engine = newEngine(cpgFlowService);

        Map<String, Object> brokenRow = new HashMap<String, Object>();
        brokenRow.put("relationship", "a->b");
        brokenRow.put("a", node("app.A", "entry", "10", "app.A.entry"));
        brokenRow.put("b", node("java.lang.Runtime", "exec", "44", "java.lang.Runtime.exec"));

        Map<String, Object> singleRow = new HashMap<String, Object>();
        singleRow.put("relationship", "c");
        singleRow.put("c", node("app.B", "run", "20", "app.B.run"));
        singleRow.put("sinkPattern", "(?:java\\.lang\\.Runtime\\.exec).*");

        Map<Long, List<Map<String, Object>>> relationships =
                new HashMap<Long, List<Map<String, Object>>>();
        relationships.put(11L, Arrays.asList(brokenRow, singleRow));

        TaintTrackingReport report = engine.parseDetailed(7, relationships);

        assertEquals(FindingVerdict.INCONCLUSIVE, report.lookupVerdict(11L, "app.A:entry:10"));
        assertTrue(report.lookupReason(11L, "app.A:entry:10").contains("链级污点分析异常"));
        assertEquals(FindingVerdict.PROVEN, report.lookupVerdict(11L, "app.B:run:20"));
        assertEquals(Double.valueOf(1.0d), report.lookupConfidence(11L, "app.B:run:20"));
    }

    /**
     * M8 修复：中间跳 V1_ALL_PARAMS 回退（assumedTaintSource=true）不再把
     * 链首真实 Web 源链的最终结论从 PROVEN 拖成 CANDIDATE —— assumedSource 只看链首。
     */
    @Test
    void midChainFallbackDoesNotDowngradeProvenVerdict() throws Exception {        Map<String, String> sources = new HashMap<String, String>();
        sources.put("app/C.java", "class C {\n  void entry(String userId) {}\n}\n");
        sources.put("app/S.java", "class S {\n  void mid(String userId) {}\n}\n");
        writeArtifact(sources);

        CPGGraph firstHop = new CPGGraph();
        firstHop.setIsContinue(Boolean.TRUE);
        firstHop.setAssumedTaintSource(false);
        firstHop.getTaintedArgIndices().add(Integer.valueOf(0));
        firstHop.getTaintedArgVarNames().put(Integer.valueOf(0), "userId");

        CPGGraph secondHop = new CPGGraph();
        secondHop.setIsContinue(Boolean.TRUE);
        secondHop.setAssumedTaintSource(true);
        secondHop.getTaintedArgIndices().add(Integer.valueOf(0));

        CPGFlowService cpgFlowService = mock(CPGFlowService.class);
        when(cpgFlowService.buildAndSaveFlowGraphFull(
                any(), any(), any(), eq("app.C.entry"), any(), any(), any()))
                .thenReturn(firstHop);
        when(cpgFlowService.buildAndSaveFlowGraphFull(
                any(), any(), any(), eq("app.S.mid"), any(), any(), any()))
                .thenReturn(secondHop);
        StainTrackingEngineV2 engine = newEngine(cpgFlowService);

        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "a->b->c");
        row.put("a", node("app.C", "entry", "5", "app.C.entry"));
        row.put("b", node("app.S", "mid", "9", "app.S.mid"));
        row.put("c", node("java.lang.Runtime", "exec", "44", "java.lang.Runtime.exec"));
        row.put("sinkPattern", "(?:java\\.lang\\.Runtime\\.exec).*");

        Map<Long, List<Map<String, Object>>> relationships =
                new HashMap<Long, List<Map<String, Object>>>();
        relationships.put(11L, Collections.singletonList(row));

        TaintTrackingReport report = engine.parseDetailed(7, relationships);

        assertEquals(FindingVerdict.PROVEN, report.lookupVerdict(11L, "app.C:entry:5"));
        assertEquals(Double.valueOf(1.0d), report.lookupConfidence(11L, "app.C:entry:5"));
    }

    /**
     * M4 修复：调用链中间节点在 result 中缺失时，不再静默压缩链路，
     * 而是显式降级为 INCONCLUSIVE 并透出原因。
     */
    @Test
    void missingMiddleChainNodeDegradesToInconclusive() throws Exception {
        Map<String, String> sources = new HashMap<String, String>();
        sources.put("app/A.java", "class A {\n  void entry() {}\n}\n");
        writeArtifact(sources);

        StainTrackingEngineV2 engine = newEngine(mock(CPGFlowService.class));

        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "a->b->c");
        row.put("a", node("app.A", "entry", "5", "app.A.entry"));
        // b 节点缺失（result 中不存在）
        row.put("c", node("app.S", "sink", "9", "app.S.sink"));

        Map<Long, List<Map<String, Object>>> relationships =
                new HashMap<Long, List<Map<String, Object>>>();
        relationships.put(11L, Collections.singletonList(row));

        TaintTrackingReport report = engine.parseDetailed(7, relationships);

        assertEquals(FindingVerdict.INCONCLUSIVE, report.lookupVerdict(11L, "app.A:entry:5"));
        assertTrue(report.lookupReason(11L, "app.A:entry:5").contains("链路不完整"));
    }

    /**
     * 证据层（L6 修复）：断链由 sanitizer 截断导致时判 SANITIZED 而非 NOT_REACHABLE，
     * 诊断上可区分"被净化"与"不可达"。
     */
    @Test
    void sanitizerCutChainYieldsSanitizedVerdict() throws Exception {
        Map<String, String> sources = new HashMap<String, String>();
        sources.put("app/A.java", "class A {\n  void entry(String userId) {}\n}\n");
        writeArtifact(sources);

        CPGGraph cutHop = new CPGGraph();
        cutHop.setIsContinue(Boolean.FALSE);
        cutHop.setSanitizerIntercepted(true);

        CPGFlowService cpgFlowService = mock(CPGFlowService.class);
        when(cpgFlowService.buildAndSaveFlowGraphFull(
                any(), any(), any(), eq("app.A.entry"), any(), any(), any()))
                .thenReturn(cutHop);
        StainTrackingEngineV2 engine = newEngine(cpgFlowService);

        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "a->b");
        row.put("a", node("app.A", "entry", "5", "app.A.entry"));
        row.put("b", node("java.lang.Runtime", "exec", "44", "java.lang.Runtime.exec"));

        Map<Long, List<Map<String, Object>>> relationships =
                new HashMap<Long, List<Map<String, Object>>>();
        relationships.put(11L, Collections.singletonList(row));

        TaintTrackingReport report = engine.parseDetailed(7, relationships);

        assertEquals(FindingVerdict.SANITIZED, report.lookupVerdict(11L, "app.A:entry:5"));
        assertTrue(report.lookupReason(11L, "app.A:entry:5").contains("sanitizer"));
        // 被净化链（否定性判定）：0/1 跳传播 → 基础分 50，否定封顶 40%
        // （2026-09-05 整改：旧断言 0.5 是否定封顶引入前的过期口径）
        assertEquals(Double.valueOf(0.4d), report.lookupConfidence(11L, "app.A:entry:5"));
    }

    /**
     * TODO-137 回归锁：预热（S2）× 自适应（§6）四象限下判定零变化——
     * verdict/confidence/reason 与全关基线完全一致。预热用 direct() 真实例驱动。
     */
    @Test
    void prefetchAndAdaptiveQuadrantsProduceIdenticalVerdicts() throws Exception {
        Map<String, String> sources = new HashMap<String, String>();
        sources.put("app/A.java", "class A {\n  void entry() {}\n}\n");
        sources.put("app/B.java",
                "class B {\n"
                        + "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                        + "    String command = request.getParameter(\"cmd\");\n"
                        + "    Runtime.getRuntime().exec(command);\n"
                        + "  }\n"
                        + "}\n");
        writeArtifact(sources);

        CPGFlowService cpgFlowService = mock(CPGFlowService.class);
        when(cpgFlowService.buildAndSaveFlowGraphFull(any(), any(), any(), any(), any(), any(), any()))
                .thenThrow(new RuntimeException("模拟链级反编译异常"));

        Map<Long, List<Map<String, Object>>> relationships =
                new HashMap<Long, List<Map<String, Object>>>();
        Map<String, Object> brokenRow = new HashMap<String, Object>();
        brokenRow.put("relationship", "a->b");
        brokenRow.put("a", node("app.A", "entry", "10", "app.A.entry"));
        brokenRow.put("b", node("java.lang.Runtime", "exec", "44", "java.lang.Runtime.exec"));
        Map<String, Object> singleRow = new HashMap<String, Object>();
        singleRow.put("relationship", "c");
        singleRow.put("c", node("app.B", "run", "20", "app.B.run"));
        singleRow.put("sinkPattern", "(?:java\\.lang\\.Runtime\\.exec).*");
        relationships.put(11L, Arrays.asList(brokenRow, singleRow));

        Map<String, Boolean> baselineVerdicts = null;
        String baselineBrokenReason = null;
        for (boolean prefetch : new boolean[] {false, true}) {
            for (boolean adaptive : new boolean[] {false, true}) {
                StainTrackingEngineV2 engine = newEngine(cpgFlowService, prefetch, adaptive);
                TaintTrackingReport report = engine.parseDetailed(7, relationships);

                assertEquals(FindingVerdict.INCONCLUSIVE, report.lookupVerdict(11L, "app.A:entry:10"));
                assertEquals(FindingVerdict.PROVEN, report.lookupVerdict(11L, "app.B:run:20"));
                assertEquals(Double.valueOf(1.0d), report.lookupConfidence(11L, "app.B:run:20"));

                if (baselineVerdicts == null) {
                    baselineVerdicts = new HashMap<String, Boolean>(report.getLegacyVerdicts());
                    baselineBrokenReason = report.lookupReason(11L, "app.A:entry:10");
                } else {
                    assertEquals(baselineVerdicts, report.getLegacyVerdicts(),
                            "prefetch=" + prefetch + " adaptive=" + adaptive + " 判定必须零变化");
                    assertEquals(baselineBrokenReason, report.lookupReason(11L, "app.A:entry:10"),
                            "断因口径必须零变化");
                }
            }
        }
    }

    /** TODO-137 四象限专用：direct() 真实例执行器 + 预热/自适应开关与 parallelism=4。 */
    private StainTrackingEngineV2 newEngine(CPGFlowService cpgFlowService,
                                            boolean parsePrefetchEnabled,
                                            boolean parseAdaptiveEnabled) {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("artifact.zip");
        ProjectConfigService projectConfigService = mock(ProjectConfigService.class);
        when(projectConfigService.getProjectConfigByProjectId(7L)).thenReturn(config);

        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setParallelism(4);
        properties.setParsePrefetchEnabled(parsePrefetchEnabled);
        properties.setParseAdaptiveEnabled(parseAdaptiveEnabled);
        StainTrackingEngineV2 engine = new StainTrackingEngineV2(
                projectConfigService,
                cpgFlowService,
                properties,
                new ClassDecompileCacheService(256),
                ScanStageExecutorService.direct(),
                mock(CallGraphAdjacency.class));
        ReflectionTestUtils.setField(engine, "uploadFilePath", tempDir.toString());
        return engine;
    }

    private StainTrackingEngineV2 newEngine(CPGFlowService cpgFlowService) {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("artifact.zip");
        ProjectConfigService projectConfigService = mock(ProjectConfigService.class);
        when(projectConfigService.getProjectConfigByProjectId(7L)).thenReturn(config);

        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setParallelism(1);
        StainTrackingEngineV2 engine = new StainTrackingEngineV2(
                projectConfigService,
                cpgFlowService,
                properties,
                mock(ClassDecompileCacheService.class),
                mock(ScanStageExecutorService.class),
                mock(CallGraphAdjacency.class));
        ReflectionTestUtils.setField(engine, "uploadFilePath", tempDir.toString());
        return engine;
    }

    private void writeArtifact(Map<String, String> javaSources) throws Exception {
        Path artifact = tempDir.resolve("artifact.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            for (Map.Entry<String, String> entry : javaSources.entrySet()) {
                output.putNextEntry(new ZipEntry(entry.getKey()));
                output.write(entry.getValue().getBytes(StandardCharsets.UTF_8));
                output.closeEntry();
            }
        }
    }

    private static Map<Long, List<Map<String, Object>>> relationships() {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "x->y");
        row.put("x", node("app.Missing", "entry", "12", "app.Missing.entry"));
        row.put("y", node("java.lang.Runtime", "exec", "44", "java.lang.Runtime.exec"));

        Map<Long, List<Map<String, Object>>> relationships =
                new HashMap<Long, List<Map<String, Object>>>();
        relationships.put(11L, Collections.singletonList(row));
        return relationships;
    }

    private static Map<String, Object> node(String className,
                                            String methodName,
                                            String line,
                                            String logicalId) {
        HashMap<String, Object> properties = new HashMap<String, Object>();
        properties.put("className", className);
        properties.put("name", methodName);
        properties.put("line", line);
        properties.put("logicalId", logicalId);

        HashMap<String, Object> node = new HashMap<String, Object>();
        node.put("properties", properties);
        return node;
    }
}
