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
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 框架模型合成入口节点做链首的回归（2026-11-27 靶场项目 239 漏报复盘）。
 *
 * <p>事故形态：{@code FrameworkModelGraphWriter} 把合成节点
 * {@code framework:java-framework-models:jfinal-controller} 挂在 Spring 控制器
 * {@code ToolsController.ping} 上方，链查询"保留最深链"后只剩以合成节点开头的链。
 * {@code buildChainWork} 把合成标识放进链，{@code trackSingleResult} 判 NODE_ID_INVALID 中断，
 * 两条命令执行规则共 4 条候选全部 INCONCLUSIVE，再经落库闸门只落证据。</p>
 *
 * <p>链查询侧已把合成节点排除在可见范围外（{@code CallsPathQueryBuilder}），这里是绕过查询的
 * 行数据直达引擎时的兜底：合成节点从链上剥离，逐跳分析以真实入口为链首。</p>
 */
class StainTrackingEngineV2SyntheticEntryTest {

    private static final String SYNTHETIC_ENTRY = "framework:java-framework-models:jfinal-controller";
    private static final String PING = "app.ToolsController.ping(Ljava/lang/String;)";
    private static final String EXEC = "java.lang.Runtime.exec(Ljava/lang/Object;)";
    /** 引擎按链首节点的 类名:方法名:行号 记录结论；链首是真实入口 ToolsController.ping。 */
    private static final String PING_KEY = "app.ToolsController:ping:22";
    /** 修复前的记录键：链首是合成节点，类名/行号为空，方法名落到节点 Map 的兜底名。 */
    private static final String SYNTHETIC_KEY = TaintFindingKeys.vulnKey(null, "Method 21167", null);

    @TempDir
    Path tempDir;

    @Test
    void syntheticEntryHeadIsStrippedAndRealEntryBecomesChainRoot() throws Exception {
        Map<String, String> sources = new HashMap<String, String>();
        sources.put("app/ToolsController.java",
                "class ToolsController {\n"
                        + "  void ping(String host) throws Exception {\n"
                        + "    Runtime.getRuntime().exec(new String[] {\"sh\", \"-c\", \"ping -c 2 \" + host});\n"
                        + "  }\n"
                        + "}\n");
        writeArtifact(sources);

        CPGGraph entryHop = new CPGGraph();
        entryHop.setIsContinue(Boolean.TRUE);
        entryHop.setAssumedTaintSource(false);
        entryHop.getTaintedArgIndices().add(Integer.valueOf(0));
        entryHop.getTaintedArgVarNames().put(Integer.valueOf(0), "host");

        CPGFlowService cpgFlowService = mock(CPGFlowService.class);
        when(cpgFlowService.buildAndSaveFlowGraphFull(
                any(), any(), any(), eq(PING), eq(EXEC), any(), any()))
                .thenReturn(entryHop);
        StainTrackingEngineV2 engine = newEngine(cpgFlowService);

        // 同一条链给两条规则：11 号带合成链首（事故形态），12 号不带（链查询修复后的形态）
        Map<Long, List<Map<String, Object>>> relationships = new HashMap<Long, List<Map<String, Object>>>();
        relationships.put(11L, Collections.singletonList(chainRow(true)));
        relationships.put(12L, Collections.singletonList(chainRow(false)));

        TaintTrackingReport report = engine.parseDetailed(7, relationships);

        // 逐跳分析从真实入口出发，合成标识从未进入分析器
        verify(cpgFlowService).buildAndSaveFlowGraphFull(any(), any(), any(), eq(PING), eq(EXEC), any(), any());
        verify(cpgFlowService, never()).buildAndSaveFlowGraphFull(
                any(), any(), any(), eq(SYNTHETIC_ENTRY), any(), any(), any());

        // 结论记在真实入口的键下，且与不带合成链首的同形链完全一致
        assertEquals(FindingVerdict.PROVEN, report.lookupVerdict(12L, PING_KEY));
        assertEquals(report.lookupVerdict(12L, PING_KEY), report.lookupVerdict(11L, PING_KEY));
        assertEquals(report.lookupConfidence(12L, PING_KEY), report.lookupConfidence(11L, PING_KEY));
        assertEquals(report.lookupReason(12L, PING_KEY), report.lookupReason(11L, PING_KEY));
        assertFalse(String.valueOf(report.lookupReason(11L, PING_KEY)).contains("节点标识格式异常"));
        // 合成标识不再成为记录键
        assertNull(report.lookupVerdict(11L, SYNTHETIC_KEY));
    }

    @Test
    void syntheticEntryHeadAloneIsSkippedWithoutTouchingTheHopAnalyzer() throws Exception {
        writeArtifact(Collections.<String, String>emptyMap());
        CPGFlowService cpgFlowService = mock(CPGFlowService.class);
        StainTrackingEngineV2 engine = newEngine(cpgFlowService);

        Map<String, Object> syntheticOnly = new HashMap<String, Object>();
        syntheticOnly.put("relationship", "a");
        syntheticOnly.put("a", syntheticEntryNode());
        syntheticOnly.put("sinkPattern", "(?:java\\.lang\\.Runtime\\.exec).*");
        Map<Long, List<Map<String, Object>>> relationships = new HashMap<Long, List<Map<String, Object>>>();
        relationships.put(11L, Collections.singletonList(syntheticOnly));

        TaintTrackingReport report = engine.parseDetailed(7, relationships);

        assertNull(report.lookupVerdict(11L, SYNTHETIC_KEY));
        verifyNoInteractions(cpgFlowService);
    }

    private Map<String, Object> chainRow(boolean withSyntheticHead) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("sinkPattern", "(?:java\\.lang\\.Runtime\\.exec).*");
        if (withSyntheticHead) {
            row.put("relationship", "a->b->c");
            row.put("a", syntheticEntryNode());
            row.put("b", node("app.ToolsController", "ping", "22", PING));
            row.put("c", node("java.lang.Runtime", "exec", "44", EXEC));
        } else {
            row.put("relationship", "a->b");
            row.put("a", node("app.ToolsController", "ping", "22", PING));
            row.put("b", node("java.lang.Runtime", "exec", "44", EXEC));
        }
        return row;
    }

    /** 按 {@code Neo4jRowMapper.toMethodNodeMap} 的产物形态构造：合成节点缺 name 时兜底为 "Method <id>"。 */
    private static Map<String, Object> syntheticEntryNode() {
        Map<String, Object> properties = new HashMap<String, Object>();
        properties.put("id", SYNTHETIC_ENTRY);
        properties.put("logicalId", SYNTHETIC_ENTRY);
        properties.put("projectId", 239);
        properties.put("synthetic", Boolean.TRUE);
        properties.put("name", "Method 21167");

        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", "21167");
        node.put("properties", properties);
        return node;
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

    /** direct() 真实例执行器：合成链首剥离后首跳必须真的跑到分析器。 */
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
                new ClassDecompileCacheService(256),
                ScanStageExecutorService.direct(),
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
            if (javaSources.isEmpty()) {
                output.putNextEntry(new ZipEntry("placeholder.txt"));
                output.write("placeholder".getBytes(StandardCharsets.UTF_8));
                output.closeEntry();
            }
        }
    }
}
