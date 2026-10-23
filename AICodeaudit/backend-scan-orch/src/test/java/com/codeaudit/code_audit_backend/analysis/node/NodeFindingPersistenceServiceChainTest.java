package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisState;
import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;

/**
 * 多语言链证据 PR-4（N2/N3）：Node worker 结构化 chains 透传 → worker-call-graph/v2
 * 信封（LOGICAL_ID 直通身份，JS 不伪造 paramTypes）→ audit_chain。关闭时回落 null。
 */
@ExtendWith(MockitoExtension.class)
class NodeFindingPersistenceServiceChainTest {

    @Mock
    private FindingEvidencePersistenceService findingEvidencePersistenceService;

    private NodeFindingPersistenceService service;
    private final ObjectMapper objectMapper = new ObjectMapper();

    @BeforeEach
    void setUp() {
        service = new NodeFindingPersistenceService(findingEvidencePersistenceService, objectMapper);
    }

    @Test
    void 开关开启_组装v2信封_链透传与LOGICAL_ID身份() throws Exception {
        ReflectionTestUtils.setField(service, "workerChainEvidenceEnabled", Boolean.TRUE);
        ReflectionTestUtils.setField(service, "nodeChainEvidenceEnabled", Boolean.TRUE);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-node-1").projectId(7L).taskId(42L).build();
        UnifiedFinding finding = nodeFinding();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-node-1")
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.COMPLETE)
                .engine(AnalysisEngineCodes.NODE_SAST)
                .findings(Collections.singletonList(finding))
                .callGraph(nodeGraph())
                .build();

        service.persist(request, result);

        ArgumentCaptor<String> callGraphCaptor = ArgumentCaptor.forClass(String.class);
        verify(findingEvidencePersistenceService).persist(anyString(), any(UnifiedFinding.class),
                callGraphCaptor.capture(), anyBoolean());
        JsonNode envelope = objectMapper.readTree(callGraphCaptor.getValue());
        assertEquals("worker-call-graph/v2", envelope.path("schemaVersion").asText());
        assertEquals("javascript", envelope.path("language").asText());

        JsonNode chain = envelope.path("chains").get(0);
        // Node worker 产出的 entry 透传（HTTP_ROUTE + 路由 ref）
        assertEquals("HTTP_ROUTE", chain.path("entry").path("type").asText());
        assertEquals("GET /run", chain.path("entry").path("ref").asText());
        assertEquals(2, chain.path("nodes").size());
        // JS 无参数类型：keyQuality=LOGICAL_ID（禁止伪造 paramTypes）
        assertEquals("LOGICAL_ID", envelope.path("keyQuality").path("level").asText());
        assertTrue(chain.path("nodes").get(0).get("paramTypes") == null
                        || chain.path("nodes").get(0).path("paramTypes").isMissingNode(),
                "JS 节点不得携带 paramTypes");

        // 闭环：信封 → AuditChain（logicalId 直通身份，与 Go/Java 快照口径一致）
        List<AuditChain> chains = WorkerChainAdapter.fromCallGraphJson(callGraphCaptor.getValue(),
                MethodRef.builder().file(finding.getFile()).method(finding.getMethodName())
                        .line(finding.getLine()).build(),
                finding.getRuleCode(), finding.getRuleVersion());
        assertEquals(1, chains.size());
        assertEquals(EntryPointType.HTTP_ROUTE, chains.get(0).getEntry().getType());
        assertEquals("js:handler.js#file-scope#7",
                chains.get(0).getEdges().get(0).getFrom().getMethod());
        // logicalId 直通：MethodRef 不携带 file（file 只作证据属性）
        assertTrue(chains.get(0).getEdges().get(0).getFrom().getFile() == null);
    }

    @Test
    void 开关关闭_回落null现状() {
        ReflectionTestUtils.setField(service, "workerChainEvidenceEnabled", Boolean.FALSE);
        ReflectionTestUtils.setField(service, "nodeChainEvidenceEnabled", Boolean.TRUE);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-node-2").projectId(7L).taskId(42L).build();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-node-2")
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.COMPLETE)
                .engine(AnalysisEngineCodes.NODE_SAST)
                .findings(Collections.singletonList(nodeFinding()))
                .callGraph(nodeGraph())
                .build();

        service.persist(request, result);

        verify(findingEvidencePersistenceService).persist(anyString(), any(UnifiedFinding.class),
                isNull(), anyBoolean());
    }

    @Test
    void factMapper透传chains与trace映射evidence() {
        Map<String, Object> chain = new LinkedHashMap<String, Object>();
        Map<String, Object> entry = new LinkedHashMap<String, Object>();
        entry.put("type", "HTTP_ROUTE");
        entry.put("ref", "GET /run");
        chain.put("entry", entry);
        Map<String, Object> node0 = new LinkedHashMap<String, Object>();
        node0.put("logicalId", "js:handler.js#file-scope#7");
        node0.put("file", "handler.js");
        node0.put("line", 7);
        Map<String, Object> node1 = new LinkedHashMap<String, Object>();
        node1.put("logicalId", "js:lib/runCmd.js#runCmd");
        node1.put("file", "lib/runCmd.js");
        node1.put("line", 6);
        chain.put("nodes", Arrays.asList(node0, node1));

        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("ruleCode", "js-command-injection");
        row.put("type", "COMMAND_INJECTION");
        row.put("severity", "critical");
        row.put("verdict", "PROVEN");
        row.put("confidence", 1.0d);
        row.put("file", "lib/runCmd.js");
        row.put("line", 6);
        row.put("methodName", "js:lib/runCmd.js#runCmd");
        row.put("sourceKind", "WEB_REQUEST");
        row.put("sanitizers", Collections.emptyList());
        row.put("chains", Collections.singletonList(chain));
        row.put("trace", Arrays.asList(
                traceStep("source", "handler.js", 7, "js:handler.js#file-scope#7"),
                traceStep("sink", "lib/runCmd.js", 6, "js:lib/runCmd.js#runCmd")));

        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("schemaVersion", "node-facts-v1");
        facts.put("findings", Collections.singletonList(row));
        AnalysisResult result = NodeFactMapper.toResult("run-n", facts);

        UnifiedFinding finding = result.getFindings().get(0);
        assertEquals(1, finding.getChains().size());
        @SuppressWarnings("unchecked")
        Map<String, Object> mappedEntry = (Map<String, Object>) finding.getChains().get(0).get("entry");
        assertEquals("HTTP_ROUTE", mappedEntry.get("type"));
        List<EvidenceStep> evidence = finding.getEvidence();
        assertEquals(2, evidence.size());
        assertEquals("source", evidence.get(0).getKind());
        assertEquals("SOURCE", evidence.get(0).getRole());
        assertEquals("WEB_REQUEST", evidence.get(0).getAttributes().get("sourceKind"));
        assertEquals("js:handler.js#file-scope#7", evidence.get(0).getLogicalId());
        assertEquals("sink", evidence.get(1).getKind());
    }

    private static Map<String, Object> traceStep(String kind, String file, int line, String logicalId) {
        Map<String, Object> step = new LinkedHashMap<String, Object>();
        step.put("kind", kind);
        step.put("file", file);
        step.put("line", line);
        step.put("logicalId", logicalId);
        return step;
    }

    private UnifiedFinding nodeFinding() {
        Map<String, Object> chain = new LinkedHashMap<String, Object>();
        Map<String, Object> entry = new LinkedHashMap<String, Object>();
        entry.put("type", "HTTP_ROUTE");
        entry.put("ref", "GET /run");
        entry.put("logicalId", "js:handler.js#file-scope#7");
        chain.put("entry", entry);
        Map<String, Object> node0 = new LinkedHashMap<String, Object>();
        node0.put("logicalId", "js:handler.js#file-scope#7");
        node0.put("file", "handler.js");
        node0.put("line", 7);
        node0.put("name", "file-scope");
        Map<String, Object> node1 = new LinkedHashMap<String, Object>();
        node1.put("logicalId", "js:lib/runCmd.js#runCmd");
        node1.put("file", "lib/runCmd.js");
        node1.put("line", 6);
        node1.put("name", "runCmd");
        chain.put("nodes", Arrays.asList(node0, node1));
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("from", "js:handler.js#file-scope#7");
        edge.put("to", "js:lib/runCmd.js#runCmd");
        edge.put("kind", "STATIC_CALL");
        edge.put("callSiteLine", 8);
        chain.put("edges", Collections.singletonList(edge));
        chain.put("verdict", "PROVEN");
        chain.put("coverage", Collections.singletonMap("status", "COMPLETE"));

        EvidenceStep source = EvidenceStep.builder()
                .sequence(0).kind("source").role("SOURCE")
                .file("handler.js").line(7)
                .logicalId("js:handler.js#file-scope#7").build();
        EvidenceStep sink = EvidenceStep.builder()
                .sequence(1).kind("sink").role("SINK")
                .file("lib/runCmd.js").line(6)
                .logicalId("js:lib/runCmd.js#runCmd").build();
        return UnifiedFinding.builder()
                .findingKey("node-fk-1")
                .engine(AnalysisEngineCodes.NODE_SAST)
                .engineVersion("node-analysis-worker/1")
                .ruleCode("js-command-injection")
                .ruleVersion("v1")
                .title("Command injection")
                .description("desc")
                .type("COMMAND_INJECTION")
                .severity("CRITICAL")
                .file("lib/runCmd.js")
                .line(6)
                .methodName("js:lib/runCmd.js#runCmd")
                .proofStatus(FindingVerdict.PROVEN)
                .confidenceScore(1.0d)
                .evidence(Arrays.asList(source, sink))
                .chains(Collections.singletonList(chain))
                .build();
    }

    private Map<String, Object> nodeGraph() {
        Map<String, Object> route = new LinkedHashMap<String, Object>();
        route.put("method", "GET");
        route.put("path", "/run");
        route.put("handlerLogicalId", "js:handler.js#file-scope#7");

        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("logicalId", "js:handler.js#file-scope#7");
        node.put("name", "file-scope");
        node.put("file", "handler.js");
        node.put("startLine", 7);

        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Collections.singletonList(node));
        graph.put("edges", Collections.emptyList());
        graph.put("routes", Collections.singletonList(route));
        return graph;
    }
}
