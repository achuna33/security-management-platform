package com.codeaudit.code_audit_backend.analysis.csharp;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;

/**
 * 多语言链证据 PR-3（C2~C4）：trace 全序列 → EvidenceStep → worker-call-graph/v2
 * 信封（routes 入口匹配 + paramTypes 身份）。关闭时回落 null（现状等价）。
 */
@ExtendWith(MockitoExtension.class)
class CsharpFindingPersistenceServiceChainTest {

    @Mock
    private FindingEvidencePersistenceService findingEvidencePersistenceService;

    private CsharpFindingPersistenceService service;
    private final ObjectMapper objectMapper = new ObjectMapper();

    @BeforeEach
    void setUp() {
        service = new CsharpFindingPersistenceService(findingEvidencePersistenceService, objectMapper);
    }

    @Test
    void 开关开启_组装v2信封_路由入口与paramTypes身份() throws Exception {
        ReflectionTestUtils.setField(service, "workerChainEvidenceEnabled", Boolean.TRUE);
        ReflectionTestUtils.setField(service, "csharpChainEvidenceEnabled", Boolean.TRUE);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-cs-1").projectId(7L).taskId(42L).build();
        UnifiedFinding finding = csharpFinding();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-cs-1")
                .state(com.codeaudit.code_audit_backend.analysis.AnalysisState.COMPLETED)
                .completeness(com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness.COMPLETE)
                .engine(AnalysisEngineCodes.CSHARP_SAST)
                .findings(Collections.singletonList(finding))
                .callGraph(csharpGraph())
                .build();

        service.persist(request, result);

        ArgumentCaptor<String> callGraphCaptor = ArgumentCaptor.forClass(String.class);
        verify(findingEvidencePersistenceService).persist(anyString(), any(UnifiedFinding.class),
                callGraphCaptor.capture(), anyBoolean());
        JsonNode envelope = objectMapper.readTree(callGraphCaptor.getValue());
        assertEquals("worker-call-graph/v2", envelope.path("schemaVersion").asText());
        assertEquals("csharp", envelope.path("language").asText());

        JsonNode chain = envelope.path("chains").get(0);
        // C3：routes 精确匹配（action=SearchController.Run + 文件一致）→ HTTP_ROUTE
        assertEquals("HTTP_ROUTE", chain.path("entry").path("type").asText());
        assertEquals("GET /api/user/search", chain.path("entry").path("ref").asText());
        // 帧序列：入口帧 → sink 帧
        assertEquals(2, chain.path("nodes").size());
        assertEquals("csharp:Controllers/SearchController.cs#SearchController.Run",
                chain.path("nodes").get(0).path("logicalId").asText());
        // C1：paramTypes 从 IMethodSymbol 透传（file#method(params) 身份数据）
        assertTrue(chain.path("nodes").get(0).path("paramTypes").isArray());
        assertEquals("FILE_METHOD_PARAMS", envelope.path("keyQuality").path("level").asText());

        // 闭环：信封经 WorkerChainAdapter → AuditChain，canonical 键 file#method(params)
        List<AuditChain> chains = WorkerChainAdapter.fromCallGraphJson(callGraphCaptor.getValue(),
                MethodRef.builder().file(finding.getFile()).method(finding.getMethodName())
                        .line(finding.getLine()).build(),
                finding.getRuleCode(), finding.getRuleVersion());
        assertEquals(1, chains.size());
        assertEquals(EntryPointType.HTTP_ROUTE, chains.get(0).getEntry().getType());
        assertEquals("controllers/searchcontroller.cs#SearchController.Run(HttpRequest)",
                com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer
                        .canonicalMethodKey(chains.get(0).getEdges().get(0).getFrom()));
    }

    @Test
    void 开关关闭_回落null现状() {
        ReflectionTestUtils.setField(service, "workerChainEvidenceEnabled", Boolean.FALSE);
        ReflectionTestUtils.setField(service, "csharpChainEvidenceEnabled", Boolean.TRUE);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-cs-2").projectId(7L).taskId(42L).build();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-cs-2")
                .state(com.codeaudit.code_audit_backend.analysis.AnalysisState.COMPLETED)
                .completeness(com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness.COMPLETE)
                .engine(AnalysisEngineCodes.CSHARP_SAST)
                .findings(Collections.singletonList(csharpFinding()))
                .callGraph(csharpGraph())
                .build();

        service.persist(request, result);

        verify(findingEvidencePersistenceService).persist(anyString(), any(UnifiedFinding.class),
                isNull(), anyBoolean());
    }

    @Test
    void factMapper映射trace全序列与sanitizers() {
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("ruleCode", "csharp-sql-injection");
        row.put("type", "SQL_INJECTION");
        row.put("severity", "high");
        row.put("verdict", "PROVEN");
        row.put("file", "Service.cs");
        row.put("line", 6);
        row.put("methodName", "Find");
        row.put("sourceKind", "WEB_REQUEST");
        row.put("sanitizers", Arrays.asList("HtmlEncoder.Encode"));
        Map<String, Object> sourceStep = new LinkedHashMap<String, Object>();
        sourceStep.put("kind", "source");
        sourceStep.put("file", "Controller.cs");
        sourceStep.put("line", 5);
        sourceStep.put("expr", "request");
        sourceStep.put("logicalId", "csharp:Controller.cs#SearchController.Run");
        sourceStep.put("methodName", "SearchController.Run");
        sourceStep.put("paramTypes", Arrays.asList("HttpRequest"));
        sourceStep.put("className", "SearchController");
        sourceStep.put("role", "SOURCE");
        Map<String, Object> sinkStep = new LinkedHashMap<String, Object>();
        sinkStep.put("kind", "sink");
        sinkStep.put("file", "Service.cs");
        sinkStep.put("line", 6);
        sinkStep.put("logicalId", "csharp:Service.cs#UserService.Find");
        sinkStep.put("methodName", "UserService.Find");
        sinkStep.put("role", "SINK");
        row.put("trace", Arrays.asList(sourceStep, sinkStep));

        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("findings", Collections.singletonList(row));
        AnalysisResult result = CsharpFactMapper.toResult("run-x", facts);

        UnifiedFinding finding = result.getFindings().get(0);
        List<EvidenceStep> evidence = finding.getEvidence();
        assertEquals(2, evidence.size());
        assertEquals("source", evidence.get(0).getKind());
        assertEquals("SOURCE", evidence.get(0).getRole());
        assertEquals("csharp:Controller.cs#SearchController.Run", evidence.get(0).getLogicalId());
        assertEquals(Arrays.asList("HttpRequest"), evidence.get(0).getAttributes().get("paramTypes"));
        assertEquals("WEB_REQUEST", evidence.get(0).getAttributes().get("sourceKind"));
        assertEquals("sink", evidence.get(1).getKind());
        assertEquals(Arrays.asList("HtmlEncoder.Encode"), finding.getSanitizers());
        assertNull(finding.getChains());
    }

    private UnifiedFinding csharpFinding() {
        EvidenceStep source = EvidenceStep.builder()
                .sequence(0).kind("source").role("SOURCE")
                .file("Controllers/SearchController.cs").line(5)
                .methodName("SearchController.Run")
                .logicalId("csharp:Controllers/SearchController.cs#SearchController.Run")
                .attributes(attr("paramTypes", Arrays.asList("HttpRequest")))
                .build();
        EvidenceStep sink = EvidenceStep.builder()
                .sequence(2).kind("sink").role("SINK")
                .file("Services/UserService.cs").line(6)
                .methodName("UserService.Find")
                .logicalId("csharp:Services/UserService.cs#UserService.Find")
                .attributes(attr("paramTypes", Arrays.asList("string")))
                .build();
        return UnifiedFinding.builder()
                .findingKey("cs-fk-1")
                .engine(AnalysisEngineCodes.CSHARP_SAST)
                .ruleCode("csharp-sql-injection")
                .ruleVersion("v1")
                .title("SQL injection")
                .description("desc")
                .type("SQL_INJECTION")
                .severity("HIGH")
                .file("Services/UserService.cs")
                .line(6)
                .methodName("UserService.Find")
                .proofStatus(FindingVerdict.PROVEN)
                .confidenceScore(0.95d)
                .evidence(Arrays.asList(source, sink))
                .build();
    }

    private static Map<String, Object> attr(String key, Object value) {
        Map<String, Object> attributes = new LinkedHashMap<String, Object>();
        attributes.put(key, value);
        return attributes;
    }

    private Map<String, Object> csharpGraph() {
        Map<String, Object> route = new LinkedHashMap<String, Object>();
        route.put("framework", "aspnet-core");
        route.put("httpMethod", "GET");
        route.put("uri", "/api/user/search");
        route.put("action", "SearchController.Run");
        route.put("file", "Controllers/SearchController.cs");

        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("logicalId", "csharp:Controllers/SearchController.cs#SearchController.Run");
        node.put("name", "Run");
        node.put("file", "Controllers/SearchController.cs");

        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Collections.singletonList(node));
        graph.put("edges", Collections.emptyList());
        graph.put("routes", Collections.singletonList(route));
        return graph;
    }
}
