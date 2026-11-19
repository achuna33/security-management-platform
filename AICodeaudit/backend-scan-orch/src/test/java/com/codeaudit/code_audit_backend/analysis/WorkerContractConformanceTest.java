package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * worker-v1 契约对拍（前案 P1 / M1）：backend 的 DTO 序列化结果与
 * contracts/worker-v1/fixtures 下的 golden 文件逐字段（JSON 树）比对。
 * <p>
 * 三端（backend / java-analysis-worker / go-analysis-worker）共用同一份 fixtures；
 * 任何一端字段变更必须先改 fixtures（-Dcontract.update=true 重新生成）并让三端测试同步绿。
 * 同时静态断言 server 上下文字段（scanExecutionContext / incrementalScanPlan）保持 @JsonIgnore，
 * 不进入 wire 格式。
 */
class WorkerContractConformanceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Path FIXTURE_DIR = Paths.get(
            System.getProperty("contract.dir", Paths.get("..", "contracts", "worker-v1", "fixtures").toString()));
    private static final boolean UPDATE = Boolean.getBoolean("contract.update");

    @BeforeAll
    static void fixtureDirMustExistWhenNotUpdating() throws Exception {
        if (!UPDATE && !Files.isDirectory(FIXTURE_DIR)) {
            fail("契约 fixtures 目录不存在: " + FIXTURE_DIR.toAbsolutePath()
                    + "（首次生成请运行 -Dcontract.update=true）");
        }
        if (UPDATE) {
            Files.createDirectories(FIXTURE_DIR);
        }
    }

    @Test
    void analysisRequestFullMatchesGoldenFixture() throws Exception {
        golden("analysis-request.full.json", buildFullRequest());
        golden("analysis-request.minimal.json", AnalysisRequest.builder()
                .analysisRunId("42:GO_DEEP:main")
                .engine("GO_DEEP")
                .artifactPath("/app/uploads/2026/demo.zip")
                .build());
    }

    @Test
    void analysisResultFullMatchesGoldenFixture() throws Exception {
        golden("analysis-result.full.json", buildFullResult());
        golden("analysis-result.minimal.json", AnalysisResult.builder()
                .analysisRunId("42:GO_DEEP:main")
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.COMPLETE)
                .engine("GO_DEEP")
                .findings(Collections.<UnifiedFinding>emptyList())
                .legacyRuleResults(Collections.<Long, List<Map<String, Object>>>emptyMap())
                .metrics(AnalysisMetrics.builder().elapsedMs(1200L).build())
                .build());
    }

    /**
     * 多语言链证据契约回归：C#/Node finding 携带结构化 chains（nodes/edges/entry/
     * coverage/sanitizers）+ evidence（trace 全序列映射后的 EvidenceStep）+ sanitizers
     * 的 result 级黄金——worker wire 只加性携带，锁定漂移。
     */
    @Test
    void analysisResultWithChainsMatchesGoldenFixtures() throws Exception {
        golden("analysis-result.csharp-with-chains.json", buildChainsResult("CSHARP_SAST",
                "csharp:Controllers/UserController.cs#UserController.Search",
                "csharp:Services/UserService.cs#UserService.Find",
                "Controllers/UserController.cs", 33, 20,
                java.util.Arrays.asList("HttpRequest", "string")));
        golden("analysis-result.node-with-chains.json", buildChainsResult("NODE_SAST",
                "js:handler.js#file-scope#7",
                "js:lib/runCmd.js#runCmd",
                "handler.js", 7, 6, null));
        golden("analysis-result.cpp-with-chains.json", buildChainsResult("CPP_SAST",
                "cpp:main.c#main",
                "cpp:interproc.c#static:run_cmd",
                "main.c", 12, 5, null));
    }

    private static AnalysisResult buildChainsResult(String engine, String entryLogicalId,
                                                    String sinkLogicalId, String entryFile,
                                                    int entryLine, int sinkLine,
                                                    List<String> paramTypes) {
        Map<String, Object> entry = new LinkedHashMap<String, Object>();
        entry.put("type", "HTTP_ROUTE");
        entry.put("ref", "GET /run");
        entry.put("logicalId", entryLogicalId);
        Map<String, Object> entryNode = new LinkedHashMap<String, Object>();
        entryNode.put("logicalId", entryLogicalId);
        entryNode.put("file", entryFile);
        entryNode.put("line", Integer.valueOf(entryLine));
        if (paramTypes != null) {
            entryNode.put("paramTypes", paramTypes);
        }
        Map<String, Object> sinkNode = new LinkedHashMap<String, Object>();
        sinkNode.put("logicalId", sinkLogicalId);
        sinkNode.put("line", Integer.valueOf(sinkLine));
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("from", entryLogicalId);
        edge.put("to", sinkLogicalId);
        edge.put("kind", "STATIC_CALL");
        edge.put("callSiteLine", Integer.valueOf(8));
        Map<String, Object> chain = new LinkedHashMap<String, Object>();
        chain.put("entry", entry);
        chain.put("nodes", java.util.Arrays.asList(entryNode, sinkNode));
        chain.put("edges", Collections.singletonList(edge));
        chain.put("verdict", "PROVEN");
        Map<String, Object> coverage = new LinkedHashMap<String, Object>();
        coverage.put("status", "COMPLETE");
        chain.put("coverage", coverage);

        EvidenceStep source = EvidenceStep.builder()
                .sequence(Integer.valueOf(0)).kind("source").role("SOURCE")
                .file(entryFile).line(Integer.valueOf(entryLine))
                .logicalId(entryLogicalId).build();
        EvidenceStep sink = EvidenceStep.builder()
                .sequence(Integer.valueOf(1)).kind("sink").role("SINK")
                .line(Integer.valueOf(sinkLine))
                .logicalId(sinkLogicalId).build();
        UnifiedFinding finding = UnifiedFinding.builder()
                .findingKey("fk-chains-1")
                .engine(engine)
                .ruleCode(engine.equals("CSHARP_SAST") ? "csharp-sql-injection" : "js-command-injection")
                .ruleVersion("v1")
                .type(engine.equals("CSHARP_SAST") ? "SQL_INJECTION" : "COMMAND_INJECTION")
                .severity("HIGH")
                .file("lib/sink.js")
                .line(Integer.valueOf(sinkLine))
                .methodName(sinkLogicalId)
                .proofStatus(FindingVerdict.PROVEN)
                .confidenceScore(0.95d)
                .evidence(java.util.Arrays.asList(source, sink))
                .chains(Collections.singletonList(chain))
                .sanitizers(java.util.Arrays.asList("SqlParameter"))
                .build();
        return AnalysisResult.builder()
                .analysisRunId("42:" + engine + ":main")
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.COMPLETE)
                .engine(engine)
                .findings(Collections.singletonList(finding))
                .legacyRuleResults(Collections.<Long, List<Map<String, Object>>>emptyMap())
                .metrics(AnalysisMetrics.builder().elapsedMs(1500L).build())
                .build();
    }

    @Test
    void analysisStatusFullMatchesGoldenFixture() throws Exception {
        golden("analysis-status.full.json", AnalysisStatus.builder()
                .analysisRunId("42:GO_DEEP:main")
                .engine("GO_DEEP")
                .state(AnalysisState.RUNNING)
                .completeness(AnalysisCompleteness.PARTIAL)
                .progressPercent(50)
                .stage("SAST_SCAN")
                .message("分析中")
                .requestedEngine("GO_DEEP")
                .effectiveEngine("GO_DEEP")
                .degradedReason(null)
                .metrics(AnalysisMetrics.builder()
                        .elapsedMs(3000L)
                        .ruleGroupCount(6)
                        .candidateFindingCount(11)
                        .build())
                .warnings(Collections.singletonList(AnalysisWarning.builder()
                        .code("CLASSPATH_MODE_DEGRADED")
                        .message("classpath 降级")
                        .stage("PARSE")
                        .severity("WARN")
                        .build()))
                .submittedAt("2026-09-08T10:00:00Z")
                .startedAt("2026-09-08T10:00:01Z")
                .queueDepth(2)
                .activeCount(1)
                .build());
    }

    @Test
    void optionalFactsEnvelopeDoesNotChangeGoResultGolden() throws Exception {
        Path withFacts = FIXTURE_DIR.resolve("analysis-result.with-facts.json");
        assertTrue(Files.isRegularFile(withFacts), "optional facts fixture missing");
        JsonNode node = MAPPER.readTree(Files.readAllBytes(withFacts));
        assertTrue(node.has("facts"), "with-facts fixture must carry facts");
        assertEquals("NODE_SAST", node.path("engine").asText());
        String goJson = MAPPER.writeValueAsString(buildFullResult());
        JsonNode goNode = MAPPER.readTree(goJson);
        assertTrue(!goNode.has("facts"), "Go AnalysisResult DTO must omit facts so existing goldens stay green");
    }

    @Test
    void independentGoSqlFactsKeepTheirOwnSchemaAndActualSources() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.go-sql-resources.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("GO_DEEP", result.getEngine());
        assertEquals("go-deep-ast/0.4.0", result.getAnalyzerVersion());
        assertEquals("go-sql-resource-facts/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", result.getBusinessRelationFacts().get("completeness"));
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        assertEquals(fixture.path("callGraph"), MAPPER.valueToTree(result.getCallGraph()));
    }

    @Test
    void independentNodeAuthorizationFactsPreserveNativeSchemaAndActualSources() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.node-authorization.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("NODE_SAST", result.getEngine());
        assertEquals("node-express-prisma-facts/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        assertEquals(fixture.path("callGraph"), MAPPER.valueToTree(result.getCallGraph()));
        com.codeaudit.code_audit_backend.audit.ai.evidence.NodeAuthorizationFacts typed = MAPPER.convertValue(result.getBusinessRelationFacts(), com.codeaudit.code_audit_backend.audit.ai.evidence.NodeAuthorizationFacts.class);
        assertEquals(1, typed.getOperations().size()); assertEquals(1, typed.getRoutes().size());
        assertEquals("typescript-api", fixture.path("callGraph").path("nodes").get(0).path("sourceBoundary").path("parser").asText());
    }

    @Test
    void orderedPrismaQueryFactsPreserveVersionedNativeStructureWithoutChangingLegacyGolden() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.node-query-constraints.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("node-express-prisma-facts/2", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        com.codeaudit.code_audit_backend.audit.ai.evidence.NodeAuthorizationFacts typed = MAPPER.convertValue(result.getBusinessRelationFacts(), com.codeaudit.code_audit_backend.audit.ai.evidence.NodeAuthorizationFacts.class);
        assertEquals("prisma-query-constraints/1", typed.getOperations().get(0).getQueryConstraints().get("schemaVersion"));
        assertEquals("UNRESOLVED", typed.getOperations().get(0).getQueryConstraints().get("policyAndPrincipalTrust"));
    }

    @Test
    void lexicalNodeValuesRemainWorkerReportedAndPreserveQueryUseReferences() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.node-value-relations.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("node-express-prisma-facts/3", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        com.codeaudit.code_audit_backend.audit.ai.evidence.NodeAuthorizationFacts typed = MAPPER.convertValue(result.getBusinessRelationFacts(), com.codeaudit.code_audit_backend.audit.ai.evidence.NodeAuthorizationFacts.class);
        assertEquals("audit-value-relations/1", typed.getOperations().get(0).getValueRelations().get("schemaVersion"));
        assertEquals("UNRESOLVED", typed.getOperations().get(0).getValueRelations().get("heapAndRuntimeValues"));
    }

    @Test
    void independentCsharpAuthorizationFactsPreserveContextEntityAndActualQuerySources() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.csharp-authorization.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("CSHARP_SAST", result.getEngine());
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        com.codeaudit.code_audit_backend.audit.ai.evidence.CsharpAuthorizationFacts typed = com.codeaudit.code_audit_backend.audit.ai.evidence.CsharpAuthorizationFacts.decode(result.getBusinessRelationFacts());
        assertEquals(2, typed.getOperations().size()); assertEquals(1, typed.getRoutes().size());
        assertEquals("PARTIAL", typed.getCompleteness()); assertEquals("Data/AppDb.cs", typed.getResources().get(0).getDeclarationSource().getFile());
        assertEquals("Models/Order.cs", typed.getResources().get(0).getEntitySource().getFile());
        assertEquals("Controllers/Orders.cs", typed.getRoutes().get(0).getFile());
    }

    @Test
    void independentPhpAuthorizationFactsPreserveCrossFileSourcesAndNativePredicates() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.php-authorization.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("PHP_SAST", result.getEngine());
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        com.codeaudit.code_audit_backend.audit.ai.evidence.PhpAuthorizationFacts typed = com.codeaudit.code_audit_backend.audit.ai.evidence.PhpAuthorizationFacts.decode(result.getBusinessRelationFacts());
        assertEquals(2, typed.getOperations().size()); assertEquals(1, typed.getRoutes().size());
        assertEquals("PARTIAL", typed.getCompleteness());
        assertEquals("routes/web.php", typed.getRoutes().get(0).getSource().getFile());
        assertEquals("app/Http/Controllers/Orders.php", typed.getRoutes().get(0).getFile());
        assertEquals("app/Models/Order.php", typed.getResources().get(0).getDeclarationSource().getFile());
        assertTrue(!typed.getOperations().get(0).getPredicates().isEmpty());
    }

    @Test
    void independentPythonAuthorizationFactsPreservePredicatesAndDependencySources() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.python-authorization.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("PYTHON_SAST", result.getEngine());
        assertEquals("python-fastapi-sqlalchemy-facts/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        com.codeaudit.code_audit_backend.audit.ai.evidence.PythonAuthorizationFacts typed = MAPPER.convertValue(result.getBusinessRelationFacts(), com.codeaudit.code_audit_backend.audit.ai.evidence.PythonAuthorizationFacts.class);
        assertEquals(1, typed.getOperations().size()); assertEquals(1, typed.getRoutes().size());
        assertTrue(!typed.getOperations().get(0).getPredicates().isEmpty());
        assertEquals("python/ast", fixture.path("callGraph").path("nodes").get(0).path("sourceBoundary").path("parser").asText());
    }

    @Test
    void pythonValueOriginsPreserveNativeBindingsWithoutReplacingLegacyContract() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.python-value-origins.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("PYTHON_SAST", result.getEngine());
        assertEquals("python-fastapi-sqlalchemy-facts/2", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        com.codeaudit.code_audit_backend.audit.ai.evidence.PythonAuthorizationFacts typed = MAPPER.convertValue(result.getBusinessRelationFacts(), com.codeaudit.code_audit_backend.audit.ai.evidence.PythonAuthorizationFacts.class);
        com.codeaudit.code_audit_backend.audit.ai.evidence.PythonAuthorizationFacts.ValueOrigin origin = typed.getOperations().get(0).getValueUses().get(3).getValueOrigin();
        assertEquals("LOCAL_ALIAS_CHAIN", origin.getResolution());
        assertEquals(2, origin.getBindings().size()); assertEquals("owner", origin.getBindings().get(0).getName());
        assertEquals("user", origin.getParameterName()); assertEquals(Collections.singletonList("id"), origin.getParameterPath());
        assertEquals("WORKER_REPORTED_BINDINGS_NOT_IDENTITY_OBJECT_OR_POLICY_PROOF", origin.getRelationship());
    }

    @Test
    void pythonDependenciesRetainProviderExitAndQuerySourcesWithoutIdentityTrust() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.python-dependencies.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("PYTHON_SAST", result.getEngine());
        assertEquals("python-fastapi-sqlalchemy-facts/3", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        com.codeaudit.code_audit_backend.audit.ai.evidence.PythonAuthorizationFacts typed = MAPPER.convertValue(result.getBusinessRelationFacts(), com.codeaudit.code_audit_backend.audit.ai.evidence.PythonAuthorizationFacts.class);
        Map<String, Object> graph = typed.getOperations().get(0).getDependencyGraph();
        assertEquals("python-dependency-bindings/1", graph.get("schemaVersion"));
        assertEquals(3, ((List<?>) graph.get("bindings")).size());
        assertEquals(2, ((List<?>) graph.get("roots")).size());
        assertEquals("WORKER_REPORTED_DEPENDENCY_AND_EXIT_SOURCES_NOT_IDENTITY_POLICY_OR_CONTROL_PROOF", graph.get("relationship"));
    }

    @Test
    void pythonFieldWritesKeepAllValuesCallsWithoutReplacingPriorGoldens() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.python-writes.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("PYTHON_SAST", result.getEngine());
        assertEquals("python-fastapi-sqlalchemy-facts/4", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        com.codeaudit.code_audit_backend.audit.ai.evidence.PythonAuthorizationFacts typed = MAPPER.convertValue(result.getBusinessRelationFacts(), com.codeaudit.code_audit_backend.audit.ai.evidence.PythonAuthorizationFacts.class);
        Map<String, Object> graph = typed.getOperations().get(0).getWriteBindings();
        assertEquals("python-write-bindings/1", graph.get("schemaVersion"));
        assertEquals(2, ((List<?>) graph.get("calls")).size());
        assertEquals(2, ((List<?>) graph.get("writes")).size());
        assertEquals("WORKER_REPORTED_FIELD_WRITES_NOT_EFFECTIVE_SQL_TRANSACTION_OR_POLICY_PROOF", graph.get("relationship"));
    }

    @Test
    void optionalBusinessFactsMatchWorkerFixtureAndDoNotChangeLegacyGolden() throws Exception {
        JsonNode fixture = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.business-relations.json")));
        AnalysisResult result = MAPPER.treeToValue(fixture, AnalysisResult.class);
        assertEquals("business-relation-graph/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", result.getBusinessRelationFacts().get("completeness"));
        assertEquals(fixture.path("businessRelationFacts"), MAPPER.valueToTree(result.getBusinessRelationFacts()));
        assertTrue(!MAPPER.readTree(MAPPER.writeValueAsString(buildFullResult())).has("businessRelationFacts"));
        JsonNode values = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.business-values.json")));
        AnalysisResult valueResult = MAPPER.treeToValue(values, AnalysisResult.class);
        assertEquals("business-relation-graph/2", valueResult.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(values.path("businessRelationFacts"), MAPPER.valueToTree(valueResult.getBusinessRelationFacts()));
        JsonNode controls = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.business-controls.json")));
        AnalysisResult controlResult = MAPPER.treeToValue(controls, AnalysisResult.class);
        assertEquals("business-relation-graph/3", controlResult.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", controlResult.getBusinessRelationFacts().get("completeness"));
        assertEquals(controls.path("businessRelationFacts"), MAPPER.valueToTree(controlResult.getBusinessRelationFacts()));
        JsonNode inputs = MAPPER.readTree(Files.readAllBytes(FIXTURE_DIR.resolve("analysis-result.business-inputs.json")));
        AnalysisResult inputResult = MAPPER.treeToValue(inputs, AnalysisResult.class);
        assertEquals("business-relation-graph/4", inputResult.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(inputs.path("businessRelationFacts"), MAPPER.valueToTree(inputResult.getBusinessRelationFacts()));
    }

    @Test
    void analysisHandleMatchesGoldenFixture() throws Exception {
        golden("analysis-handle.json", AnalysisHandle.of(
                "42:GO_DEEP:main", "GO_DEEP", AnalysisState.QUEUED,
                "GO_DEEP", "GO_DEEP", null));
    }

    @Test
    void serverContextFieldsStayOffTheWire() throws Exception {
        // 契约层防线：server 上下文（ScanExecutionContext / IncrementalScanPlan）绝不下发 worker
        assertNotNull(AnalysisRequest.class.getDeclaredField("scanExecutionContext")
                .getAnnotation(JsonIgnore.class));
        assertNotNull(AnalysisRequest.class.getDeclaredField("incrementalScanPlan")
                .getAnnotation(JsonIgnore.class));
        String json = MAPPER.writeValueAsString(buildFullRequest());
        assertTrue(!json.contains("scanExecutionContext") && !json.contains("incrementalScanPlan"),
                "server 上下文字段泄漏到 wire 格式: " + json);
    }

    private static AnalysisRequest buildFullRequest() {
        Map<String, Object> resourceLimits = new LinkedHashMap<String, Object>();
        resourceLimits.put("timeoutSeconds", 900);
        Map<String, Object> analyzerOptions = new LinkedHashMap<String, Object>();
        analyzerOptions.put("scanDependencies", Boolean.FALSE);
        analyzerOptions.put("scanComponentVulnerabilities", Boolean.TRUE);
        analyzerOptions.put("unzipFileBlacklist", Arrays.asList("*.exe", "*.dll"));
        return AnalysisRequest.builder()
                .analysisRunId("42:GO_DEEP:main")
                .taskId(42L)
                .projectId(7L)
                .revision("main")
                .engine("GO_DEEP")
                .artifactPath("/app/uploads/2026/demo.zip")
                .artifactSha256("3f5a19c0b9ce4f96d3a9a0f4a1c2b3d4e5f60718")
                .artifactType("zip")
                .artifactSize(1048576L)
                .language("go")
                .profile("DEEP")
                .classpathMode("AUTO")
                .changedFiles(Arrays.asList("pkg/a/a.go", "pkg/b/b.go"))
                .impactedMethods(Arrays.asList("pkg/a.Handler"))
                .candidateSinkMethods(Arrays.asList("database.Exec"))
                .ruleCodes(Arrays.asList("GO_SQLI_001", "GO_SSRF_002"))
                .modelPackVersion("go-rules-2026.09")
                .baselineRunId("40:GO_DEEP:main")
                .resourceLimits(resourceLimits)
                .analyzerOptions(analyzerOptions)
                .build();
    }

    private static AnalysisResult buildFullResult() {
        Map<String, Object> attributes = new LinkedHashMap<String, Object>();
        attributes.put("taintLabel", "user_input");
        EvidenceStep step = EvidenceStep.builder()
                .sequence(1)
                .kind("SOURCE")
                .role("entry")
                .file("pkg/a/a.go")
                .line(28)
                .methodName("Handler")
                .methodSignature("func Handler(w http.ResponseWriter, r *http.Request)")
                .logicalId("pkg/a.Handler#1")
                .variable("r.URL.Query().Get(\"id\")")
                .taintState("TAINTED")
                .description("query 参数进入变量")
                .attributes(attributes)
                .build();
        Map<String, Object> scoreBreakdown = new LinkedHashMap<String, Object>();
        scoreBreakdown.put("score", 1.0);
        scoreBreakdown.put("basePercent", 50);
        scoreBreakdown.put("propagationRatio", 1.0);
        scoreBreakdown.put("gapCreditRatio", 0.0);
        scoreBreakdown.put("sinkConfirmed", true);
        scoreBreakdown.put("totalChains", 1);
        scoreBreakdown.put("completedChains", 1);
        scoreBreakdown.put("sinkConfirmedChains", 1);
        scoreBreakdown.put("formula",
                "base+(100-base)*链覆盖率; 引擎局限断链仅Web入口补剩余×0.5; PROVEN钉1.0; 非PROVEN命中封0.9; 全否定封0.4");
        Map<String, Object> chain = new LinkedHashMap<String, Object>();
        chain.put("sink", "database.Exec");
        chain.put("hops", 3);
        UnifiedFinding proven = UnifiedFinding.builder()
                .findingKey("GO_SQLI_001:pkg/a/a.go:28")
                .projectId(7L)
                .auditTaskId(42L)
                .vulnerabilityId(1001L)
                .engine("GO_DEEP")
                .engineVersion("2.3.0")
                .algorithmVersion("taint-v2")
                .ruleCode("GO_SQLI_001")
                .ruleVersion("1.4")
                .title("SQL 注入")
                .description("用户输入直达 SQL 拼接")
                .recommendation("参数化查询")
                .rulePattern("exec.*concat")
                .type("SQL_INJECTION")
                .severity("HIGH")
                .file("pkg/a/a.go")
                .line(28)
                .methodName("Handler")
                .proofStatus(FindingVerdict.PROVEN)
                .confidenceScore(1.0D)
                .degradationReason(null)
                .evidence(Collections.singletonList(step))
                .scoreBreakdown(scoreBreakdown)
                .chains(Collections.singletonList(chain))
                .build();
        UnifiedFinding candidate = UnifiedFinding.builder()
                .ruleCode("GO_SSRF_002")
                .title("SSRF 候选")
                .type("SSRF")
                .severity("MEDIUM")
                .file("pkg/b/b.go")
                .line(12)
                .proofStatus(FindingVerdict.CANDIDATE)
                .confidenceScore(0.55D)
                .build();
        Map<String, Object> callGraph = new LinkedHashMap<String, Object>();
        callGraph.put("nodeCount", 128);
        callGraph.put("edgeCount", 341);
        Map<String, Object> stageMetrics = new LinkedHashMap<String, Object>();
        stageMetrics.put("artifactCount", 96);
        stageMetrics.put("matchedRuleCount", 2);
        Map<Long, List<Map<String, Object>>> legacy = new LinkedHashMap<Long, List<Map<String, Object>>>();
        Map<String, Object> legacyHit = new LinkedHashMap<String, Object>();
        legacyHit.put("file", "pkg/a/a.go");
        legacyHit.put("line", 28);
        legacy.put(101L, new ArrayList<Map<String, Object>>(Arrays.asList(legacyHit)));
        return AnalysisResult.builder()
                .analysisRunId("42:GO_DEEP:main")
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.PARTIAL)
                .engine("GO_DEEP")
                .analyzerVersion("go-deep/2.3.0")
                .analysisLevel("DEEP")
                .modelPackVersion("go-rules-2026.09")
                .profile("DEEP")
                .requestedEngine("GO_DEEP")
                .effectiveEngine("GO_DEEP")
                .degradedReason(null)
                .findings(Arrays.asList(proven, candidate))
                .metrics(AnalysisMetrics.builder()
                        .elapsedMs(45678L)
                        .ruleGroupCount(2)
                        .candidateFindingCount(2)
                        .persistedFindingCount(2)
                        .failedFileCount(1)
                        .failedRuleCount(0)
                        .timedOutStageCount(0)
                        .truncatedResultCount(0)
                        .stageMetrics(stageMetrics)
                        .build())
                .artifacts(AnalysisArtifactRefs.builder()
                        .callGraphRef("neo4j://run/42")
                        .artifactPath("/app/uploads/2026/demo.zip")
                        .artifactSha256("3f5a19c0b9ce4f96d3a9a0f4a1c2b3d4e5f60718")
                        .rulePackVersion("go-rules-2026.09")
                        .textArtifactCount(96)
                        .classpathEntryCount(3)
                        .build())
                .callGraph(callGraph)
                .warnings(Arrays.asList(
                        AnalysisWarning.builder()
                                .code("MEMORY_PRESSURE")
                                .message("堆水位高")
                                .stage("SAST_SCAN")
                                .severity("WARN")
                                .build(),
                        AnalysisWarning.builder()
                                .code("ARCHIVE_ENTRY_LIMIT_REACHED")
                                .message("嵌套制品条目超限")
                                .stage("EXTRACT")
                                .count(12)
                                .path("lib/nested.zip")
                                .build()))
                .legacyRuleResults(legacy)
                .build();
    }

    /** golden 对拍：UPDATE 模式写文件，普通模式 JSON 树逐字段比对。 */
    private static void golden(String fileName, Object value) throws Exception {
        Path fixture = FIXTURE_DIR.resolve(fileName);
        String actual = MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(value) + "\n";
        if (UPDATE || !Files.exists(fixture)) {
            Files.write(fixture, actual.getBytes(StandardCharsets.UTF_8));
            return;
        }
        String expected = new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8);
        if (!treeEquals(expected, actual)) {
            fail("契约漂移: " + fileName + " 与 backend 序列化不一致。\n期望(golden):\n" + expected
                    + "\n实际(backend):\n" + actual
                    + "\n如为有意的契约变更：先更新 fixtures（mvn test -Dtest=WorkerContractConformanceTest -Dcontract.update=true），"
                    + "并同步 java-analysis-worker / go-analysis-worker 的对拍测试后提交。");
        }
    }

    private static boolean treeEquals(String expectedJson, String actualJson) throws Exception {
        JsonNode expected = MAPPER.readTree(expectedJson);
        JsonNode actual = MAPPER.readTree(actualJson);
        return expected.equals(actual);
    }
}
