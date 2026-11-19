package com.codeaudit.javaanalysisworker;

import com.codeaudit.javaanalysisworker.dto.AnalysisHandle;
import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.codeaudit.javaanalysisworker.dto.AnalysisState;
import com.codeaudit.javaanalysisworker.dto.AnalysisStatus;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * worker-v1 契约对拍（前案 P1 / M1）：与 backend / go-analysis-worker 共用
 * AICodeaudit/contracts/worker-v1/fixtures 下的 golden 文件。
 * <p>
 * 严格解析（FAIL_ON_UNKNOWN_PROPERTIES）：backend 新增契约字段而本模块未同步时，此测试变红。
 * 提交方向（backend → worker 的 AnalysisRequest）额外做序列化树级对拍。
 */
class WorkerContractConformanceTest {

    private static final ObjectMapper STRICT = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    private static final ObjectMapper LENIENT = new ObjectMapper();
    private static final Path FIXTURE_DIR = Paths.get(
            System.getProperty("contract.dir",
                    Paths.get("..", "contracts", "worker-v1", "fixtures").toString()));

    @BeforeAll
    static void fixtureDirMustExist() {
        assertTrue(Files.isDirectory(FIXTURE_DIR), () ->
                "契约 fixtures 目录不存在: " + FIXTURE_DIR.toAbsolutePath());
    }

    @Test
    void analysisRequestFullStrictParsesAndRoundTrips() throws Exception {
        JsonNode fixture = readFixture("analysis-request.full.json");
        AnalysisRequest request = STRICT.readValue(fixture.toString(), AnalysisRequest.class);
        assertEquals("42:GO_DEEP:main", request.getAnalysisRunId());
        assertEquals("GO_DEEP", request.getEngine());
        assertEquals(Long.valueOf(1048576L), request.getArtifactSize());
        assertEquals(2, request.getRuleCodes().size());
        assertEquals(900, ((Number) request.getResourceLimits().get("timeoutSeconds")).intValue());
        // 提交方向树级对拍：worker 的 wire 形态必须与 backend 完全一致
        JsonNode reserialized = LENIENT.readTree(LENIENT.writeValueAsString(request));
        assertEquals(fixture, reserialized, "worker 侧 AnalysisRequest 序列化与 golden 不一致");
    }

    @Test
    void analysisRequestMinimalStrictParses() throws Exception {
        AnalysisRequest request = STRICT.readValue(
                readFixture("analysis-request.minimal.json").toString(), AnalysisRequest.class);
        assertEquals("/app/uploads/2026/demo.zip", request.getArtifactPath());
    }

    @Test
    void analysisHandleStrictParses() throws Exception {
        AnalysisHandle handle = STRICT.readValue(
                readFixture("analysis-handle.json").toString(), AnalysisHandle.class);
        assertEquals("42:GO_DEEP:main", handle.getAnalysisRunId());
        assertEquals(AnalysisState.QUEUED, handle.getState());
    }

    @Test
    void independentBusinessFactsStrictParseWithoutBecomingCompleteProof() throws Exception {
        JsonNode fixture = readFixture("analysis-result.business-relations.json");
        AnalysisResult result = STRICT.readValue(fixture.toString(), AnalysisResult.class);
        assertEquals("business-relation-graph/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", result.getBusinessRelationFacts().get("completeness"));
        assertEquals(fixture, LENIENT.readTree(LENIENT.writeValueAsString(result)));
        JsonNode values = readFixture("analysis-result.business-values.json");
        AnalysisResult valueResult = STRICT.readValue(values.toString(), AnalysisResult.class);
        assertEquals("business-relation-graph/2", valueResult.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(values, LENIENT.readTree(LENIENT.writeValueAsString(valueResult)));
        JsonNode controls = readFixture("analysis-result.business-controls.json");
        AnalysisResult controlResult = STRICT.readValue(controls.toString(), AnalysisResult.class);
        assertEquals("business-relation-graph/3", controlResult.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", controlResult.getBusinessRelationFacts().get("completeness"));
        assertEquals(controls, LENIENT.readTree(LENIENT.writeValueAsString(controlResult)));
        JsonNode inputs = readFixture("analysis-result.business-inputs.json");
        AnalysisResult inputResult = STRICT.readValue(inputs.toString(), AnalysisResult.class);
        assertEquals("business-relation-graph/4", inputResult.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(inputs, LENIENT.readTree(LENIENT.writeValueAsString(inputResult)));
    }

    @Test
    void independentGoSqlFactsStrictParseWithoutAcquiringJavaSemantics() throws Exception {
        JsonNode fixture = readFixture("analysis-result.go-sql-resources.json");
        AnalysisResult result = STRICT.readValue(fixture.toString(), AnalysisResult.class);
        assertEquals("GO_DEEP", result.getEngine());
        assertEquals("go-deep-ast/0.4.0", result.getAnalyzerVersion());
        assertEquals("go-sql-resource-facts/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", result.getBusinessRelationFacts().get("completeness"));
        assertEquals(fixture.path("businessRelationFacts"), LENIENT.valueToTree(result.getBusinessRelationFacts()));
        assertEquals(fixture.path("callGraph"), LENIENT.valueToTree(result.getCallGraph()));
    }

    @Test
    void independentNodeAuthorizationFactsStrictParseWithoutAcquiringJavaSemantics() throws Exception {
        JsonNode fixture = readFixture("analysis-result.node-authorization.json");
        AnalysisResult result = STRICT.readValue(fixture.toString(), AnalysisResult.class);
        assertEquals("NODE_SAST", result.getEngine());
        assertEquals("node-express-prisma-facts/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", result.getBusinessRelationFacts().get("completeness"));
        assertEquals(fixture.path("businessRelationFacts"), LENIENT.valueToTree(result.getBusinessRelationFacts()));
        assertEquals(fixture.path("callGraph"), LENIENT.valueToTree(result.getCallGraph()));
    }

    @Test
    void orderedPrismaQueryFactsStrictParseWithoutAcquiringJavaSemantics() throws Exception {
        JsonNode fixture = readFixture("analysis-result.node-query-constraints.json");
        AnalysisResult result = STRICT.readValue(fixture.toString(), AnalysisResult.class);
        assertEquals("node-express-prisma-facts/2", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(fixture.path("businessRelationFacts"), LENIENT.valueToTree(result.getBusinessRelationFacts()));
        assertEquals("UNRESOLVED", fixture.path("businessRelationFacts").path("operations").get(0).path("queryConstraints").path("runtimeQueryEffect").asText());
    }

    @Test
    void lexicalNodeValuesStrictParseWithoutAcquiringIndependentSemantics() throws Exception {
        JsonNode fixture = readFixture("analysis-result.node-value-relations.json");
        AnalysisResult result = STRICT.readValue(fixture.toString(), AnalysisResult.class);
        assertEquals("node-express-prisma-facts/3", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(fixture.path("businessRelationFacts"), LENIENT.valueToTree(result.getBusinessRelationFacts()));
        assertEquals("UNRESOLVED", fixture.path("businessRelationFacts").path("operations").get(0).path("valueRelations").path("controlAndReachability").asText());
    }

    @Test
    void independentCsharpAuthorizationFactsStrictParseWithoutAcquiringJavaSemantics() throws Exception {
        JsonNode fixture = readFixture("analysis-result.csharp-authorization.json");
        AnalysisResult result = STRICT.readValue(fixture.toString(), AnalysisResult.class);
        assertEquals("CSHARP_SAST", result.getEngine());
        assertEquals("csharp-aspnet-ef-facts/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", result.getBusinessRelationFacts().get("completeness"));
        assertEquals(fixture.path("businessRelationFacts"), LENIENT.valueToTree(result.getBusinessRelationFacts()));
    }

    @Test
    void independentPhpAuthorizationFactsStrictParseWithoutAcquiringJavaSemantics() throws Exception {
        JsonNode fixture = readFixture("analysis-result.php-authorization.json");
        AnalysisResult result = STRICT.readValue(fixture.toString(), AnalysisResult.class);
        assertEquals("PHP_SAST", result.getEngine());
        assertEquals("php-laravel-eloquent-facts/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", result.getBusinessRelationFacts().get("completeness"));
        assertEquals(fixture.path("businessRelationFacts"), LENIENT.valueToTree(result.getBusinessRelationFacts()));
    }

    @Test
    void independentPythonAuthorizationFactsStrictParseWithoutAcquiringJavaSemantics() throws Exception {
        JsonNode fixture = readFixture("analysis-result.python-authorization.json");
        AnalysisResult result = STRICT.readValue(fixture.toString(), AnalysisResult.class);
        assertEquals("PYTHON_SAST", result.getEngine());
        assertEquals("python-fastapi-sqlalchemy-facts/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", result.getBusinessRelationFacts().get("completeness"));
        assertEquals(fixture.path("businessRelationFacts"), LENIENT.valueToTree(result.getBusinessRelationFacts()));
        assertEquals(fixture.path("callGraph"), LENIENT.valueToTree(result.getCallGraph()));
    }

    @Test
    void analysisStatusFullStrictParsesAndRoundTrips() throws Exception {
        JsonNode fixture = readFixture("analysis-status.full.json");
        AnalysisStatus status = STRICT.readValue(fixture.toString(), AnalysisStatus.class);
        assertEquals(AnalysisState.RUNNING, status.getState());
        assertEquals(50, status.getProgressPercent());
        assertEquals("SAST_SCAN", status.getStage());
        assertNotNull(status.getMetrics(), "backend 的 metrics 契约字段未被 worker 容忍");
        assertEquals(11, status.getMetrics().getCandidateFindingCount());
        assertEquals(1, status.getWarnings().size());
        // 回放方向稳定：worker 自身序列化需幂等
        String once = LENIENT.writeValueAsString(status);
        assertEquals(once, LENIENT.writeValueAsString(
                LENIENT.readValue(once, AnalysisStatus.class)));
    }

    @Test
    void analysisResultFullStrictParsesAndRoundTrips() throws Exception {
        JsonNode fixture = readFixture("analysis-result.full.json");
        AnalysisResult result = STRICT.readValue(fixture.toString(), AnalysisResult.class);
        assertEquals(AnalysisState.COMPLETED, result.getState());
        assertEquals("DEEP", result.getAnalysisLevel());
        assertEquals("PARTIAL", result.getCompleteness());
        assertEquals(2, result.getFindings().size());
        assertEquals(1, result.getMetrics().getFailedFileCount());
        assertEquals(2, result.getWarnings().size());
        assertNotNull(result.getCallGraph(), "backend 的 callGraph 契约字段未被 worker 容忍");
        Map<Long, ?> legacy = result.getLegacyRuleResults();
        assertEquals(1, legacy.size());
        String once = LENIENT.writeValueAsString(result);
        assertEquals(once, LENIENT.writeValueAsString(
                LENIENT.readValue(once, AnalysisResult.class)));
    }

    @Test
    void analysisResultMinimalStrictParses() throws Exception {
        AnalysisResult result = STRICT.readValue(
                readFixture("analysis-result.minimal.json").toString(), AnalysisResult.class);
        assertEquals(AnalysisState.COMPLETED, result.getState());
        assertEquals(0, result.getFindings().size());
    }

    private static JsonNode readFixture(String name) throws Exception {
        Path path = FIXTURE_DIR.resolve(name);
        if (!Files.exists(path)) {
            fail("fixture 缺失: " + path.toAbsolutePath());
        }
        return LENIENT.readTree(new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
    }
}
