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
