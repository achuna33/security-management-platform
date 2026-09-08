package com.codeaudit.verifier;

import com.codeaudit.verifier.model.CandidateDto;
import com.codeaudit.verifier.model.VerificationHandle;
import com.codeaudit.verifier.model.VerificationRunStatus;
import com.codeaudit.verifier.model.VerifyRequest;
import com.codeaudit.verifier.model.VerifyResult;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * security-agent verify 契约对拍（contractVersion=security-agent-verify-1）：
 * 与 backend 共用 contracts/worker-v1/security-agent/fixtures 的 golden 文件。
 * 严格解析（FAIL_ON_UNKNOWN_PROPERTIES）：backend 新增契约字段而本服务未同步时，此测试变红。
 */
class SecurityAgentContractConformanceTest {

    private static final ObjectMapper STRICT = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    private static final ObjectMapper LENIENT = new ObjectMapper();
    private static final Path FIXTURE_DIR = Paths.get(System.getProperty("contract.dir",
            Paths.get("..", "contracts", "worker-v1", "security-agent", "fixtures").toString()));

    @BeforeAll
    static void fixtureDirMustExist() {
        assertTrue(Files.isDirectory(FIXTURE_DIR), () ->
                "契约 fixtures 目录不存在: " + FIXTURE_DIR.toAbsolutePath());
    }

    @Test
    void verifyRequestStrictParses() throws Exception {
        VerifyRequest request = STRICT.readValue(read("verify-request.json"), VerifyRequest.class);
        assertEquals(Long.valueOf(7L), request.getProjectId());
        assertEquals(Long.valueOf(42L), request.getRunId());
        assertEquals("/app/uploads/2026/demo.war", request.getArtifactPath());
        CandidateDto candidate = request.getCandidate();
        assertNotNull(candidate, "candidate 契约字段未被容忍");
        assertEquals("SQLI_CONCAT", candidate.getRuleKey());
        assertEquals("com/demo/UserDao.java", candidate.getFilePath());
        assertEquals(Integer.valueOf(88), candidate.getLineNumber());
        assertEquals(0.72D, candidate.getConfidence(), 1e-9);
    }

    @Test
    void verifyResultThreeStatesStrictParse() throws Exception {
        VerifyResult verified = STRICT.readValue(read("verify-result.verified.json"), VerifyResult.class);
        assertEquals("VERIFIED", verified.getStatus());
        assertEquals("TAINT_REACHABLE", verified.getReasonCode());
        assertEquals(1, verified.getPath().size());

        VerifyResult disproved = STRICT.readValue(read("verify-result.disproved.json"), VerifyResult.class);
        assertEquals("DISPROVED", disproved.getStatus());
        assertEquals("PreparedStatement", disproved.getFacts().get("sanitizer"));

        VerifyResult inconclusive = STRICT.readValue(read("verify-result.inconclusive.json"), VerifyResult.class);
        assertEquals("INCONCLUSIVE", inconclusive.getStatus());
        assertEquals(1, inconclusive.getLimitations().size());
    }

    @Test
    void handleAndRunStatusStrictParse() throws Exception {
        VerificationHandle handle = STRICT.readValue(read("verification-handle.json"), VerificationHandle.class);
        assertEquals("verify-20260908-0001", handle.getRunId());
        assertEquals("QUEUED", handle.getState());

        VerificationRunStatus status = STRICT.readValue(read("verification-run-status.json"),
                VerificationRunStatus.class);
        assertEquals("RUNNING", status.getState());
        assertEquals(60, status.getProgressPercent());
        assertEquals("HARNESS", status.getStage());
    }

    @Test
    void verifyBatchStrictParses() throws Exception {
        com.codeaudit.verifier.model.VerifyBatchRequest request = STRICT.readValue(
                read("verify-batch-request.json"), com.codeaudit.verifier.model.VerifyBatchRequest.class);
        assertEquals(2, request.getCandidates().size());
        assertEquals("SQLI_CONCAT", request.getCandidates().get(0).getRuleKey());

        com.codeaudit.verifier.model.VerifyBatchResponse response = STRICT.readValue(
                read("verify-batch-response.json"), com.codeaudit.verifier.model.VerifyBatchResponse.class);
        assertEquals(2, response.getResults().size());
        assertEquals("VERIFIED", response.getResults().get(0).getStatus());
        assertEquals("INCONCLUSIVE", response.getResults().get(1).getStatus());
        assertEquals("VERIFY_EXCEPTION", response.getResults().get(1).getReasonCode());
    }

    private static String read(String name) throws Exception {
        return new String(Files.readAllBytes(FIXTURE_DIR.resolve(name)), StandardCharsets.UTF_8);
    }
}
