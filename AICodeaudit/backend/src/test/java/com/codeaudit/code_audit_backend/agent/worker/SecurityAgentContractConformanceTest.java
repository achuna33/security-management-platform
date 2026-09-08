package com.codeaudit.code_audit_backend.agent.worker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * security-agent verify 契约对拍（本方案 S2 / N2，contractVersion=security-agent-verify-1）：
 * backend wire DTO 序列化与 contracts/worker-v1/security-agent/fixtures 的 golden 文件比对。
 * verifier 侧（security-agent-verifier）以同一份 fixtures 做严格解析对拍。
 */
class SecurityAgentContractConformanceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Path FIXTURE_DIR = Paths.get(System.getProperty("contract.dir",
            Paths.get("..", "contracts", "worker-v1", "security-agent", "fixtures").toString()));
    private static final boolean UPDATE = Boolean.getBoolean("contract.update");

    @BeforeAll
    static void prepare() throws Exception {
        if (UPDATE) {
            Files.createDirectories(FIXTURE_DIR);
        } else if (!Files.isDirectory(FIXTURE_DIR)) {
            fail("契约 fixtures 目录不存在: " + FIXTURE_DIR.toAbsolutePath()
                    + "（首次生成请运行 -Dcontract.update=true）");
        }
    }

    @Test
    void verifyRequestMatchesGolden() throws Exception {
        Map<String, Object> evidence = new LinkedHashMap<String, Object>();
        evidence.put("sink", "java.sql.Statement.executeQuery");
        evidence.put("source", "request.getParameter(\"id\")");
        golden("verify-request.json", VerifyRequest.builder()
                .projectId(7L)
                .runId(42L)
                .auditTaskId(1043L)
                .artifactPath("/app/uploads/2026/demo.war")
                .artifactSha256("3f5a19c0b9ce4f96d3a9a0f4a1c2b3d4e5f60718")
                .candidate(VerifyCandidate.builder()
                        .module("web")
                        .ruleKey("SQLI_CONCAT")
                        .ruleVersion("2.1")
                        .fingerprint("SQLI_CONCAT:com/demo/UserDao.java:88")
                        .filePath("com/demo/UserDao.java")
                        .lineNumber(88)
                        .confidence(0.72D)
                        .evidenceLevel("CANDIDATE")
                        .verificationStatus("PENDING")
                        .evidenceJson("{\"chains\":1}")
                        .build())
                .build());
    }

    @Test
    void verifyResultThreeStatesMatchGolden() throws Exception {
        Map<String, Object> verifiedFacts = new LinkedHashMap<String, Object>();
        verifiedFacts.put("reachable", true);
        verifiedFacts.put("taintPathLength", 4);
        Map<String, Object> verifiedStep = new LinkedHashMap<String, Object>();
        verifiedStep.put("file", "com/demo/UserDao.java");
        verifiedStep.put("line", 88);
        verifiedStep.put("kind", "SINK");
        golden("verify-result.verified.json", VerifyResult.builder()
                .fingerprint("SQLI_CONCAT:com/demo/UserDao.java:88")
                .queryKey("SQLI_CONCAT.WORKER_V1")
                .queryVersion("2026.07.v1")
                .status("VERIFIED")
                .evidenceLevel("CONFIRMED")
                .reasonCode("TAINT_REACHABLE")
                .reason("source→sink 污点链完整可达")
                .facts(verifiedFacts)
                .path(Arrays.<Map<String, Object>>asList(verifiedStep))
                .limitations(Arrays.<String>asList())
                .build());

        Map<String, Object> disprovedFacts = new LinkedHashMap<String, Object>();
        disprovedFacts.put("sanitizer", "PreparedStatement");
        golden("verify-result.disproved.json", VerifyResult.builder()
                .fingerprint("SQLI_CONCAT:com/demo/OrderDao.java:31")
                .queryKey("SQLI_CONCAT.WORKER_V1")
                .queryVersion("2026.07.v1")
                .status("DISPROVED")
                .evidenceLevel("NONE")
                .reasonCode("SANITIZED_SINK")
                .reason("sink 前已参数化，污点不可达")
                .facts(disprovedFacts)
                .path(Arrays.<Map<String, Object>>asList())
                .limitations(Arrays.asList("静态证据，未运行动态 PoC"))
                .build());

        golden("verify-result.inconclusive.json", VerifyResult.builder()
                .fingerprint("SQLI_CONCAT:com/demo/LegacyDao.java:12")
                .queryKey("SQLI_CONCAT.WORKER_V1")
                .queryVersion("2026.07.v1")
                .status("INCONCLUSIVE")
                .evidenceLevel("PARTIAL")
                .reasonCode("CLASSPATH_INCOMPLETE")
                .reason("依赖类缺失，污点链中断于反射调用")
                .facts(new LinkedHashMap<String, Object>())
                .path(Arrays.<Map<String, Object>>asList())
                .limitations(Arrays.asList("缺少 com/vendor/crypto/*.class"))
                .build());
    }

    @Test
    void handleAndRunStatusMatchGolden() throws Exception {
        golden("verification-handle.json", VerificationHandle.builder()
                .runId("verify-20260908-0001")
                .state("QUEUED")
                .template("static-v1")
                .build());
        golden("verification-run-status.json", VerificationRunStatus.builder()
                .runId("verify-20260908-0001")
                .state("RUNNING")
                .progressPercent(60)
                .stage("HARNESS")
                .message("模板执行中")
                .submittedAt("2026-09-08T10:00:00Z")
                .startedAt("2026-09-08T10:00:01Z")
                .workspacePath("/tmp/verify-ws/verify-20260908-0001")
                .build());
    }

    @Test
    void verifyBatchMatchesGolden() throws Exception {
        golden("verify-batch-request.json", VerifyBatchRequest.builder()
                .projectId(7L)
                .runId(42L)
                .auditTaskId(1043L)
                .artifactPath("/app/uploads/2026/demo.war")
                .artifactSha256("3f5a19c0b9ce4f96d3a9a0f4a1c2b3d4e5f60718")
                .candidates(Arrays.asList(
                        VerifyCandidate.builder()
                                .module("web")
                                .ruleKey("SQLI_CONCAT")
                                .fingerprint("SQLI_CONCAT:com/demo/UserDao.java:88")
                                .filePath("com/demo/UserDao.java")
                                .lineNumber(88)
                                .confidence(0.72D)
                                .build(),
                        VerifyCandidate.builder()
                                .module("crypto")
                                .ruleKey("TOKEN_SIGNATURE_VERIFICATION_BYPASS")
                                .fingerprint("TOKEN_SIGNATURE_VERIFICATION_BYPASS:com/demo/TokenService.java:12")
                                .filePath("com/demo/TokenService.java")
                                .lineNumber(12)
                                .confidence(0.81D)
                                .build()))
                .build());
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("sanitizer", "PreparedStatement");
        golden("verify-batch-response.json", VerifyBatchResponse.builder()
                .results(Arrays.asList(
                        VerifyResult.builder()
                                .fingerprint("SQLI_CONCAT:com/demo/UserDao.java:88")
                                .queryKey("SQLI_CONCAT.WORKER_V1")
                                .queryVersion("2026.07.v1")
                                .status("VERIFIED")
                                .evidenceLevel("CONFIRMED")
                                .reasonCode("TAINT_REACHABLE")
                                .build(),
                        // 单候选隔离失败：批量不缺席该元素，置 INCONCLUSIVE + reasonCode
                        VerifyResult.builder()
                                .fingerprint("TOKEN_SIGNATURE_VERIFICATION_BYPASS:com/demo/TokenService.java:12")
                                .queryKey("TOKEN_SIGNATURE_VERIFICATION_BYPASS.WORKER_V1")
                                .queryVersion("2026.07.v1")
                                .status("INCONCLUSIVE")
                                .evidenceLevel("PARTIAL")
                                .reasonCode("VERIFY_EXCEPTION")
                                .reason("单候选验证异常")
                                .facts(facts)
                                .build()))
                .build());
    }

    private static void golden(String fileName, Object value) throws Exception {
        Path fixture = FIXTURE_DIR.resolve(fileName);
        String actual = MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(value) + "\n";
        if (UPDATE || !Files.exists(fixture)) {
            Files.write(fixture, actual.getBytes(StandardCharsets.UTF_8));
            return;
        }
        String expected = new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8);
        JsonNode expectedTree = MAPPER.readTree(expected);
        JsonNode actualTree = MAPPER.readTree(actual);
        if (!expectedTree.equals(actualTree)) {
            fail("契约漂移: " + fileName + "\n期望(golden):\n" + expected + "\n实际(backend):\n" + actual
                    + "\n如为有意的契约变更：-Dcontract.update=true 重新生成，并同步 security-agent-verifier 对拍测试。");
        }
        // 回放方向：类型化 DTO 严格解析自身产物（null 字段也属于契约面）
        if (value instanceof VerifyResult) {
            VerifyResult reparsed = MAPPER.readValue(actual, VerifyResult.class);
            assertEquals(MAPPER.readTree(actual), MAPPER.readTree(MAPPER.writeValueAsString(reparsed)),
                    fileName + " 回放不稳定");
        }
    }
}
