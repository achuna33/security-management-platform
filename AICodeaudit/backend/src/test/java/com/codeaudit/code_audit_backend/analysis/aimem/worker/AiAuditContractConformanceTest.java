package com.codeaudit.code_audit_backend.analysis.aimem.worker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * ai-audit 契约对拍（方案 S4-4a，contractVersion=ai-audit-1）：
 * backend DTO 序列化与 contracts/worker-v1/ai-audit/fixtures 的 golden 文件比对；
 * ai-audit-worker 侧以同一份 fixtures 做严格解析对拍。
 */
class AiAuditContractConformanceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Path FIXTURE_DIR = Paths.get(System.getProperty("contract.dir",
            Paths.get("..", "contracts", "worker-v1", "ai-audit", "fixtures").toString()));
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
    void runRequestMatchesGolden() throws Exception {
        golden("ai-audit-run-request.json", AiAuditRunRequest.builder()
                .analysisRunId("42:AI_MEM:main")
                .projectId(7L)
                .artifactPath("/app/uploads/2026/demo.war")
                .cliCommand("/opt/ai-audit-cli")
                .cliArgs(Arrays.asList("--project", "{project}", "--target", "{target}",
                        "--out", "{out}", "--playbook", "{playbook}"))
                .playbookContent("# AI 审计 playbook 摘录\n…")
                .timeoutSeconds(1800)
                .build());
    }

    @Test
    void handleStatusResultMatchGolden() throws Exception {
        golden("ai-audit-run-handle.json", AiAuditRunHandle.builder()
                .analysisRunId("42:AI_MEM:main")
                .state("QUEUED")
                .build());
        golden("ai-audit-run-status.json", AiAuditRunStatus.builder()
                .analysisRunId("42:AI_MEM:main")
                .state("RUNNING")
                .progressPercent(20)
                .stage("CLI")
                .message("cli executing")
                .submittedAt("2026-09-08T10:00:00Z")
                .startedAt("2026-09-08T10:00:01Z")
                .build());
        golden("ai-audit-run-result.json", AiAuditRunResult.builder()
                .analysisRunId("42:AI_MEM:main")
                .state("COMPLETED")
                .exitCode(0)
                .stdout("")
                .payload("{\"findings\":[]}")
                .timedOut(Boolean.FALSE)
                .durationMs(12345L)
                .analyzerVersion("ai-audit-shell/1")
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
                    + "\n如为有意的契约变更：-Dcontract.update=true 重新生成，并同步 ai-audit-worker 对拍测试。");
        }
    }
}
