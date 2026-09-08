package com.codeaudit.aiauditworker;

import com.codeaudit.aiauditworker.model.AiAuditRunHandle;
import com.codeaudit.aiauditworker.model.AiAuditRunRequest;
import com.codeaudit.aiauditworker.model.AiAuditRunResult;
import com.codeaudit.aiauditworker.model.AiAuditRunStatus;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ai-audit 契约对拍（contractVersion=ai-audit-1）：与 backend 共用
 * contracts/worker-v1/ai-audit/fixtures 的 golden 文件。
 * 严格解析（FAIL_ON_UNKNOWN_PROPERTIES）：backend 新增契约字段而本模块未同步时，此测试变红。
 */
class AiAuditContractConformanceTest {

    private static final ObjectMapper STRICT = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    private static final Path FIXTURE_DIR = Paths.get(System.getProperty("contract.dir",
            Paths.get("..", "contracts", "worker-v1", "ai-audit", "fixtures").toString()));

    @BeforeAll
    static void fixtureDirMustExist() {
        assertTrue(Files.isDirectory(FIXTURE_DIR), () ->
                "契约 fixtures 目录不存在: " + FIXTURE_DIR.toAbsolutePath());
    }

    @Test
    void runRequestStrictParses() throws Exception {
        AiAuditRunRequest request = STRICT.readValue(read("ai-audit-run-request.json"), AiAuditRunRequest.class);
        assertEquals("42:AI_MEM:main", request.analysisRunId());
        assertEquals("/opt/ai-audit-cli", request.cliCommand());
        assertEquals(8, request.cliArgs().size());
        assertEquals("{out}", request.cliArgs().get(5));
        assertEquals(1800, request.timeoutSeconds());
        assertTrue(request.playbookContent().contains("playbook"));
    }

    @Test
    void handleStatusResultStrictParse() throws Exception {
        AiAuditRunHandle handle = STRICT.readValue(read("ai-audit-run-handle.json"), AiAuditRunHandle.class);
        assertEquals("QUEUED", handle.state());

        AiAuditRunStatus status = STRICT.readValue(read("ai-audit-run-status.json"), AiAuditRunStatus.class);
        assertEquals("RUNNING", status.state());
        assertEquals(20, status.progressPercent());
        assertEquals("CLI", status.stage());

        AiAuditRunResult result = STRICT.readValue(read("ai-audit-run-result.json"), AiAuditRunResult.class);
        assertEquals("COMPLETED", result.state());
        assertEquals(0, result.exitCode());
        assertEquals("{\"findings\":[]}", result.payload());
        assertEquals("ai-audit-shell/1", result.analyzerVersion());
    }

    private static String read(String name) throws Exception {
        return new String(Files.readAllBytes(FIXTURE_DIR.resolve(name)), StandardCharsets.UTF_8);
    }
}
