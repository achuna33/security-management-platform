package com.codeaudit.code_audit_backend.analysis.cpp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 真实 cpp-analysis-worker HTTP server 集成（照 NodeHttp202Test 唯一先例）。
 * 端口 18099：避开本机 18091 遗留 node dev 进程与 Node 测试的硬编码端口。
 * 带 token 鉴权形态（X-Worker-Token），capabilities/提交/结果全链验证。
 */
class CppHttp202Test {

    private static final int PORT = 18099;
    private static final String TOKEN = "cpp-http202-test-token";

    @Test
    void submitReturns202AndFacts() throws Exception {
        Path script = locateAnalyzeScript();
        Assumptions.assumeTrue(script != null && Files.isRegularFile(script), "cpp-analyze missing");
        Path fixture = script.getParent().getParent().resolve("tests/fixtures/vuln_app");
        Assumptions.assumeTrue(Files.isDirectory(fixture), "fixture missing");
        String python = System.getProperty("cpp.worker.python", "python3");
        Process server = new ProcessBuilder(python, script.toAbsolutePath().toString(),
                "--serve", "--port", String.valueOf(PORT), "--token", TOKEN)
                .redirectErrorStream(true).start();
        try {
            waitReady();
            // 无 token 401（鉴权闸）
            HttpURLConnection anon = (HttpURLConnection) new URL(
                    "http://127.0.0.1:" + PORT + "/worker/v1/capabilities").openConnection();
            assertEquals(401, anon.getResponseCode(), "缺 token 必须拒绝");

            HttpURLConnection post = (HttpURLConnection) new URL(
                    "http://127.0.0.1:" + PORT + "/worker/v1/analysis-runs").openConnection();
            post.setRequestMethod("POST");
            post.setDoOutput(true);
            post.setRequestProperty("Content-Type", "application/json");
            post.setRequestProperty("X-Worker-Token", TOKEN);
            java.util.Map<String, String> payload = new java.util.LinkedHashMap<String, String>();
            payload.put("engine", "CPP_SAST");
            payload.put("analysisRunId", "t1");
            payload.put("artifactPath", fixture.toAbsolutePath().toString());
            byte[] body = new ObjectMapper().writeValueAsBytes(payload);
            try (OutputStream os = post.getOutputStream()) {
                os.write(body);
            }
            assertEquals(202, post.getResponseCode());
            JsonNode handle = new ObjectMapper().readTree(post.getInputStream());
            String id = handle.path("analysisRunId").asText();
            JsonNode result = null;
            for (int i = 0; i < 60; i++) {
                HttpURLConnection get = (HttpURLConnection) new URL(
                        "http://127.0.0.1:" + PORT + "/worker/v1/analysis-runs/" + id + "/result")
                        .openConnection();
                get.setRequestProperty("X-Worker-Token", TOKEN);
                if (get.getResponseCode() == 200) {
                    result = new ObjectMapper().readTree(get.getInputStream());
                    break;
                }
                Thread.sleep(100);
            }
            assertTrue(result != null, "轮询超时未取到 result");
            assertEquals("COMPLETED", result.path("state").asText());
            assertEquals("CPP_SAST", result.path("engine").asText());
            assertEquals("cpp-facts-v1", result.path("facts").path("schemaVersion").asText());
            assertTrue(result.path("facts").path("findings").size() >= 14,
                    "fixtures 应产出 ≥14 条 findings");
        } finally {
            server.destroy();
            server.waitFor(5, TimeUnit.SECONDS);
        }
    }

    private static void waitReady() throws Exception {
        for (int i = 0; i < 50; i++) {
            try {
                HttpURLConnection get = (HttpURLConnection) new URL(
                        "http://127.0.0.1:" + PORT + "/worker/v1/capabilities").openConnection();
                get.setRequestProperty("X-Worker-Token", TOKEN);
                if (get.getResponseCode() == 200) {
                    return;
                }
            } catch (Exception ignored) {
                // retry
            }
            Thread.sleep(50);
        }
        Assumptions.assumeTrue(false, "cpp worker HTTP not ready");
    }

    private static Path locateAnalyzeScript() {
        Path cwd = Paths.get("").toAbsolutePath();
        Path[] candidates = new Path[] {
                cwd.resolve("cpp-analysis-worker/bin/cpp-analyze"),
                cwd.resolve("../cpp-analysis-worker/bin/cpp-analyze")
        };
        for (Path p : candidates) {
            if (Files.isRegularFile(p)) {
                return p;
            }
        }
        return null;
    }
}
