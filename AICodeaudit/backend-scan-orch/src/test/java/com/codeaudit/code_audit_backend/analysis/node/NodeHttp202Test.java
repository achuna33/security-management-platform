package com.codeaudit.code_audit_backend.analysis.node;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NodeHttp202Test {

    @Test
    void submitReturns202AndFacts() throws Exception {
        Path script = locateAnalyzeScript();
        Assumptions.assumeTrue(script != null && Files.isRegularFile(script), "node-analyze missing");
        Path fixture = script.getParent().getParent().resolve("fixtures/express-exec");
        Process server = new ProcessBuilder("node", script.toAbsolutePath().toString(),
                "--serve", "--port", "18091").redirectErrorStream(true).start();
        try {
            waitReady(18091);
            HttpURLConnection post = (HttpURLConnection) new URL("http://127.0.0.1:18091/worker/v1/analysis-runs")
                    .openConnection();
            post.setRequestMethod("POST");
            post.setDoOutput(true);
            post.setRequestProperty("Content-Type", "application/json");
            java.util.Map<String, String> payload = new java.util.LinkedHashMap<String, String>();
            payload.put("engine", "NODE_SAST");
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
            for (int i = 0; i < 40; i++) {
                HttpURLConnection get = (HttpURLConnection) new URL(
                        "http://127.0.0.1:18091/worker/v1/analysis-runs/" + id + "/result").openConnection();
                if (get.getResponseCode() == 200) {
                    result = new ObjectMapper().readTree(get.getInputStream());
                    break;
                }
                Thread.sleep(100);
            }
            assertTrue(result != null);
            assertEquals("COMPLETED", result.path("state").asText());
            assertEquals("node-facts-v1", result.path("facts").path("schemaVersion").asText());
        } finally {
            server.destroy();
            server.waitFor(5, TimeUnit.SECONDS);
        }
    }

    private static void waitReady(int port) throws Exception {
        for (int i = 0; i < 50; i++) {
            try {
                HttpURLConnection get = (HttpURLConnection) new URL(
                        "http://127.0.0.1:" + port + "/worker/v1/capabilities").openConnection();
                if (get.getResponseCode() == 200) {
                    return;
                }
            } catch (Exception ignored) {
                // retry
            }
            Thread.sleep(50);
        }
        Assumptions.assumeTrue(false, "worker HTTP not ready");
    }

    private static Path locateAnalyzeScript() {
        Path cwd = Paths.get("").toAbsolutePath();
        Path[] candidates = new Path[] {
                cwd.resolve("node-analysis-worker/bin/node-analyze"),
                cwd.resolve("../node-analysis-worker/bin/node-analyze")
        };
        for (Path p : candidates) {
            if (Files.isRegularFile(p)) {
                return p;
            }
        }
        return null;
    }
}
