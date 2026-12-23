package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.jsonPath;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

/**
 * PHP worker-v2 HTTP 客户端契约测试（对齐 GoDeepWorkerClient 交互形态）。
 */
class PhpAnalysisWorkerClientTest {

    @org.junit.jupiter.api.io.TempDir
    java.nio.file.Path tempDir;

    private PhpWorkerProperties properties;
    private PhpAnalysisWorkerClient client;
    private RestTemplate restTemplate;
    private MockRestServiceServer server;

    @BeforeEach
    void setUp() {
        properties = new PhpWorkerProperties();
        properties.setHttpEnabled(true);
        properties.setHttpBaseUrl("http://php-worker:18087/");
        client = new PhpAnalysisWorkerClient(properties, new ObjectMapper(),
                WorkerLogStore.forDirectory(tempDir.resolve("php-worker-logs-test").toString()));
        restTemplate = new RestTemplate();
        server = MockRestServiceServer.bindTo(restTemplate).build();
        client.setRemoteRestTemplateForTesting(restTemplate);
    }

    @Test
    void remoteAvailableRequiresEnabledAndBaseUrl() {
        assertTrue(client.remoteAvailable());
        properties.setHttpBaseUrl("");
        assertFalse(client.remoteAvailable());
        properties.setHttpBaseUrl("http://x/");
        properties.setHttpEnabled(false);
        assertFalse(client.remoteAvailable());
    }

    @Test
    void capabilitiesParsesWorkerV1Contract() {
        server.expect(requestTo("http://php-worker:18087/worker/v2/capabilities"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"contractVersion\":\"worker-v2\",\"engine\":\"PHP_SAST\","
                        + "\"language\":\"php\",\"capabilities\":"
                        + "[{\"id\":\"analysis.runs\",\"method\":\"POST\","
                        + "\"path\":\"/worker/v2/analysis-runs\",\"sync\":false}]}",
                        MediaType.APPLICATION_JSON));

        WorkerCapabilitiesResponse capabilities = client.capabilities();
        server.verify();
        assertNotNull(capabilities);
        assertEquals("worker-v2", capabilities.getContractVersion());
        assertEquals("php", capabilities.getLanguage());
        assertEquals("analysis.runs", capabilities.getCapabilities().get(0).getId());
    }

    @Test
    void capabilitiesUnreachableReturnsNull() {
        properties.setHttpEnabled(false);
        assertNull(client.capabilities());
    }

    @Test
    void configuredTokenIsSentOnV2Requests() {
        properties.setHttpToken("secret-token");
        server.expect(requestTo("http://php-worker:18087/worker/v2/capabilities"))
                .andExpect(method(HttpMethod.GET))
                .andExpect(header("X-Worker-Token", "secret-token"))
                .andRespond(withSuccess("{\"contractVersion\":\"worker-v2\",\"engine\":\"PHP_SAST\","
                        + "\"language\":\"php\",\"capabilities\":[]}", MediaType.APPLICATION_JSON));

        assertNotNull(client.capabilities());
        server.verify();
    }

    @Test
    void analyzeRemoteSubmitsPollsAndCollectsFacts() {
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(jsonPath("$.analysisRunId").value("run-77"))
                .andExpect(jsonPath("$.artifactPath").exists())
                .andRespond(withSuccess("{\"analysisRunId\":\"run-77\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"COMPLETED\"}", MediaType.APPLICATION_JSON));
        // worker 日志通道：终态先拉 logs（内容经编排侧落盘）
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs/run-77/logs?tail=5000"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-77\",\"content\":\"[run] ok\\n\","
                        + "\"lineCount\":1}", MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs/run-77/result"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-77\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"COMPLETED\",\"facts\":{\"schemaVersion\":\"php-facts-v1\","
                        + "\"symbols\":[],\"routes\":[],\"calls\":[],\"findings\":[],\"parseErrors\":[]}}",
                        MediaType.APPLICATION_JSON));

        Map<String, Object> facts = client.analyzeRemote(request());
        server.verify();
        assertEquals("php-facts-v1", facts.get("schemaVersion"));
    }

    @Test
    void analyzeRemotePollsUntilTerminal() {
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs"))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-88\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"RUNNING\"}", MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs/run-88"))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-88\",\"state\":\"COMPLETED\","
                        + "\"progressPercent\":100}", MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs/run-88/logs?tail=5000"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-88\",\"content\":\"\","
                        + "\"lineCount\":0}", MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs/run-88/result"))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-88\",\"state\":\"COMPLETED\","
                        + "\"facts\":{\"schemaVersion\":\"php-facts-v1\",\"findings\":[]}}",
                        MediaType.APPLICATION_JSON));

        Map<String, Object> facts = client.analyzeRemote(request());
        server.verify();
        assertEquals("php-facts-v1", facts.get("schemaVersion"));
    }

    @Test
    void analyzeRemoteFailedStateThrowsWithWorkerMessage() {
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs"))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-99\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"FAILED\",\"degradedReason\":\"project dir missing\"}",
                        MediaType.APPLICATION_JSON));
        // 失败终态同样尽力拉取 logs
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs/run-99/logs?tail=5000"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-99\",\"content\":\"[run] failed\\n\","
                        + "\"lineCount\":1}", MediaType.APPLICATION_JSON));

        IllegalStateException failure = assertThrows(IllegalStateException.class,
                () -> client.analyzeRemote(request()));
        assertTrue(failure.getMessage().contains("FAILED"));
    }

    @Test
    void errorContractMappedToRemoteException() {
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs"))
                .andRespond(withStatus(org.springframework.http.HttpStatus.BAD_REQUEST)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body("{\"success\":false,\"errorCode\":\"VALIDATION_FAILED\","
                                + "\"message\":\"artifactPath 必填\",\"retryable\":false,"
                                + "\"requestId\":\"req-1\"}"));

        PhpWorkerRemoteException failure = assertThrows(PhpWorkerRemoteException.class,
                () -> client.analyzeRemote(request()));
        assertEquals("VALIDATION_FAILED", failure.getErrorCode());
        assertEquals("artifactPath 必填", failure.getMessage());
        assertFalse(failure.isRetryable());
    }

    @Test
    void notFoundRunMappedFromErrorContract() {
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs/ghost/result"))
                .andRespond(withStatus(org.springframework.http.HttpStatus.NOT_FOUND)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body("{\"success\":false,\"errorCode\":\"NOT_FOUND\","
                                + "\"message\":\"analysisRun 不存在: ghost\",\"retryable\":false}"));

        PhpWorkerRemoteException failure = assertThrows(PhpWorkerRemoteException.class,
                () -> client.collectRemote("ghost"));
        assertEquals("NOT_FOUND", failure.getErrorCode());
    }

    @Test
    void submitFailureWritesChannelFailureSegment() {
        WorkerLogStore store = WorkerLogStore.forDirectory(
                tempDir.resolve("php-worker-logs-test").toString());
        PhpAnalysisWorkerClient local = new PhpAnalysisWorkerClient(properties, new ObjectMapper(), store);
        RestTemplate template = new RestTemplate();
        MockRestServiceServer.bindTo(template).build()
                .expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withStatus(org.springframework.http.HttpStatus.SERVICE_UNAVAILABLE)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body("{\"success\":false,\"errorCode\":\"WORKER_UNAVAILABLE\","
                                + "\"message\":\"worker down\",\"retryable\":true}"));
        local.setRemoteRestTemplateForTesting(template);

        // 提交失败无 runId 可拉日志，但失败本身必须落盘（taskId=9 → task-9.log）
        PhpWorkerRemoteException failure = assertThrows(PhpWorkerRemoteException.class,
                () -> local.analyzeRemote(request()));

        assertEquals("WORKER_UNAVAILABLE", failure.getErrorCode());
        String content = store.read(WorkerLogStore.OWNER_TASK, "9", 100).get().getContent();
        assertTrue(content.contains("=== engine=PHP_SAST source=submit ==="));
        assertTrue(content.contains("HTTP worker 提交失败"));
        assertTrue(content.contains("php-worker:18087"));
    }

    @Test
    void outputCaptureTruncatesAndDumpsDiagnosticBeyondLimit() throws Exception {
        // §14.8：输出超过上限时截断保留头部、总量统计正确、现场可落盘
        byte[] payload = new byte[128 * 1024];
        java.util.Arrays.fill(payload, (byte) 'x');
        PhpAnalysisWorkerClient.ProcessOutputCapture capture =
                new PhpAnalysisWorkerClient.ProcessOutputCapture(
                        new java.io.ByteArrayInputStream(payload), 64 * 1024);
        Thread drain = new Thread(capture);
        drain.start();
        drain.join(5000);

        org.junit.jupiter.api.Assertions.assertTrue(capture.isTruncated());
        org.junit.jupiter.api.Assertions.assertEquals(64 * 1024, capture.body().getBytes(java.nio.charset.StandardCharsets.UTF_8).length);
        org.junit.jupiter.api.Assertions.assertEquals(128 * 1024, capture.totalBytes());
        org.junit.jupiter.api.Assertions.assertTrue(capture.truncationNote().contains("131072"));
        java.nio.file.Path diagnostic = capture.dumpDiagnostic();
        org.junit.jupiter.api.Assertions.assertNotNull(diagnostic);
        org.junit.jupiter.api.Assertions.assertEquals(64 * 1024, java.nio.file.Files.size(diagnostic));
        java.nio.file.Files.deleteIfExists(diagnostic);
    }

    @org.junit.jupiter.api.Test
    void submitRemoteCarriesTimeoutBudgetAndLeavesUnsetEscalationToWorkerAuto() {
        // 自适应升档的时间预算随请求下发；未显式配置升档时不写死 false——否则 Worker 永远按「显式关闭」处理
        properties.setTimeoutSeconds(120);
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(jsonPath("$.timeoutBudgetSeconds").value(120))
                .andExpect(jsonPath("$.depthEscalation").doesNotExist())
                .andRespond(withSuccess("{\"analysisRunId\":\"run-77\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"COMPLETED\"}", MediaType.APPLICATION_JSON));
        client.submitRemote(request());
        server.verify();
    }

    @org.junit.jupiter.api.Test
    void submitRemoteKeepsExplicitEscalationOff() {
        AnalysisRequest explicitOff = request();
        explicitOff.setDepthEscalation(Boolean.FALSE);
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(jsonPath("$.depthEscalation").value(false))
                .andExpect(jsonPath("$.timeoutBudgetSeconds").value(300))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-77\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"COMPLETED\"}", MediaType.APPLICATION_JSON));
        client.submitRemote(explicitOff);
        server.verify();
    }

    @org.junit.jupiter.api.Test
    void submitRemoteKeepsExplicitEscalationOn() {
        AnalysisRequest explicitOn = request();
        explicitOn.setDepthEscalation(Boolean.TRUE);
        server.expect(requestTo("http://php-worker:18087/worker/v2/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(jsonPath("$.depthEscalation").value(true))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-77\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"COMPLETED\"}", MediaType.APPLICATION_JSON));
        client.submitRemote(explicitOn);
        server.verify();
    }

    @org.junit.jupiter.api.Test
    void cliCommandEncodesEscalationTriStateAndTimeoutBudget() {
        properties.setTimeoutSeconds(240);
        java.nio.file.Path project = tempDir.resolve("project");
        java.nio.file.Path output = tempDir.resolve("facts.json");

        java.util.List<String> auto = PhpAnalysisWorkerClient.buildCliCommand(
                properties, project, output, "laravel", null, null, null, null);
        assertFalse(auto.contains("--depth-escalation"));
        assertFalse(auto.contains("--depth-escalation=false"));
        int budgetFlag = auto.indexOf("--timeout-budget-seconds");
        assertTrue(budgetFlag >= 0);
        assertEquals("240", auto.get(budgetFlag + 1));
        assertEquals("laravel", auto.get(auto.indexOf("--framework") + 1));

        java.util.List<String> on = PhpAnalysisWorkerClient.buildCliCommand(
                properties, project, output, null, null, null, Integer.valueOf(12), Boolean.TRUE);
        assertTrue(on.contains("--depth-escalation"));
        assertEquals("12", on.get(on.indexOf("--max-call-depth") + 1));

        java.util.List<String> off = PhpAnalysisWorkerClient.buildCliCommand(
                properties, project, output, null, null, null, null, Boolean.FALSE);
        // 显式关闭必须传到 Worker：不传等于 auto
        assertTrue(off.contains("--depth-escalation=false"));
    }

    @org.junit.jupiter.api.Test
    void sanitizeRunIdCompliesWithWorkerContract() {
        // 平台 runId 形如 "taskId:ENGINE:revision"（冒号）——worker-v2 白名单 [A-Za-z0-9._-]（TODO-021 实机联调暴露）
        org.junit.jupiter.api.Assertions.assertEquals("183_PHP_SAST_latest",
                PhpAnalysisWorkerClient.sanitizeRunId("183:PHP_SAST:latest"));
        org.junit.jupiter.api.Assertions.assertEquals("run-77",
                PhpAnalysisWorkerClient.sanitizeRunId("run-77"));
        org.junit.jupiter.api.Assertions.assertNull(PhpAnalysisWorkerClient.sanitizeRunId(null));
    }

    @org.junit.jupiter.api.Test
    void mergeShardsReassemblesFactsV2() {
        // M-P3③：worker-v2 分片合并（片 0 标头权威 + 数组段按序拼接，与 FactsSharder::merge 同构）
        java.util.Map<String, Object> s0 = new java.util.LinkedHashMap<String, Object>();
        s0.put("schemaVersion", "php-facts-v1");
        java.util.Map<String, Object> project = new java.util.LinkedHashMap<String, Object>();
        project.put("framework", "LARAVEL");
        s0.put("project", project);
        java.util.Map<String, Object> business = java.util.Collections.<String, Object>singletonMap("schemaVersion", "php-laravel-eloquent-facts/1");
        s0.put("businessRelationFacts", business);
        s0.put("shardIndex", 0);
        s0.put("shardCount", 2);
        s0.put("symbols", java.util.Arrays.asList(
                java.util.Collections.singletonMap("logicalId", "php:a.php#f0")));
        s0.put("findings", java.util.Arrays.asList(
                java.util.Collections.singletonMap("ruleCode", "php-ssrf")));
        java.util.Map<String, Object> s1 = new java.util.LinkedHashMap<String, Object>();
        s1.put("schemaVersion", "php-facts-v1");
        s1.put("project", project);
        s1.put("shardIndex", 1);
        s1.put("shardCount", 2);
        s1.put("symbols", java.util.Arrays.asList(
                java.util.Collections.singletonMap("logicalId", "php:b.php#f1")));
        s1.put("findings", java.util.Arrays.asList(
                java.util.Collections.singletonMap("ruleCode", "php-xxe")));

        java.util.Map<String, Object> merged = PhpAnalysisWorkerClient.mergeShards(
                java.util.Arrays.asList(s0, s1));
        org.junit.jupiter.api.Assertions.assertEquals("php-facts-v1", merged.get("schemaVersion"));
        org.junit.jupiter.api.Assertions.assertEquals(2,
                ((java.util.List<?>) merged.get("symbols")).size());
        org.junit.jupiter.api.Assertions.assertEquals(2,
                ((java.util.List<?>) merged.get("findings")).size());
        org.junit.jupiter.api.Assertions.assertSame(project, merged.get("project"));
        org.junit.jupiter.api.Assertions.assertSame(business, merged.get("businessRelationFacts"));
        s1.put("businessRelationFacts", business);
        assertThrows(IllegalArgumentException.class, () -> PhpAnalysisWorkerClient.mergeShards(java.util.Arrays.asList(s0, s1)));
        s1.remove("businessRelationFacts");
        s0.put("businessRelationFacts", "invalid");
        assertThrows(IllegalArgumentException.class, () -> PhpAnalysisWorkerClient.mergeShards(java.util.Arrays.asList(s0, s1)));
    }

    @org.junit.jupiter.api.Test
    void mergeShardsRejectsMissingOrDuplicateIndexes() {
        java.util.Map<String, Object> shard = new java.util.LinkedHashMap<String, Object>();
        shard.put("schemaVersion", "php-facts-v1");
        shard.put("project", java.util.Collections.singletonMap("framework", "NONE"));
        shard.put("shardIndex", 0);
        shard.put("shardCount", 2);
        shard.put("symbols", java.util.Collections.emptyList());
        shard.put("routes", java.util.Collections.emptyList());
        shard.put("calls", java.util.Collections.emptyList());
        shard.put("findings", java.util.Collections.emptyList());
        shard.put("parseErrors", java.util.Collections.emptyList());
        assertThrows(IllegalArgumentException.class,
                () -> PhpAnalysisWorkerClient.mergeShards(java.util.Arrays.asList(shard, shard)));
    }

    @Test
    void cliArtifactAcceptsPharAndZipAndRejectsPlainFile() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("php-cli-art-");
        try {
            java.nio.file.Path zip = dir.resolve("app.zip");
            java.nio.file.Path phar = dir.resolve("app.phar");
            java.nio.file.Path txt = dir.resolve("notes.txt");
            java.nio.file.Files.write(zip, new byte[] { 1 });
            java.nio.file.Files.write(phar, new byte[] { 1 });
            java.nio.file.Files.write(txt, new byte[] { 1 });
            org.junit.jupiter.api.Assertions.assertTrue(PhpAnalysisWorkerClient.isAcceptableCliArtifact(dir));
            org.junit.jupiter.api.Assertions.assertTrue(PhpAnalysisWorkerClient.isAcceptableCliArtifact(zip));
            org.junit.jupiter.api.Assertions.assertTrue(PhpAnalysisWorkerClient.isAcceptableCliArtifact(phar));
            org.junit.jupiter.api.Assertions.assertFalse(PhpAnalysisWorkerClient.isAcceptableCliArtifact(txt));
            properties.setEnabled(true);
            // 脚本必须真实存在（localAvailable 校验），制品类型校验才能到达
            java.nio.file.Path script = dir.resolve("php-analyze");
            java.nio.file.Files.write(script, new byte[] { 1 });
            properties.setScriptPath(script.toString());
            PhpAnalysisWorkerClient local = new PhpAnalysisWorkerClient(properties, new ObjectMapper(),
                WorkerLogStore.forDirectory(tempDir.resolve("php-worker-logs-test").toString()));
            IllegalArgumentException thrown = assertThrows(IllegalArgumentException.class,
                    () -> local.analyze(txt, "auto", null, null, null));
            org.junit.jupiter.api.Assertions.assertTrue(
                    thrown.getMessage().contains("unpacked project directory")
                            || thrown.getMessage().contains(".zip"));
        } finally {
            java.nio.file.Files.walk(dir)
                    .sorted(java.util.Comparator.reverseOrder())
                    .forEach(path -> {
                        try {
                            java.nio.file.Files.deleteIfExists(path);
                        } catch (java.io.IOException ignored) {
                        }
                    });
        }
    }

    private AnalysisRequest request() {
        return AnalysisRequest.builder()
                .analysisRunId("run-77")
                .taskId(9L)
                .projectId(34L)
                .engine("PHP_SAST")
                .language("php")
                .artifactPath("/data/task-77/source")
                .profile("default")
                .build();
    }
}
