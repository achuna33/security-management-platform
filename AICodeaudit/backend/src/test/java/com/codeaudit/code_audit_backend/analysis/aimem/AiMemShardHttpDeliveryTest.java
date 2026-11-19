package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventService;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisRunService;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditChatHistoryReplayer;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineConfigService;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AiMemShardHttpDeliveryTest {
    @TempDir Path artifact;
    private HttpServer server;
    private final List<JSONObject> requests = new CopyOnWriteArrayList<JSONObject>();
    private AiMemLlmAuditor auditor;
    private AuditChatHistoryReplayer history;
    private SharedModelConfigResolver resolver;
    private AiMemEngineProperties properties;
    private AnalysisRunService runs;
    private final List<Map<String, Object>> checkpoints = new ArrayList<Map<String, Object>>();
    private final AnalysisRequest request = AnalysisRequest.builder().analysisRunId("shard-http").build();
    private volatile String answer;

    @BeforeEach
    void setup() throws Exception {
        Map<String, Object> summary = AuditSummaryValidator.partialFallback("scripted policy unknown");
        summary.put("evidenceDelivery", JSON.parseObject("{\"snapshotBound\":true,\"finalInputReceiptIds\":[\"forged\"]}"));
        summary.put(AiMemShardDelivery.KEY, JSON.parseObject("{\"version\":\"forged\",\"records\":[\"forged\"]}"));
        answer = "{\"findings\":[],\"auditSummary\":" + JSON.toJSONString(summary) + "}";
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try {
                ByteArrayOutputStream content = new ByteArrayOutputStream();
                try (InputStream input = exchange.getRequestBody()) {
                    byte[] buffer = new byte[1024];
                    int count;
                    while ((count = input.read(buffer)) >= 0) content.write(buffer, 0, count);
                }
                requests.add(JSON.parseObject(new String(content.toByteArray(), StandardCharsets.UTF_8)));
                JSONObject response = new JSONObject();
                response.put("choices", Collections.singletonList(JSON.parseObject("{\"message\":{\"content\":"
                        + JSON.toJSONString(answer) + "},\"finish_reason\":\"stop\"}")));
                byte[] bytes = JSON.toJSONBytes(response);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
            } finally { exchange.close(); }
        });
        server.start();
        SharedModelConfig resolved = new SharedModelConfig();
        resolved.setOk(true);
        resolved.setProtocol(LlmProtocol.OPENAI_COMPATIBLE);
        resolved.setEndpoint("http://127.0.0.1:" + server.getAddress().getPort());
        resolved.setModel("local-scripted"); resolved.setApiKey("local-test-key");
        resolver = mock(SharedModelConfigResolver.class);
        when(resolver.resolve(null, null, null)).thenReturn(resolved);
        SkillEngineConfigService configs = mock(SkillEngineConfigService.class);
        when(configs.get()).thenReturn(new SkillEngineConfig());
        history = mock(AuditChatHistoryReplayer.class);
        when(history.buildMessages(isNull(), anyString())).thenAnswer(call -> Collections.singletonList(
                AuditLlmMessage.user(call.getArgument(1))));
        SkillEngineInvoker invoker = new SkillEngineInvoker(configs, history, resolver);
        ReflectionTestUtils.setField(invoker, "timeoutSeconds", 5);
        properties = mock(AiMemEngineProperties.class);
        when(properties.getMaxFiles()).thenReturn(1);
        when(properties.getMaxFileChars()).thenReturn(2000);
        when(properties.getMaxFindings()).thenReturn(10);
        when(properties.getOneShotMaxShards()).thenReturn(2);
        AiMemPlaybookResources playbooks = mock(AiMemPlaybookResources.class);
        when(playbooks.loadPlaybookExcerpt()).thenReturn("Neutral scripted audit task");
        auditor = new AiMemLlmAuditor(properties, playbooks, invoker, null, mock(AgentExecutionEventService.class));
        runs = mock(AnalysisRunService.class);
        when(runs.find("shard-http")).thenReturn(Optional.empty());
        doAnswer(call -> {
            checkpoints.add(JSON.parseObject(JSON.toJSONString(call.getArgument(1))));
            return null;
        }).when(runs).saveAuditProgress(eq("shard-http"), anyMap());
        ReflectionTestUtils.setField(auditor, "analysisRunService", runs);
    }

    @AfterEach
    void teardown() { server.stop(0); }

    @Test
    void separateHttpInputsHaveSeparateReceiptsAndNoGlobalUnion() throws Exception {
        write("A.py", "read_one(用户, '😀')\r\n");
        write("B.py", "read_two()\n");
        AiMemAuditOutcome outcome = run();
        JSONObject summary = json(outcome.getAuditSummary());
        assertEquals("PARTIAL", summary.getString("status"));
        assertEquals(2, requests.size());
        assertTrue(summary.getJSONObject("evidenceDelivery").getJSONArray("finalInputReceiptIds").isEmpty());
        JSONArray records = records(summary);
        assertEquals(2, records.size());
        for (int index = 0; index < records.size(); index++) {
            EvidenceDeliveryReport report = report(records, index);
            assertEquals(1, report.getFinalInputReceiptIds().size());
            assertFalse(report.isSnapshotBound());
            String expected = index == 0 ? "A.py" : "B.py";
            assertEquals(expected, report.getReceipts().values().iterator().next().getFile());
            assertNull(report.getReceipts().values().iterator().next().getContent());
            String prompt = requests.get(index).getJSONArray("messages").getJSONObject(0).getString("content");
            assertTrue(prompt.contains(Files.readAllLines(artifact.resolve(expected)).get(0)));
            assertEquals(com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.sha256(
                    prompt.getBytes(StandardCharsets.UTF_8)), records.getJSONObject(index).getString("requestedPromptSha256"));
        }
        assertFalse(JSON.toJSONString(summary.get(AiMemShardDelivery.KEY)).contains("forged"));
        assertEquals(2, json(checkpoints.get(checkpoints.size() - 1)).getJSONObject("shardProgress")
                .getJSONObject("summary").getJSONObject(AiMemShardDelivery.KEY).getJSONArray("records").size());
        evidence("separate-shards", summary);
    }

    @Test
    void replayCompactionRemovesDeliveryEvenThoughInventoryContainsSource() throws Exception {
        write("A.py", "read_one()\n");
        when(history.buildMessages(isNull(), anyString())).thenReturn(Collections.singletonList(AuditLlmMessage.user("compacted")));
        JSONArray records = records(json(run().getAuditSummary()));
        assertEquals(1, report(records, 0).getReceipts().size());
        assertTrue(report(records, 0).getFinalInputReceiptIds().isEmpty());
        assertEquals("compacted", requests.get(0).getJSONArray("messages").getJSONObject(0).getString("content"));
        evidence("compacted-input", records);
    }

    @Test
    void secondShardConfigFailureCannotInheritFirstShardDelivery() throws Exception {
        write("A.py", "read_one()\n"); write("B.py", "read_two()\n");
        SharedModelConfig first = resolver.resolve(null, null, null);
        when(resolver.resolve(null, null, null)).thenReturn(first, SharedModelConfig.fail("CONFIG", "unavailable"));
        JSONArray records = records(json(run().getAuditSummary()));
        assertEquals(1, requests.size());
        assertEquals(1, report(records, 0).getFinalInputReceiptIds().size());
        assertTrue(report(records, 1).getFinalInputReceiptIds().isEmpty());
        evidence("second-config-failure", records);
    }

    @Test
    void restartedShardCannotRestoreModelOrCheckpointDeliveryClaims() throws Exception {
        write("A.py", "read_one()\n"); write("B.py", "read_two()\n");
        Map<String, Object> progress = new java.util.LinkedHashMap<String, Object>();
        progress.put("mode", "ONE_SHOT"); progress.put("completed", 1); progress.put("nextOffset", 1);
        progress.put("inventoryFingerprint", AiMemSourceInventory.readShardPage(artifact, 1, 2000, 2, 0).getInventoryFingerprint());
        progress.put("summary", JSON.parseObject(answer).getJSONObject("auditSummary"));
        AnalysisRun stored = new AnalysisRun(); stored.setStatus(AnalysisRun.RunStatus.RUNNING);
        stored.setAuditSummaryJson(JSON.toJSONString(Collections.singletonMap("shardProgress", progress)));
        when(runs.find("shard-http")).thenReturn(Optional.of(stored));
        JSONObject summary = json(run().getAuditSummary());
        JSONObject delivery = summary.getJSONObject(AiMemShardDelivery.KEY);
        assertEquals(1, requests.size());
        assertEquals(1, delivery.getIntValue("restoredShardsWithoutReplayedDelivery"));
        assertEquals(1, records(summary).size());
        assertEquals("B.py", report(records(summary), 0).getReceipts().values().iterator().next().getFile());
        assertFalse(delivery.toJSONString().contains("forged"));
        evidence("restored-shard", summary);
    }

    @Test
    void sourceCharacterWindowIsDeliveredButNeverPromotedToCompleteFile() throws Exception {
        when(properties.getMaxFileChars()).thenReturn(5);
        write("A.py", "abcd😀efgh\n");
        JSONArray records = records(json(run().getAuditSummary()));
        EvidenceDeliveryReport report = report(records, 0);
        assertEquals(1, report.getFinalInputReceiptIds().size());
        assertEquals("WINDOW", report.getReceipts().values().iterator().next().getExtent());
        assertTrue(requests.get(0).toJSONString().contains("truncated"));
        evidence("character-window", records);
    }

    @Test
    void invalidUtf8AndByteTruncationAreUnverifiedNotReceiptCandidates() throws Exception {
        when(properties.getMaxFileChars()).thenReturn(30);
        Files.write(artifact.resolve("A.py"), new byte[]{'a', (byte) 0xc3, (byte) 0x28});
        byte[] large = new byte[2000]; java.util.Arrays.fill(large, (byte) 'a');
        Files.write(artifact.resolve("B.py"), large);
        JSONArray records = records(json(run().getAuditSummary()));
        for (int index = 0; index < 2; index++) {
            assertEquals(1, records.getJSONObject(index).getIntValue("unverifiedSourceSnippets"));
            assertTrue(report(records, index).getReceipts().isEmpty());
            assertTrue(report(records, index).getFinalInputReceiptIds().isEmpty());
        }
        evidence("unverified-inputs", records);
    }

    @Test
    void firstShardParseFailurePersistsActualDispatchWithoutClaimingCompletion() throws Exception {
        write("A.py", "read_one()\n"); answer = "not a findings response";
        assertThrows(java.io.IOException.class, this::run);
        JSONObject progress = json(checkpoints.get(checkpoints.size() - 1)).getJSONObject("shardProgress");
        assertEquals("FAILED", progress.getString("status"));
        assertEquals(0, progress.getIntValue("completed"));
        assertEquals(1, report(records(progress.getJSONObject("summary")), 0).getFinalInputReceiptIds().size());
        evidence("parse-failure", progress);
    }

    @Test
    void metadataWithoutOriginalBodyCannotProveDelivery() throws Exception {
        write("A.py", "read_one()\n");
        when(history.buildMessages(isNull(), anyString())).thenAnswer(call -> {
            String prompt = call.getArgument(1);
            return Collections.singletonList(AuditLlmMessage.user(prompt.replace("read_one()\n", "[source removed]")));
        });
        JSONArray records = records(json(run().getAuditSummary()));
        assertEquals(1, report(records, 0).getReceipts().size());
        assertTrue(report(records, 0).getFinalInputReceiptIds().isEmpty());
        assertTrue(requests.get(0).toJSONString().contains("deliveryReceiptId"));
        evidence("metadata-only", records);
    }

    private void evidence(String scenario, Object result) throws Exception {
        String directory = System.getProperty("authz.shard.delivery.evidenceDir");
        if (directory == null) return;
        Path destination = java.nio.file.Paths.get(directory);
        Files.createDirectories(destination);
        JSONObject record = new JSONObject();
        record.put("scenario", scenario); record.put("result", result);
        record.put("httpRequests", requests); record.put("checkpoints", checkpoints);
        Files.write(destination.resolve(scenario + ".json"), JSON.toJSONBytes(record),
                java.nio.file.StandardOpenOption.CREATE_NEW);
    }

    private AiMemAuditOutcome run() throws Exception { return auditor.run(request, artifact, new AiMemRunContext(0, 0)); }
    private void write(String file, String content) throws Exception { Files.write(artifact.resolve(file), content.getBytes(StandardCharsets.UTF_8)); }
    private JSONObject json(Object value) { return JSON.parseObject(JSON.toJSONString(value)); }
    private JSONArray records(JSONObject summary) { return summary.getJSONObject(AiMemShardDelivery.KEY).getJSONArray("records"); }
    private EvidenceDeliveryReport report(JSONArray records, int index) {
        return records.getJSONObject(index).getJSONObject("dispatchEvidence").toJavaObject(EvidenceDeliveryReport.class);
    }
}
