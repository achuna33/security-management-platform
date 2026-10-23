package com.codeaudit.code_audit_backend.audit.ai.engine.replay;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-162/A4 · PR-D：record/replay 夹具契约（INV-A3）。
 * ① record→replay 两次结果字节级一致且等于原响应（离线可复现）；
 * ② replay 未命中显式失败（禁止静默穿透 live）；
 * ③ 模型漂移即失败（防换模型跑旧夹具）；
 * ④ 系统属性缺失时纯透传（生产零影响）；
 * ⑤ API Key 永不进入夹具文件。
 */
class BenchmarkReplayClientTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @AfterEach
    void tearDown() {
        System.clearProperty("benchmark.replay.mode");
        System.clearProperty("benchmark.replay.dir");
    }

    private static AuditLlmRequest request(String model, String content) {
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.system("sys"));
        messages.add(AuditLlmMessage.user(content));
        return AuditLlmRequest.builder()
                .messages(messages)
                .model(model)
                .endpoint("https://provider.example/api")
                .apiKey("sk-SECRET-KEY")
                .timeoutSeconds(60)
                .build();
    }

    /** 桩：固定响应（含工具调用与 token 计数，覆盖序列化面）。 */
    private static AuditLlmClient cannedClient() {
        return new AuditLlmClient() {
            @Override
            public LlmProtocol protocol() {
                return LlmProtocol.OPENAI_COMPATIBLE;
            }

            @Override
            public AuditLlmResult sendBlocking(AuditLlmRequest request,
                                               com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback callback) {
                AuditLlmResult result = new AuditLlmResult();
                result.setFullAnswer("{\"isVulnerable\":\"存在漏洞！\"}");
                result.setFullThinking("thinking…");
                result.setModel(request.getModel());
                result.setPromptTokens(1200L);
                result.setCompletionTokens(300L);
                result.setFinishReason("tool_calls");
                AuditLlmToolCall call = new AuditLlmToolCall();
                call.setId("c1");
                call.setName("supplement_methods");
                call.setArguments("{\"m\":\"Foo.bar\"}");
                result.setToolCalls(new ArrayList<>(Arrays.asList(call)));
                return result;
            }
        };
    }

    @Test
    void record后replay两次_字节级一致_等于原响应() throws Exception {
        File dir = Files.createTempDirectory("bm-replay-record").toFile();
        // ① 录制
        System.setProperty("benchmark.replay.mode", "record");
        System.setProperty("benchmark.replay.dir", dir.getAbsolutePath());
        AuditLlmRequest request = request("glm-4.7", "审计这个漏洞");
        AuditLlmResult original = BenchmarkReplayClient.wrapIfEnabled(cannedClient())
                .sendBlocking(request, null);
        assertNotNull(original);
        File[] fixtures = dir.listFiles();
        assertEquals(1, fixtures != null ? fixtures.length : 0, "应产出一个夹具文件");

        // ② 回放两次：结果字节级一致且等于原响应
        System.setProperty("benchmark.replay.mode", "replay");
        AuditLlmClient replayer = BenchmarkReplayClient.wrapIfEnabled(cannedClient());
        AuditLlmResult first = replayer.sendBlocking(request, null);
        AuditLlmResult second = replayer.sendBlocking(request, null);
        String firstJson = mapper.writeValueAsString(first);
        String secondJson = mapper.writeValueAsString(second);
        assertEquals(firstJson, secondJson, "同输入两次 replay 必须字节级一致（INV-A3）");
        assertEquals(mapper.writeValueAsString(original), firstJson, "replay 结果必须等于录制时原响应");
        assertEquals(1200L, first.getPromptTokens().longValue());
        assertEquals("supplement_methods", first.getToolCalls().get(0).getName());

        // ③ 夹具元数据：model id + snapshot id 存在
        String fixtureText = new String(Files.readAllBytes(fixtures[0].toPath()), "UTF-8");
        assertTrue(fixtureText.contains("\"modelId\" : \"glm-4.7\"")
                        || fixtureText.contains("\"modelId\":\"glm-4.7\""),
                "夹具必须含 modelId");
        assertTrue(fixtureText.contains("snapshotId"));
    }

    @Test
    void replay未命中_显式失败_不静默穿透() throws Exception {
        File dir = Files.createTempDirectory("bm-replay-miss").toFile();
        System.setProperty("benchmark.replay.mode", "replay");
        System.setProperty("benchmark.replay.dir", dir.getAbsolutePath());
        AuditLlmClient replayer = BenchmarkReplayClient.wrapIfEnabled(cannedClient());
        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> replayer.sendBlocking(request("glm-4.7", "从未录制的请求"), null));
        assertTrue(error.getMessage().contains("夹具未命中"), error.getMessage());
    }

    @Test
    void 模型漂移_replay失败() throws Exception {
        File dir = Files.createTempDirectory("bm-replay-drift").toFile();
        System.setProperty("benchmark.replay.mode", "record");
        System.setProperty("benchmark.replay.dir", dir.getAbsolutePath());
        BenchmarkReplayClient.wrapIfEnabled(cannedClient())
                .sendBlocking(request("glm-4.7", "同内容"), null);
        System.setProperty("benchmark.replay.mode", "replay");
        AuditLlmClient replayer = BenchmarkReplayClient.wrapIfEnabled(cannedClient());
        // 同内容不同模型：requestHash 因 model 参与哈希而不同 → 未命中（同样显式失败）
        assertThrows(IllegalStateException.class,
                () -> replayer.sendBlocking(request("qwen-max", "同内容"), null));
    }

    @Test
    void 属性缺失_纯透传_生产零影响() {
        AuditLlmClient raw = cannedClient();
        AuditLlmClient wrapped = BenchmarkReplayClient.wrapIfEnabled(raw);
        assertEquals(raw, wrapped, "未设属性时必须原样返回（不包装）");
        AuditLlmResult result = wrapped.sendBlocking(request("m", "c"), null);
        assertEquals("m", result.getModel());
        assertEquals(1200L, result.getPromptTokens().longValue(), "透传行为不变");
    }

    @Test
    void apiKey永不进入夹具() throws Exception {
        File dir = Files.createTempDirectory("bm-replay-secret").toFile();
        System.setProperty("benchmark.replay.mode", "record");
        System.setProperty("benchmark.replay.dir", dir.getAbsolutePath());
        BenchmarkReplayClient.wrapIfEnabled(cannedClient())
                .sendBlocking(request("glm-4.7", "secret check"), null);
        File[] fixtures = dir.listFiles();
        assertNotNull(fixtures);
        for (File f : fixtures) {
            String text = new String(Files.readAllBytes(f.toPath()), "UTF-8");
            assertTrue(!text.contains("sk-SECRET-KEY"), "API Key 不得进入夹具: " + f.getName());
        }
    }

    @Test
    void requestHash_稳定性与区分度() {
        AuditLlmRequest a = request("m", "same");
        AuditLlmRequest b = request("m", "same");
        AuditLlmRequest c = request("m", "different");
        assertEquals(BenchmarkReplayClient.requestHash(a), BenchmarkReplayClient.requestHash(b), "同请求哈希稳定");
        assertNotEquals(BenchmarkReplayClient.requestHash(a), BenchmarkReplayClient.requestHash(c), "不同请求哈希不同");
        assertNotNull(BenchmarkReplayClient.snapshotId(a));
    }
}
