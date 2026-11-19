package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * AVUL-SAST-00015174 契约整改回归：PI 路径分发前服务端注入工具上下文
 * （context/parsed 键强制覆盖模型传入同名键）+ 工具输出字符上限。
 */
class AgentGraphRunnerToolContextTest {

    /** 顺序剧本 TurnRunner：第 1 轮调工具，第 2 轮给终局答案。 */
    private static final class ScriptedRunner implements PiAgentLoop.TurnRunner {
        final List<List<AuditLlmMessage>> invocations = new ArrayList<>();
        int calls;

        @Override
        public AuditLlmResult complete(List<AuditLlmMessage> messages, com.alibaba.fastjson2.JSONArray tools) {
            invocations.add(new ArrayList<>(messages));
            AuditLlmResult result = new AuditLlmResult();
            if (++calls == 1) {
                result.setFullAnswer("{\"is_vulnerable\":\"还不确定～\",\"status\":\"processing\","
                        + "\"need_more_information\":true,"
                        + "\"requested_methods\":[\"com.foo.Bar.baz(Ljava/lang/String;)V\"]}");
                result.setToolCalls(Arrays.asList(new AuditLlmToolCall(
                        "call-1", "supplement_methods",
                        "{\"methods\":[\"com.foo.Bar.baz\"],\"context\":\"FORGED_BY_MODEL\"}")));
            } else {
                result.setFullAnswer("{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"success\"}");
            }
            return result;
        }
    }

    @Test
    void deliveryLedgerTracksCappedToolOutputActuallyConsumedByFinalTurn() {
        com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle bundle =
                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.fromSource(
                        "artifact", "Orders.java", "class Orders {}".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        1, 1, Integer.MAX_VALUE, 1000);
        String output = com.alibaba.fastjson2.JSON.toJSONString(bundle);
        AgentToolbox toolbox = new AgentToolbox().register(new AgentToolbox.Tool() {
            public String name() { return "read_source_file"; }
            public String description() { return "read"; }
            public String execute(Map<String, Object> args) { return output; }
        });
        java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        AgentGraphRunner graph = new AgentGraphRunner((messages, tools) -> {
            AuditLlmResult result = new AuditLlmResult();
            if (calls.incrementAndGet() == 1) {
                result.setToolCalls(Arrays.asList(new AuditLlmToolCall("source-call", "read_source_file", "{}")));
            } else {
                result.setFullAnswer("{\"verdict\":\"NEEDS_REVIEW\"}");
            }
            return result;
        }, toolbox);
        graph.run("neutral task", "entry", PiScenePolicy.forInspection(2), null, null, null);
        assertEquals(1, graph.getEvidenceDeliveryLedger().getTrustedReceipts().size());
        assertTrue(graph.getEvidenceDeliveryLedger().getFinalInputReceiptIds().contains(bundle.getDeliveryReceiptId()));
    }

    @Test
    void 分发前注入上下文_服务端键覆盖模型伪造键() {
        ScriptedRunner runner = new ScriptedRunner();
        final Object serverContext = new Object();
        final AtomicReference<Object> contextSeenByTool = new AtomicReference<>();
        final AtomicReference<Object> methodsSeenByTool = new AtomicReference<>();

        AgentToolbox toolbox = new AgentToolbox().register(new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "supplement_methods";
            }

            @Override
            public String description() {
                return "test";
            }

            @Override
            public String execute(Map<String, Object> args) {
                contextSeenByTool.set(args.get("context"));
                methodsSeenByTool.set(args.get("methods"));
                return "## 按需补充代码\ncom.foo.Bar.baz 的实现（回传码）";
            }
        });

        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox);
        graph.setToolContextEnricher((toolName, modelArgs, latestParsed) -> {
            Map<String, Object> enriched = new LinkedHashMap<String, Object>(modelArgs);
            enriched.put("context", serverContext);
            enriched.put("parsed", latestParsed);
            return enriched;
        });

        NativeAgentOutcome outcome = graph.run("system", "user",
                PiScenePolicy.forScene(com.codeaudit.code_audit_backend.audit.ai.nativeagent
                        .NativeAgentRequest.Scene.AUDIT, 2),
                null, null, null);

        assertEquals(2, runner.calls);
        assertTrue(outcome.hasAnswer());
        // 工具拿到的 context 必须是服务端对象，模型伪造的字符串键被覆盖
        assertEquals(serverContext, contextSeenByTool.get());
        // 模型自身参数保留（methods 透传）
        assertEquals(Arrays.asList("com.foo.Bar.baz"), methodsSeenByTool.get());
        // 第 2 轮消息里包含工具回传内容（截断后的 cappedOutput）
        List<AuditLlmMessage> secondTurn = runner.invocations.get(1);
        boolean hasToolContent = false;
        for (AuditLlmMessage message : secondTurn) {
            if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())
                    && message.getContent() != null
                    && message.getContent().contains("com.foo.Bar.baz 的实现")) {
                hasToolContent = true;
            }
        }
        assertTrue(hasToolContent, "第 2 轮应携带工具回传内容");
    }

    @Test
    void latestParsed_从本轮assistant正文解析并保留() {
        AiAuditAnswerParser.ParsedAiAnswer none = null;
        AiAuditAnswerParser.ParsedAiAnswer refreshed = AgentGraphRunner.refreshLatestParsed(none,
                "{\"requested_methods\":[\"a.B.c\"],\"need_more_information\":true}");
        assertNotNull(refreshed);
        assertEquals(Arrays.asList("a.B.c"), refreshed.requestedMethods);

        // 无方法点名的正文不覆盖已有值
        AiAuditAnswerParser.ParsedAiAnswer kept = AgentGraphRunner.refreshLatestParsed(refreshed, "纯叙述");
        assertEquals(refreshed, kept);
        assertEquals(refreshed, AgentGraphRunner.refreshLatestParsed(refreshed, null));
    }

    @Test
    void 工具输出超过上限_截断并尾注() {
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 300; i++) {
            big.append("0123456789");
        }
        String capped = AgentToolbox.capOutput(big.toString(), 1000);
        assertTrue(capped.length() <= 1000 + 200); // 尾注允许少量超出语义上限
        assertTrue(capped.contains("字符上限"));
        assertEquals(big.toString(), AgentToolbox.capOutput(big.toString(), 0));
    }
}
