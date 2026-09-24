package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S9/TODO-077 Phase B：场景策略（AUDIT 多轮+工具 / CHAT·REPORT 单轮零工具）、
 * OutcomeAdapter（双通道收束→NativeAgentOutcome 门面）、AgentGraphRunner（公共循环
 * 驱动：工具经 AgentToolbox 分发、emit_answer 显式收束、final-turn 收割）。
 */
class PhaseBContractTest {

    // ------------------------------------------------------------------
    // PiScenePolicy
    // ------------------------------------------------------------------

    @Test
    void 场景策略_AUDIT多轮带工具_CHAT_REPORT单轮零工具() {
        PiScenePolicy audit = PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 3);
        assertTrue(audit.toolsEnabled());
        assertTrue(audit.getMaxTurns() >= 3); // 补码轮 + 首轮 + 收束
        assertEquals(PiScenePolicy.TurnMode.MULTI_TURN_WITH_TOOLS, audit.getTurnMode());

        PiScenePolicy chat = PiScenePolicy.forScene(NativeAgentRequest.Scene.CHAT, 3);
        assertEquals(PiScenePolicy.TurnMode.SINGLE_TURN_NO_TOOLS, chat.getTurnMode());
        assertTrue(chat.singleTurn());
        assertTrue(!chat.toolsEnabled());
        assertEquals(1, chat.getMaxTurns());

        PiScenePolicy report = PiScenePolicy.forScene(NativeAgentRequest.Scene.REPORT, 3);
        assertTrue(report.singleTurn());
    }

    // ------------------------------------------------------------------
    // OutcomeAdapter
    // ------------------------------------------------------------------

    private static AuditLlmResult result(String answer, String thinking, String error, String code) {
        AuditLlmResult r = new AuditLlmResult();
        r.setFullAnswer(answer == null ? "" : answer);
        r.setFullThinking(thinking == null ? "" : thinking);
        r.setError(error);
        r.setErrorCode(code);
        r.setModel("test-model");
        return r;
    }

    @Test
    void OutcomeAdapter_final_turn收割通道() {
        AuditLlmResult last = result("{\"isVulnerable\":\"存在漏洞！\"}", "思考过程", null, null);
        NativeAgentOutcome outcome = OutcomeAdapter.toOutcome(
                new ArrayList<AuditLlmMessage>(), last, null, 2);
        assertEquals("{\"isVulnerable\":\"存在漏洞！\"}", outcome.getFullAnswer());
        assertEquals("思考过程", outcome.getFullThinking());
        assertEquals("test-model", outcome.getModel());
        assertNotNull(outcome.getParsed()); // 审计结论已解析
        assertEquals(2, outcome.getLlmCalls());
        assertNull(outcome.getError());
    }

    @Test
    void OutcomeAdapter_emit_answer双通道_优先于final_turn() {
        AuditLlmResult last = result("中间轮文本", "思考", null, null);
        NativeAgentOutcome outcome = OutcomeAdapter.toOutcome(
                new ArrayList<AuditLlmMessage>(), last, "{\"isVulnerable\":\"不是漏洞！\"}", 3);
        assertEquals("{\"isVulnerable\":\"不是漏洞！\"}", outcome.getFullAnswer());
        assertNotNull(outcome.getParsed());
    }

    @Test
    void OutcomeAdapter_错误与超时通道_空结果() {
        NativeAgentOutcome errored = OutcomeAdapter.toOutcome(
                new ArrayList<AuditLlmMessage>(), result(null, null, "限流", "RATE_LIMIT"), null, 1);
        assertEquals("限流", errored.getError());
        assertEquals("RATE_LIMIT", errored.getErrorCode());

        AuditLlmResult timedOut = result(null, null, null, null);
        timedOut.setTimedOut(true);
        assertEquals("TIMEOUT", OutcomeAdapter.toOutcome(
                new ArrayList<AuditLlmMessage>(), timedOut, null, 1).getErrorCode());

        assertEquals("EMPTY_RESPONSE", OutcomeAdapter.toOutcome(
                new ArrayList<AuditLlmMessage>(), null, null, 0).getErrorCode());
    }

    @Test
    void OutcomeAdapter_末轮纯tool_call回看助手content() {
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.user("审"));
        messages.add(AuditLlmMessage.assistant("{\"isVulnerable\":\"存在漏洞！\"}"));
        messages.add(AuditLlmMessage.assistantTools(null, Arrays.asList(
                new AuditLlmToolCall("t1", "supplement_methods", "{}"))));
        AuditLlmResult last = result(null, "思考", null, null); // content 空
        NativeAgentOutcome outcome = OutcomeAdapter.toOutcome(messages, last, null, 2);
        assertEquals("{\"isVulnerable\":\"存在漏洞！\"}", outcome.getFullAnswer());
    }

    // ------------------------------------------------------------------
    // AgentGraphRunner（公共循环驱动）
    // ------------------------------------------------------------------

    /** 可编排的 TurnRunner：逐脚本返回预置结果。 */
    private static class ScriptedRunner implements PiAgentLoop.TurnRunner {
        final List<AuditLlmResult> script;
        int index;

        ScriptedRunner(AuditLlmResult... results) {
            this.script = new ArrayList<AuditLlmResult>(Arrays.asList(results));
        }

        @Override
        public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools) {
            return index < script.size() ? script.get(index++) : script.get(script.size() - 1);
        }
    }

    private static AgentToolbox toolboxWith(String toolName) {
        return new AgentToolbox().register(new AgentToolbox.Tool() {
            @Override
            public String name() {
                return toolName;
            }

            @Override
            public String description() {
                return "测试工具";
            }

            @Override
            public String execute(Map<String, Object> args) {
                return "TOOL-OK";
            }
        });
    }

    @Test
    void Runner_审计场景_工具调用经Toolbox分发后收束() {
        AuditLlmResult turn1 = result("", "思考", null, null);
        turn1.setToolCalls(Arrays.asList(
                new AuditLlmToolCall("c1", "supplement_methods", "{\"signatures\":[\"a\"]}")));
        AuditLlmResult turn2 = result("{\"isVulnerable\":\"存在漏洞！\"}", "思考2", null, null);

        AgentToolbox toolbox = toolboxWith("supplement_methods");
        AtomicInteger toolCalls = new AtomicInteger();
        AgentGraphRunner runner = new AgentGraphRunner(
                new ScriptedRunner(turn1, turn2), toolbox);

        NativeAgentOutcome outcome = runner.run("系统提示", "审计 prompt",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 3),
                null,
                new AgentGraphRunner.GraphListener() {
                    @Override
                    public void onToolExecuted(int turn, String toolName, long durationMs, boolean success) {
                        toolCalls.incrementAndGet();
                    }
                }, null);

        assertEquals(1, toolCalls.get()); // 工具观测钩子触发
        assertEquals("{\"isVulnerable\":\"存在漏洞！\"}", outcome.getFullAnswer());
        assertEquals(2, outcome.getLlmCalls());
        assertNotNull(outcome.getParsed());
    }

    @Test
    void Runner_emit_answer显式收束_不再追加轮次() {
        AuditLlmResult turn1 = result("", "思考", null, null);
        turn1.setToolCalls(Arrays.asList(
                new AuditLlmToolCall("e1", "emit_answer",
                        "{\"answer\":\"{\\\"isVulnerable\\\":\\\"不是漏洞！\\\"}\"}")));
        // 第二轮不应被消费
        AuditLlmResult unused = result("不应出现", null, null, null);

        AgentGraphRunner runner = new AgentGraphRunner(
                new ScriptedRunner(turn1, unused), toolboxWith("supplement_methods"));

        NativeAgentOutcome outcome = runner.run("sys", "prompt",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 5), null, null, null);

        assertEquals("{\"isVulnerable\":\"不是漏洞！\"}", outcome.getFullAnswer());
        assertEquals(1, outcome.getLlmCalls()); // emit 后直接收束
    }

    @Test
    void Runner_单轮场景零工具_CHAT() {
        AuditLlmResult direct = result("聊天回答", "思考", null, null);
        AgentGraphRunner runner = new AgentGraphRunner(
                new ScriptedRunner(direct), toolboxWith("supplement_methods"));

        NativeAgentOutcome outcome = runner.run("sys", "你好",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.CHAT, 3), null, null, null);

        assertEquals("聊天回答", outcome.getFullAnswer());
        assertEquals(1, outcome.getLlmCalls()); // 单轮（有工具定义也不发——场景策略禁用）
    }

    @Test
    void Runner_错误即断_工具参数坏JSON不炸() {
        AuditLlmResult turn1 = result("", null, null, null);
        turn1.setToolCalls(Arrays.asList(
                new AuditLlmToolCall("c1", "supplement_methods", "not-json")));
        AuditLlmResult errored = result(null, null, "余额不足", "RATE_LIMIT");

        AgentToolbox toolbox = toolboxWith("supplement_methods");
        AgentGraphRunner runner = new AgentGraphRunner(
                new ScriptedRunner(turn1, errored), toolbox);

        NativeAgentOutcome outcome = runner.run("sys", "prompt",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 3), null, null, null);

        assertEquals("余额不足", outcome.getError());
        assertEquals("RATE_LIMIT", outcome.getErrorCode());
        // 坏参数工具已执行（空 Map 传入，工具自行容错）
        assertEquals(2, outcome.getLlmCalls());
    }
}
