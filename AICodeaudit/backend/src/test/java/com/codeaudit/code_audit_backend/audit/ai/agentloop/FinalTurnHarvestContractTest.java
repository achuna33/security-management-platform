package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import com.alibaba.fastjson2.JSONArray;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-225 末轮收割契约：
 * ① harvest 开：末轮保留工具+注入收束指令；末轮仍调工具 → 追加一次无工具收割调用收束
 * （有界 +1，llmCalls=maxTurns+1，收割成功不置位 BUDGET_TURNS）；
 * ② harvest 开：末轮自然收束 → 无收割调用（llmCalls=maxTurns）；
 * ③ harvest 关：现状不变——末轮强制空 tools 直接收束；
 * ④ 收割调用失败 → 不覆盖既有结果，OutcomeAdapter 通道回看兜底，exhausted 保持 true。
 */
class FinalTurnHarvestContractTest {

    /** 桩配置：tools 非空→工具调用轮；tools 空→收割/收束轮（按开关返回答案或错误）。 */
    private static final class Harness {
        int calls;
        boolean errorOnHarvest;
        /** ≥1 时：第 N 次调用即便有工具也直接给最终答案（末轮自然收束）。 */
        int naturalConvergeAtCall = -1;
        /** 工具调用轮伴随的 assistant 文本（通道 2 回看兜底用）。 */
        String toolTurnText = "";
        String plainAnswer = "{\"is_vulnerable\":\"不是漏洞\",\"status\":\"completed\","
                + "\"need_more_information\":false}";
        final List<String> emittedContents = new ArrayList<String>();

        PiAgentLoop.TurnRunner runner() {
            return new PiAgentLoop.TurnRunner() {
                @Override
                public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools) {
                    calls++;
                    AuditLlmResult result = new AuditLlmResult();
                    boolean toolsOffered = tools != null && !tools.isEmpty();
                    if (!toolsOffered) {
                        if (errorOnHarvest) {
                            result.setError("RATE_LIMIT");
                            return result;
                        }
                        result.setFullAnswer(plainAnswer);
                        return result;
                    }
                    if (naturalConvergeAtCall > 0 && calls == naturalConvergeAtCall) {
                        result.setFullAnswer(plainAnswer);
                        return result;
                    }
                    AuditLlmToolCall call = new AuditLlmToolCall();
                    call.setId("call-" + calls);
                    call.setName("supplement_methods");
                    call.setArguments("{}");
                    result.setToolCalls(new ArrayList<>(Arrays.asList(call)));
                    result.setFullAnswer(toolTurnText);
                    return result;
                }
            };
        }
    }

    private AgentGraphRunner runnerOf(Harness harness) {
        AgentGraphRunner runner = new AgentGraphRunner(harness.runner(), new AgentToolbox()
                .register(echoTool()));
        runner.setMessageListener((turn, message, result) -> {
            if (message.getContent() != null) {
                harness.emittedContents.add(message.getContent());
            }
        });
        return runner;
    }

    @Test
    void harvest开_末轮仍调工具_追加收割调用收束() {
        Harness harness = new Harness();
        AgentGraphRunner runner = runnerOf(harness);
        runner.setFinalTurnHarvest(true);

        NativeAgentOutcome outcome = runner.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 4), null, null, null);

        assertEquals(5, outcome.getLlmCalls(), "4 轮工具轮 + 1 次有界收割调用");
        assertFalse(outcome.isTurnBudgetExhausted(), "收割成功等价末轮无工具收束，不置位 BUDGET_TURNS");
        assertTrue(outcome.getFullAnswer() != null && outcome.getFullAnswer().contains("is_vulnerable"),
                "收割答案成为最终答案");
        assertTrue(harness.emittedContents.contains(AgentGraphRunner.FINAL_TURN_CONVERGENCE_INSTRUCTION),
                "末轮收束指令须入列（对话日志可见）");
    }

    @Test
    void harvest开_末轮自然收束_无收割调用() {
        Harness harness = new Harness();
        harness.naturalConvergeAtCall = 4; // 末轮（工具在场）直接给答案
        AgentGraphRunner runner = runnerOf(harness);
        runner.setFinalTurnHarvest(true);

        NativeAgentOutcome outcome = runner.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 4), null, null, null);

        assertEquals(4, outcome.getLlmCalls(), "自然收束不追加收割调用");
        assertFalse(outcome.isTurnBudgetExhausted());
        assertTrue(outcome.getFullAnswer() != null && outcome.getFullAnswer().contains("is_vulnerable"));
    }

    @Test
    void harvest关_现状不变_末轮空工具直接收束() {
        Harness harness = new Harness();
        AgentGraphRunner runner = runnerOf(harness);
        // 默认 finalTurnHarvest=false

        NativeAgentOutcome outcome = runner.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 4), null, null, null);

        assertEquals(4, outcome.getLlmCalls(), "末轮拔工具 → 桩按空 tools 给答案 → 4 次调用收束");
        assertFalse(outcome.isTurnBudgetExhausted());
        assertFalse(harness.emittedContents.contains(AgentGraphRunner.FINAL_TURN_CONVERGENCE_INSTRUCTION),
                "关闭时不注入收束指令（零漂移）");
    }

    @Test
    void 收割调用失败_回落回看通道_耗尽语义保持() {
        Harness harness = new Harness();
        harness.errorOnHarvest = true;      // 收割调用报错
        harness.toolTurnText = "中间推理文本"; // 工具轮伴随文本（通道 2 兜底素材）
        AgentGraphRunner runner = runnerOf(harness);
        runner.setFinalTurnHarvest(true);

        NativeAgentOutcome outcome = runner.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 4), null, null, null);

        assertEquals(5, outcome.getLlmCalls(), "收割调用已发出（计费如实）但失败");
        assertTrue(outcome.isTurnBudgetExhausted(), "收割失败保持轮预算耗尽语义");
        assertEquals("中间推理文本", outcome.getFullAnswer(), "回落既有 lastResult 文本（不覆盖不丢答案）");
    }

    private static AgentToolbox.Tool echoTool() {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "supplement_methods";
            }

            @Override
            public String description() {
                return "测试工具";
            }

            @Override
            public String execute(java.util.Map<String, Object> args) {
                return "ok";
            }
        };
    }
}
