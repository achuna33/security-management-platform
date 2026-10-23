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
 * W1/TODO-166 场景策略统一契约：
 * ① 三场景（audit/chat/inspection）轮次与输出上限出自同一策略工厂，默认值=旧常量零漂移；
 * ② forInspection 吸收 PiAgentLoop 构造器的 2..64 钳制；
 * ③ 轮预算耗尽标记：跑满轮数未自然收束才置位，emit_answer/无工具轮/错误终止不置位
 * （A2/TODO-160 BUDGET_TURNS 口径 seam）。
 */
class ScenePolicyUnificationW1Test {

    // ------------------------------------------------------------------
    // ① 场景数值搬家零漂移
    // ------------------------------------------------------------------

    @Test
    void 审计场景_默认轮次与输出上限等于旧常量() {
        // 旧语义：max(3, min(maxInnerRounds + 2, 16))，maxInnerRounds=2 → 4
        PiScenePolicy legacy = PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 2);
        assertEquals(4, legacy.getMaxTurns());
        assertEquals(PiScenePolicy.AUDIT_TOOL_OUTPUT_MAX_CHARS, 24000);
        // 全参工厂默认参等价旧两参工厂
        PiScenePolicy withDefaults = PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 2,
                16, 24000);
        assertEquals(legacy.getMaxTurns(), withDefaults.getMaxTurns());
        assertEquals(24000, withDefaults.getMaxToolOutputChars());
        // 上限可配：ceiling=8 时 maxInnerRounds=6 → min(8,8)=8
        assertEquals(8, PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 6, 8, 24000).getMaxTurns());
        // 下限保护：maxInnerRounds=0 → max(3, 2)=3
        assertEquals(3, PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 0, 16, 24000).getMaxTurns());
    }

    @Test
    void chat与report场景_单轮零工具_旧语义不变() {
        assertTrue(PiScenePolicy.forScene(NativeAgentRequest.Scene.CHAT, 3).singleTurn());
        assertTrue(PiScenePolicy.forScene(NativeAgentRequest.Scene.REPORT, 3).singleTurn());
        assertEquals(8000, PiScenePolicy.forChat(8, null).getMaxToolOutputChars());
        assertEquals(16, PiScenePolicy.forChat(99, null).getMaxTurns(), "chat 上限 16 不变");
        assertEquals(2, PiScenePolicy.forChat(1, null).getMaxTurns(), "chat 下限 2 不变");
    }

    @Test
    void 巡检场景_钳制2到64_吸收PiAgentLoop旧构造钳制() {
        assertEquals(48, PiScenePolicy.forInspection(48).getMaxTurns());
        assertEquals(64, PiScenePolicy.forInspection(999).getMaxTurns(), "上限 64 旧钳制");
        assertEquals(2, PiScenePolicy.forInspection(0).getMaxTurns(), "下限 2 旧钳制");
        assertEquals(12000, PiScenePolicy.forInspection(48).getMaxToolOutputChars(),
                "巡检输出上限 = PiAgentLoop 旧常量");
        assertTrue(PiScenePolicy.forInspection(48).toolsEnabled());
    }

    @Test
    void 输出上限effective_零值回落调用方默认() {
        assertEquals(24000, PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 2)
                .effectiveToolOutputChars(24000));
        assertEquals(24000, PiScenePolicy.forChat(8, null, 0)
                .effectiveToolOutputChars(24000), "0=未配置回落默认");
        assertEquals(8000, PiScenePolicy.forChat(8, null, 8000)
                .effectiveToolOutputChars(24000));
    }

    // ------------------------------------------------------------------
    // ③ 轮预算耗尽标记（BUDGET_TURNS seam）
    // ------------------------------------------------------------------

    @Test
    void 轮预算耗尽_跑满轮数未收束_置位() {
        // 每轮都请求工具 → 跑满 4 轮 → turnBudgetExhausted=true
        AgentGraphRunner runner = new AgentGraphRunner(toolLoopRunner(), new AgentToolbox()
                .register(echoTool("supplement_methods")));
        NativeAgentOutcome outcome = runner.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 2), null, null, null);
        assertTrue(outcome.isTurnBudgetExhausted());
        assertEquals(4, outcome.getLlmCalls());
    }

    @Test
    void 轮预算耗尽_无工具轮自然收束_不置位() {
        // 首轮即纯文本回答（无工具调用）→ 自然收束 → 不置位
        AgentGraphRunner runner = new AgentGraphRunner(plainAnswerRunner(), new AgentToolbox());
        NativeAgentOutcome outcome = runner.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 2), null, null, null);
        assertFalse(outcome.isTurnBudgetExhausted());
        assertEquals(1, outcome.getLlmCalls());
    }

    @Test
    void 轮预算耗尽_错误终止_不置位() {
        AgentGraphRunner runner = new AgentGraphRunner(errorRunner(), new AgentToolbox());
        NativeAgentOutcome outcome = runner.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 2), null, null, null);
        assertFalse(outcome.isTurnBudgetExhausted());
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    private static AgentToolbox.Tool echoTool(final String name) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return name;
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

    /** 每轮都返回一个工具调用（永不自然收束）。 */
    private static PiAgentLoop.TurnRunner toolLoopRunner() {
        return new PiAgentLoop.TurnRunner() {
            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools) {
                AuditLlmResult result = new AuditLlmResult();
                AuditLlmToolCall call = new AuditLlmToolCall();
                call.setId("call-1");
                call.setName("supplement_methods");
                call.setArguments("{}");
                result.setToolCalls(new ArrayList<>(Arrays.asList(call)));
                result.setFullAnswer("");
                return result;
            }
        };
    }

    /** 首轮即纯文本回答。 */
    private static PiAgentLoop.TurnRunner plainAnswerRunner() {
        return new PiAgentLoop.TurnRunner() {
            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools) {
                AuditLlmResult result = new AuditLlmResult();
                result.setFullAnswer("{\"isVulnerable\":\"需要人工复核\"}");
                return result;
            }
        };
    }

    /** 首轮即返回错误。 */
    private static PiAgentLoop.TurnRunner errorRunner() {
        return new PiAgentLoop.TurnRunner() {
            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools) {
                AuditLlmResult result = new AuditLlmResult();
                result.setError("RATE_LIMIT");
                return result;
            }
        };
    }
}
