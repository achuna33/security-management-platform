package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * S9/TODO-077 Phase A：SkillEngineStreamingTurnRunner——complete 与 completeStream
 * 对 SkillEngineInvoker.completeTurn（模型域偏好重载）的直通（listener null / 非 null），
 * 以及公共 PiAgentLoop 的 TurnRunner SPI 兼容性（上移后 AI_MEM 调用方同构）。
 * TODO-116：chat 模型域偏好（chatModelScope + 快照三元组）透传断言。
 */
class SkillEngineStreamingTurnRunnerTest {

    @Test
    void 非流式_complete直通_invoker收到null监听器() {
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        AuditLlmResult expected = new AuditLlmResult();
        when(invoker.completeTurn(any(), any(), isNull(), anyBoolean(), isNull(), isNull(), isNull()))
                .thenReturn(expected);
        SkillEngineStreamingTurnRunner runner = new SkillEngineStreamingTurnRunner(invoker);

        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        JSONArray tools = new JSONArray();
        AuditLlmResult result = runner.complete(messages, tools);

        assertSame(expected, result);
        verify(invoker).completeTurn(eq(messages), eq(tools), isNull(),
                eq(false), isNull(), isNull(), isNull());
    }

    @Test
    void 流式_completeStream直通监听器() {
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        AuditLlmResult expected = new AuditLlmResult();
        SkillEngineInvoker.StreamDeltaListener listener =
                new SkillEngineInvoker.StreamDeltaListener() {
                    @Override
                    public void onThinkingDelta(String delta) { }

                    @Override
                    public void onAnswerDelta(String delta) { }
                };
        when(invoker.completeTurn(any(), any(), eq(listener), anyBoolean(), isNull(), isNull(), isNull()))
                .thenReturn(expected);
        SkillEngineStreamingTurnRunner runner = new SkillEngineStreamingTurnRunner(invoker);

        AuditLlmResult result = runner.completeStream(
                new ArrayList<AuditLlmMessage>(), new JSONArray(), listener);

        assertSame(expected, result);
        verify(invoker).completeTurn(any(), any(), eq(listener), eq(false), isNull(), isNull(), isNull());
    }

    @Test
    void chat构造_模型域偏好透传() {
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        AuditLlmResult expected = new AuditLlmResult();
        when(invoker.completeTurn(any(), any(), any(), anyBoolean(), any(), any(), any()))
                .thenReturn(expected);
        SkillEngineStreamingTurnRunner runner = new SkillEngineStreamingTurnRunner(
                invoker, true, "glm-4.7", "zhipu", "binding-x");

        AuditLlmResult result = runner.completeStream(
                new ArrayList<AuditLlmMessage>(), new JSONArray(), null);
        assertSame(expected, result);

        ArgumentCaptor<Boolean> scope = ArgumentCaptor.forClass(Boolean.class);
        verify(invoker).completeTurn(any(), any(), isNull(), scope.capture(),
                eq("glm-4.7"), eq("zhipu"), eq("binding-x"));
        assertTrue(scope.getValue());
    }

    @Test
    void TurnRunner_SPI兼容_公共循环用流式runner驱动() {
        // 上移后的公共 PiAgentLoop 以 StreamingTurnRunner 作为普通 TurnRunner 驱动
        // （S9 Phase B：审计内循环以同构 runner 换入，AI_MEM 不感知差异）
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        PiAgentLoop.TurnRunner runner = new SkillEngineStreamingTurnRunner(invoker);
        AuditLlmResult expected = new AuditLlmResult();
        when(invoker.completeTurn(any(), any(), any(), anyBoolean(), any(), any(), any()))
                .thenReturn(expected);
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.system("test"));
        AuditLlmResult result = runner.complete(messages, new JSONArray());
        assertSame(expected, result);
        assertNull(result.getError()); // 无错误路径：结果原样直通
        assertEquals("system", messages.get(0).getRole());
        // 审计路径构造：chatModelScope 恒 false（AUDIT_LLM 共享解析行为不变）
        verify(invoker).completeTurn(any(), any(), isNull(), eq(false), isNull(), isNull(), isNull());
    }
}
