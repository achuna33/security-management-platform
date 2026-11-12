package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Agent 循环墙钟护栏（Provider 流挂起防护）：
 * ① 单轮帽——轮运行器对挂起的 completeTurn 强制截断并返回合成超时结果；
 * ② 整 run 预算——AgentGraphRunner 在轮边界按墙钟截停（轮数未满也终止）；
 * ③ 帽禁用（≤0）——直通调用，行为与既有一致。
 */
class AgentWallClockGuardTest {

    // ── ① 单轮帽：阻断挂起调用 ──

    @Test
    void 单轮帽_挂起调用在帽内被截断并返回合成超时() throws Exception {
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        when(invoker.getAgentTurnTimeoutSeconds()).thenReturn(1);
        CountDownLatch released = new CountDownLatch(1);
        when(invoker.completeTurn(any(), any(), any(), anyBoolean(), any(), any(), any()))
                .thenAnswer(inv -> {
                    released.await(30, TimeUnit.SECONDS); // 模拟 Provider 流挂起
                    AuditLlmResult result = new AuditLlmResult();
                    result.setFullAnswer("late");
                    return result;
                });
        SkillEngineStreamingTurnRunner runner = new SkillEngineStreamingTurnRunner(invoker);

        long start = System.currentTimeMillis();
        AuditLlmResult result = runner.complete(
                Arrays.asList(AuditLlmMessage.user("ping")), new JSONArray());
        long elapsed = System.currentTimeMillis() - start;
        released.countDown(); // 释放模拟挂起的帽下线程

        assertTrue(result.isTimedOut(), "帽超时应置 isTimedOut");
        assertEquals("TURN_WALL_CLOCK_TIMEOUT", result.getFinishReason());
        assertNotNull(result.getError());
        assertTrue(elapsed < 10_000, "应在帽附近返回而非等满挂起时长，实际 " + elapsed + "ms");
    }

    @Test
    void 单轮帽_帽禁用时直通零行为变化() {
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        when(invoker.getAgentTurnTimeoutSeconds()).thenReturn(0);
        AuditLlmResult passthrough = new AuditLlmResult();
        passthrough.setFullAnswer("ok");
        when(invoker.completeTurn(any(), any(), any(), anyBoolean(), any(), any(), any()))
                .thenReturn(passthrough);
        SkillEngineStreamingTurnRunner runner = new SkillEngineStreamingTurnRunner(invoker);

        AuditLlmResult result = runner.complete(
                Arrays.asList(AuditLlmMessage.user("ping")), new JSONArray());

        assertEquals("ok", result.getFullAnswer(), "禁用态应直通原结果");
    }

    // ── ② 整 run 预算：轮边界截停 ──

    @Test
    void run预算_轮数未满但墙钟耗尽即截停() {
        AtomicInteger turns = new AtomicInteger();
        PiAgentLoop.TurnRunner turnRunner = (messages, tools) -> {
            turns.incrementAndGet();
            // 每轮返回一个未知工具调用 → 循环继续不自然收束；maxTurns=200（6s 量级），
            // 每轮 sleep 30ms + 预算 150ms → 必然在轮边界被墙钟截停
            AuditLlmResult result = new AuditLlmResult();
            result.setFullAnswer("turn");
            AuditLlmToolCall call = new AuditLlmToolCall();
            call.setId("c" + turns.get());
            call.setName("no_such_tool_" + turns.get());
            result.setToolCalls(new java.util.ArrayList<>(Arrays.asList(call)));
            try {
                Thread.sleep(30);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return result;
        };
        AgentGraphRunner runner = new AgentGraphRunner(turnRunner, new AgentToolbox());
        runner.setRunTimeoutMs(150);

        NativeAgentOutcome outcome = runner.run("system", "user",
                PiScenePolicy.forInspection(200), null, null, null);

        assertTrue(turns.get() < 200, "应被墙钟截停而非跑满轮数，实际轮数 " + turns.get());
        assertEquals(AgentGraphRunner.RUN_WALL_CLOCK_CODE, outcome.getErrorCode());
        assertNotNull(outcome.getError());
        assertTrue(outcome.getError().contains("墙钟"));
    }

    @Test
    void run预算_禁用时按既有轮数语义收束() {
        AtomicInteger turns = new AtomicInteger();
        PiAgentLoop.TurnRunner turnRunner = (messages, tools) -> {
            turns.incrementAndGet();
            AuditLlmResult result = new AuditLlmResult();
            result.setFullAnswer("{\"verdict\":\"不是漏洞\"}");
            return result; // 无工具调用 → 首轮自然收束
        };
        AgentGraphRunner runner = new AgentGraphRunner(turnRunner, new AgentToolbox());
        runner.setRunTimeoutMs(0);

        NativeAgentOutcome outcome = runner.run("system", "user",
                PiScenePolicy.forInspection(8), null, null, null);

        assertEquals(1, turns.get(), "禁用预算不影响既有收束：首轮无工具即收束");
        assertEquals(null, outcome.getError());
    }
}
