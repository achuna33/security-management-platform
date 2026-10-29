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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * W3/TODO-168 失败分类与断点续跑契约：
 * ① 分类矩阵六类判定与处置映射；
 * ② TIMEOUT_PARTIAL 端到端：超时+半截答案不再被丢弃（OutcomeAdapter 保留答案与解析）；
 * ③ 单轮失败就地恢复：致命错误后追加恢复指令继续轮次（旗标开），再失败按错误终止；关闭零漂移；
 * ④ 续跑种子重建：对话日志实体 → 消息（toolArgs 反序列化、tool 消息不悬空、尾部截断边界安全）。
 */
class FailureClassificationW3Test {

    // ------------------------------------------------------------------
    // ① 分类矩阵
    // ------------------------------------------------------------------

    @Test
    void 分类矩阵_六类判定() {
        assertEquals(AgentFailureClassifier.FailureKind.CONTEXT_OVERFLOW,
                AgentFailureClassifier.classify("CONTEXT_OVERFLOW", null, false, false));
        // Provider 权威超长 wire 码（LLM_CONTEXT_TOO_LONG）同样归入超窗类 → 压缩后重试
        assertEquals(AgentFailureClassifier.FailureKind.CONTEXT_OVERFLOW,
                AgentFailureClassifier.classify("CONTEXT_TOO_LONG", null, false, false));
        assertEquals(AgentFailureClassifier.FailureKind.CONTEXT_OVERFLOW,
                AgentFailureClassifier.classify("context_too_long", null, false, false),
                "wire 码大小写不敏感");
        assertEquals(AgentFailureClassifier.FailureKind.TIMEOUT_PARTIAL,
                AgentFailureClassifier.classify("TIMEOUT_PARTIAL", null, false, false));
        assertEquals(AgentFailureClassifier.FailureKind.TIMEOUT_PARTIAL,
                AgentFailureClassifier.classify(null, null, true, true), "超时且有答案");
        assertEquals(AgentFailureClassifier.FailureKind.PROVIDER_FATAL,
                AgentFailureClassifier.classify("TIMEOUT", null, true, false), "超时无答案可换端点");
        assertEquals(AgentFailureClassifier.FailureKind.CONFIG,
                AgentFailureClassifier.classify("ENGINE_NOT_CONFIGURED", null, false, false));
        assertEquals(AgentFailureClassifier.FailureKind.PROVIDER_TRANSIENT,
                AgentFailureClassifier.classify("RATE_LIMIT", "rate limit exceeded", false, false));
        assertEquals(AgentFailureClassifier.FailureKind.PROVIDER_FATAL,
                AgentFailureClassifier.classify(null, "401 Unauthorized invalid api key", false, false));
        assertEquals(AgentFailureClassifier.FailureKind.UNKNOWN_FATAL,
                AgentFailureClassifier.classify("EMPTY_RESPONSE", null, false, false));
    }

    @Test
    void 处置映射_取消穿透_配置快速失败_瞬态重试_致命换端_部分转复核_超窗压缩() {
        assertEquals(AgentFailureClassifier.Disposition.PROPAGATE,
                AgentFailureClassifier.disposition(AgentFailureClassifier.FailureKind.CANCELLED));
        assertEquals(AgentFailureClassifier.Disposition.FAIL_FAST,
                AgentFailureClassifier.disposition(AgentFailureClassifier.FailureKind.CONFIG));
        assertEquals(AgentFailureClassifier.Disposition.RETRY_SAME_ENDPOINT,
                AgentFailureClassifier.disposition(AgentFailureClassifier.FailureKind.PROVIDER_TRANSIENT));
        assertEquals(AgentFailureClassifier.Disposition.FAILOVER_CANDIDATE,
                AgentFailureClassifier.disposition(AgentFailureClassifier.FailureKind.PROVIDER_FATAL));
        assertEquals(AgentFailureClassifier.Disposition.PARTIAL_TO_REVIEW,
                AgentFailureClassifier.disposition(AgentFailureClassifier.FailureKind.TIMEOUT_PARTIAL));
        assertEquals(AgentFailureClassifier.Disposition.COMPACT_AND_RETRY,
                AgentFailureClassifier.disposition(AgentFailureClassifier.FailureKind.CONTEXT_OVERFLOW));
    }

    // ------------------------------------------------------------------
    // ② TIMEOUT_PARTIAL（OutcomeAdapter）
    // ------------------------------------------------------------------

    @Test
    void TIMEOUT_PARTIAL_超时带半截答案_保留答案与解析() {
        AuditLlmResult result = new AuditLlmResult();
        result.setTimedOut(true);
        result.setFullAnswer("{\"isVulnerable\":\"存在漏洞！\",\"propagationPath\":\"a→b（部分）\"}");
        NativeAgentOutcome outcome = OutcomeAdapter.toOutcome(
                new ArrayList<AuditLlmMessage>(), result, null, 1);
        assertEquals("TIMEOUT_PARTIAL", outcome.getErrorCode());
        assertNotNull(outcome.getFullAnswer(), "半截答案不得再被丢弃");
        assertNotNull(outcome.getParsed());
    }

    @Test
    void TIMEOUT_超时无答案_维持TIMEOUT() {
        AuditLlmResult result = new AuditLlmResult();
        result.setTimedOut(true);
        NativeAgentOutcome outcome = OutcomeAdapter.toOutcome(
                new ArrayList<AuditLlmMessage>(), result, null, 1);
        assertEquals("TIMEOUT", outcome.getErrorCode());
        assertNull(outcome.getFullAnswer());
    }

    // ------------------------------------------------------------------
    // ③ 单轮失败就地恢复
    // ------------------------------------------------------------------

    @Test
    void 就地恢复_开启_仅恢复一次_再失败按错误终止() {
        ToolThenErrorRunner runner = new ToolThenErrorRunner(true);
        AgentGraphRunner graph = new AgentGraphRunner(runner, new AgentToolbox()
                .register(echoTool()))
                .setErrorRecoveryEnabled(true);
        NativeAgentOutcome outcome = graph.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 6), null, null, null);
        assertEquals(3, runner.turns.size(), "轮1工具 → 轮2错误(恢复) → 轮3错误终止");
        assertNotNull(outcome.getError());
        assertFalse(outcome.isTurnBudgetExhausted());
    }

    @Test
    void 就地恢复_关闭_错误即终止_零漂移() {
        ToolThenErrorRunner runner = new ToolThenErrorRunner(true);
        AgentGraphRunner graph = new AgentGraphRunner(runner, new AgentToolbox()
                .register(echoTool()))
                .setErrorRecoveryEnabled(false); // 默认
        NativeAgentOutcome outcome = graph.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 6), null, null, null);
        assertNotNull(outcome.getError(), "关闭时错误即终止");
        assertEquals(2, runner.turns.size());
    }

    @Test
    void 就地恢复_恢复一次后成功_答案透出() {
        ToolThenErrorRunner runner = new ToolThenErrorRunner(false);
        AgentGraphRunner graph = new AgentGraphRunner(runner, new AgentToolbox()
                .register(echoTool()))
                .setErrorRecoveryEnabled(true);
        NativeAgentOutcome outcome = graph.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 6), null, null, null);
        assertNull(outcome.getError(), "恢复后按正常通道收束");
        assertTrue(outcome.getFullAnswer().contains("存在漏洞"));
        assertFalse(outcome.isTurnBudgetExhausted());
    }

    // ------------------------------------------------------------------
    // ④ 种子重建（实体 → 消息）
    // ------------------------------------------------------------------

    @Test
    void 种子重建_toolArgs反序列化_tool消息不悬空() {
        com.codeaudit.code_audit_backend.model.AgentConversationLogEntity assistant =
                new com.codeaudit.code_audit_backend.model.AgentConversationLogEntity();
        assistant.setRole("assistant");
        assistant.setContent("读一下文件");
        assistant.setToolArgs("[{\"id\":\"c1\",\"name\":\"supplement_methods\",\"arguments\":\"{\\\"m\\\":1}\"}]");
        AuditLlmMessage rebuiltAssistant = AgentConversationLogService.toMessage(assistant);
        assertTrue(rebuiltAssistant.hasToolCalls());
        assertEquals("supplement_methods", rebuiltAssistant.getToolCalls().get(0).getName());
        assertEquals("c1", rebuiltAssistant.getToolCalls().get(0).getId());

        com.codeaudit.code_audit_backend.model.AgentConversationLogEntity tool =
                new com.codeaudit.code_audit_backend.model.AgentConversationLogEntity();
        tool.setRole("tool");
        tool.setContent("public void foo() {}");
        tool.setToolCallId("c1");
        tool.setToolName("supplement_methods");
        AuditLlmMessage rebuiltTool = AgentConversationLogService.toMessage(tool);
        assertEquals("c1", rebuiltTool.getToolCallId());
        assertEquals("supplement_methods", rebuiltTool.getName());

        assertNull(AgentConversationLogService.toMessage(null), "空实体安全");
        // 坏 toolArgs 降级为无工具调用 assistant
        com.codeaudit.code_audit_backend.model.AgentConversationLogEntity bad =
                new com.codeaudit.code_audit_backend.model.AgentConversationLogEntity();
        bad.setRole("assistant");
        bad.setContent("text");
        bad.setToolArgs("not-json");
        assertFalse(AgentConversationLogService.toMessage(bad).hasToolCalls());
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    /** 轮 1 工具调用；其后每轮错误（alwaysError=false 时第 3 轮起给终局答案）。 */
    private static final class ToolThenErrorRunner implements PiAgentLoop.TurnRunner {
        final List<Integer> turns = new ArrayList<>();
        final boolean alwaysError;

        ToolThenErrorRunner(boolean alwaysError) {
            this.alwaysError = alwaysError;
        }

        @Override
        public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools) {
            turns.add(1);
            AuditLlmResult result = new AuditLlmResult();
            if (turns.size() == 1) {
                AuditLlmToolCall call = new AuditLlmToolCall();
                call.setId("c1");
                call.setName("noop");
                call.setArguments("{}");
                result.setToolCalls(new ArrayList<>(Arrays.asList(call)));
                result.setFullAnswer("");
            } else if (alwaysError || turns.size() == 2) {
                result.setError(alwaysError ? "HTTP 502" : "HTTP 503 upstream");
            } else {
                result.setFullAnswer("{\"isVulnerable\":\"存在漏洞！\",\"propagationPath\":\"a→b\"}");
            }
            return result;
        }
    }

    private static AgentToolbox.Tool echoTool() {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "noop";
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
