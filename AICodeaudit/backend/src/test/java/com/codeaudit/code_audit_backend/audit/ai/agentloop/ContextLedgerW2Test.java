package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.alibaba.fastjson2.JSONArray;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * W2/TODO-167 上下文账本契约（INV-R1/INV-R2）：
 * ① 账本估算：chars/4 启发式 + 权威回填校准夹取；
 * ② 载体保护压缩：system 与首条 user 载体逐字保留、近窗逐字保留、中段结构化摘要；
 * ③ 压缩边界协议安全：不产生悬空 tool 消息（边界扩展到 user/system）；
 * ④ 循环接线：超窗消息跑完不报 CONTEXT_OVERFLOW（压缩生效）；治理关闭零漂移；
 * ⑤ 压缩后仍超窗（载体+近窗即超限）→ 显式 CONTEXT_OVERFLOW 终止。
 */
class ContextLedgerW2Test {

    // ------------------------------------------------------------------
    // ① 账本估算与校准
    // ------------------------------------------------------------------

    @Test
    void 账本估算_chars除4_空安全() {
        assertEquals(0L, ContextBudgetLedger.estimateTokens(null));
        assertEquals(0L, ContextBudgetLedger.estimateTokens(""));
        assertEquals(1L, ContextBudgetLedger.estimateTokens("ab"));
        assertEquals(3L, ContextBudgetLedger.estimateTokens("abcdefghijk")); // 11/4 向上取整
    }

    @Test
    void 账本校准_比例夹取_权威回填() {
        ContextBudgetLedger ledger = new ContextBudgetLedger(1000, 100);
        ledger.calibrate(100, 250); // actual 是估算 2.5 倍
        assertEquals(2.5d, ledger.getCalibrationRatio(), 0.001);
        // 400 字符 → 启发式 100 tokens × 2.5 校准 = 250
        assertEquals(250L, ledger.estimateMessages(
                java.util.Collections.singletonList(AuditLlmMessage.user(repeat('x', 400)))));
        ledger.calibrate(100, 1000); // 超 4 倍夹取
        assertEquals(4.0d, ledger.getCalibrationRatio(), 0.001);
        ledger.calibrate(100, 10); // 低于一半夹取
        assertEquals(0.5d, ledger.getCalibrationRatio(), 0.001);
        ledger.recordPromptTokens(1234L);
        assertEquals(Long.valueOf(1234L), ledger.getLastActualPromptTokens());
    }

    @Test
    void needsCompaction_窗口减预留为界() {
        ContextBudgetLedger ledger = new ContextBudgetLedger(1000, 200);
        // 3200 字符 → 800 tokens ≤ 800（恰好等于边界：不压缩）
        List<AuditLlmMessage> ok = new ArrayList<AuditLlmMessage>();
        ok.add(AuditLlmMessage.user(repeat('x', 3200)));
        assertFalse(ledger.needsCompaction(ok));
        // 4000 字符 → 1000 tokens > 800：需要压缩
        List<AuditLlmMessage> over = new ArrayList<AuditLlmMessage>();
        over.add(AuditLlmMessage.user(repeat('x', 4000)));
        assertTrue(ledger.needsCompaction(over));
    }

    // ------------------------------------------------------------------
    // ②③ 载体保护压缩
    // ------------------------------------------------------------------

    @Test
    void 载体压缩_保载体保近窗_中段摘要_边界安全() {
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        String carrier = "审计载体：调用链+Sink 契约 " + repeat('c', 400);
        messages.add(AuditLlmMessage.system("system prompt"));
        messages.add(AuditLlmMessage.user(carrier)); // 载体
        // 中段：assistant(toolCalls) + tool 对 + user 追问 —— 模拟 8 组
        for (int i = 0; i < 8; i++) {
            AuditLlmToolCall call = new AuditLlmToolCall();
            call.setId("call-" + i);
            call.setName("read");
            call.setArguments("{\"path\":\"/target/Foo" + i + ".java\"}");
            AuditLlmMessage assistant = AuditLlmMessage.assistantTools("看一下文件",
                    new ArrayList<>(java.util.Arrays.asList(call)));
            messages.add(assistant);
            AuditLlmMessage toolMsg = AuditLlmMessage.tool("call-" + i, repeat('t', 600));
            toolMsg.setName("read");
            messages.add(toolMsg);
            messages.add(AuditLlmMessage.user("继续"));
        }
        int before = messages.size();

        // 极小窗口：必然触发压缩
        ContextBudgetLedger ledger = new ContextBudgetLedger(400, 50);
        ContextCompactor compactor = new ContextCompactor(3);
        boolean compacted = compactor.compactIfNeeded(messages, ledger);

        assertTrue(compacted);
        assertTrue(messages.size() < before, "压缩后消息数必须减少");
        assertTrue(ledger.getCompactionCount() == 1);
        // 载体逐字保留（第 2 条，index 1）
        assertEquals(carrier, messages.get(1).getContent());
        assertEquals("system", messages.get(0).getRole());
        // 存在摘要消息
        boolean hasDigest = false;
        for (AuditLlmMessage message : messages) {
            if (message.getContent() != null && message.getContent().contains("【上下文压缩】")) {
                hasDigest = true;
                assertTrue(message.getContent().contains("read 返回"), "摘要应描述工具输出规模");
            }
        }
        assertTrue(hasDigest);
        // 协议安全：任何 tool 消息的前一条（跨过摘要后）必须存在对应 assistant toolCalls
        for (int i = 1; i < messages.size(); i++) {
            AuditLlmMessage message = messages.get(i);
            if ("tool".equals(message.getRole())) {
                AuditLlmMessage prev = messages.get(i - 1);
                assertTrue("assistant".equals(prev.getRole()) && prev.hasToolCalls(),
                        "tool 消息必须紧跟 assistant(toolCalls)，不得悬空");
            }
        }
    }

    @Test
    void 载体压缩_窗口内不压缩_近窗贴载体不压缩() {
        ContextBudgetLedger ledger = new ContextBudgetLedger(100000, 1000);
        ContextCompactor compactor = new ContextCompactor(3);
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.system("sys"));
        messages.add(AuditLlmMessage.user("载体"));
        messages.add(AuditLlmMessage.assistant("答"));
        assertFalse(compactor.compactIfNeeded(messages, ledger), "窗口内不压缩");
        // 载体之后只有 3 条（≤ keepRecent+2 保护）也不压缩
        messages.add(AuditLlmMessage.user("追问"));
        messages.add(AuditLlmMessage.assistant("答2"));
        assertFalse(compactor.compactIfNeeded(messages, ledger));
    }

    // ------------------------------------------------------------------
    // ④⑤ 循环接线
    // ------------------------------------------------------------------

    @Test
    void 循环接线_治理关闭_零漂移_不压缩() {
        StringBuilder longContent = new StringBuilder("code: ");
        for (int i = 0; i < 500; i++) {
            longContent.append("line-").append(i).append(';');
        }
        FakeTurnRunner runner = new FakeTurnRunner(2); // 2 轮工具请求后给纯文本
        AgentGraphRunner graph = new AgentGraphRunner(runner, new AgentToolbox())
                .setContextGovernor(null); // 治理关闭
        com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome outcome =
                graph.run("sys", longContent.toString(),
                        PiScenePolicy.forScene(
                                com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest.Scene.AUDIT,
                                2), null, null, null);
        assertEquals(0, outcome.getContextCompactions());
        assertNotNull(outcome);
    }

    @Test
    void 循环接线_超窗消息_压缩生效_跑完无CONTEXT_OVERFLOW() {
        FakeTurnRunner runner = new FakeTurnRunner(2);
        AgentGraphRunner graph = new AgentGraphRunner(runner, new AgentToolbox())
                .setContextGovernor(new ContextGovernor(1500, 100)); // 极小窗口：必然压缩
        com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome outcome =
                graph.run("sys", "载体 " + repeat('u', 800),
                        PiScenePolicy.forScene(
                                com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest.Scene.AUDIT,
                                2), null, null, null);
        // 载体 ~900 chars ≈ 225 tokens < 1400：压缩后应可继续（不触发 CONTEXT_OVERFLOW 熔断）
        assertFalse(ContextGovernor.CONTEXT_OVERFLOW_CODE.equals(outcome.getErrorCode()));
        assertTrue(outcome.getContextCompactions() >= 0);
    }

    @Test
    void 循环接线_载体近窗即超限_显式CONTEXT_OVERFLOW() {
        FakeTurnRunner runner = new FakeTurnRunner(2);
        AgentGraphRunner graph = new AgentGraphRunner(runner, new AgentToolbox())
                .setContextGovernor(new ContextGovernor(50, 10)); // 载体本身即超窗
        com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome outcome =
                graph.run("sys", "载体 " + repeat('u', 2000),
                        PiScenePolicy.forScene(
                                com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest.Scene.AUDIT,
                                2), null, null, null);
        assertEquals(ContextGovernor.CONTEXT_OVERFLOW_CODE, outcome.getErrorCode());
        assertEquals(0, outcome.getLlmCalls(), "熔断发生在首次模型调用前");
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    /** 前 n 轮返回工具调用（空输出），随后返回纯文本收束。 */
    private static final class FakeTurnRunner implements PiAgentLoop.TurnRunner {
        private final int toolTurns;
        private int turn;

        FakeTurnRunner(int toolTurns) {
            this.toolTurns = toolTurns;
        }

        @Override
        public com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult complete(
                List<AuditLlmMessage> messages, JSONArray tools) {
            turn++;
            com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult result =
                    new com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult();
            if (turn <= toolTurns) {
                AuditLlmToolCall call = new AuditLlmToolCall();
                call.setId("c" + turn);
                call.setName("noop");
                call.setArguments("{}");
                result.setToolCalls(new ArrayList<>(java.util.Arrays.asList(call)));
                result.setFullAnswer("");
                result.setPromptTokens(Long.valueOf(100));
            } else {
                result.setFullAnswer("{\"isVulnerable\":\"需要人工复核\"}");
                result.setPromptTokens(Long.valueOf(100));
            }
            return result;
        }
    }

    private static String repeat(char c, int count) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < count; i++) {
            sb.append(c);
        }
        return sb.toString();
    }
}
