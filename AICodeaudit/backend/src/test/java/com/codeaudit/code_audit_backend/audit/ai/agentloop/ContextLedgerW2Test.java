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
import static org.junit.jupiter.api.Assertions.assertNull;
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
    void 校准闭环_beforeSend锚定_afterReceive按raw配对校准() {
        ContextGovernor governor = new ContextGovernor(1_000_000, 1000); // 大窗口：不触发压缩
        ContextBudgetLedger ledger = governor.getLedger();
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.user(repeat('x', 4000))); // raw 估算 1000
        governor.beforeSend(messages); // 锚定 raw=1000
        governor.afterReceive(2500L); // 权威 2500 → 比例 2.5
        assertEquals(2.5d, ledger.getCalibrationRatio(), 0.001);
        // 校准后 400 字符 → 100 × 2.5 = 250（后续 needsCompaction 判定随之收紧/放宽）
        assertEquals(250L, ledger.estimateMessages(
                java.util.Collections.singletonList(AuditLlmMessage.user(repeat('x', 400)))));
    }

    @Test
    void 校准闭环_无锚定只回填_配对一次性消费() {
        ContextBudgetLedger ledger = new ContextBudgetLedger(1000, 100);
        ledger.recordPromptTokens(5000L); // 无发送锚定：只回填，不动比例
        assertEquals(1.0d, ledger.getCalibrationRatio(), 0.001);
        ContextGovernor governor = new ContextGovernor(ledger, new ContextCompactor(3));
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.user(repeat('x', 4000)));
        governor.beforeSend(messages); // 锚定 raw=1000
        governor.afterReceive(2000L); // 消费锚定 → 2.0
        assertEquals(2.0d, ledger.getCalibrationRatio(), 0.001);
        governor.afterReceive(100_000L); // 锚定已消费：不得用旧锚定错位再校准
        assertEquals(2.0d, ledger.getCalibrationRatio(), 0.001);
    }

    @Test
    void 校准闭环_空或非正promptTokens只回填不校准() {
        ContextGovernor governor = new ContextGovernor(1_000_000, 1000);
        ContextBudgetLedger ledger = governor.getLedger();
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.user(repeat('x', 4000)));
        governor.beforeSend(messages);
        governor.afterReceive(null);
        governor.afterReceive(0L);
        governor.afterReceive(-1L);
        assertEquals(1.0d, ledger.getCalibrationRatio(), 0.001);
        assertNull(ledger.getLastActualPromptTokens());
    }

    @Test
    void 校准闭环_循环内权威回填驱动校准() {
        FakeTurnRunner runner = new FakeTurnRunner(2); // 每轮 promptTokens=100
        ContextGovernor governor = new ContextGovernor(1_000_000, 1000);
        AgentGraphRunner graph = new AgentGraphRunner(runner, new AgentToolbox())
                .setContextGovernor(governor);
        graph.run("sys", "载体", PiScenePolicy.forScene(
                com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest.Scene.AUDIT,
                2), null, null, null);
        // 循环消息远小于 100 token：权威值必然上调比例（chars/4 低估真实 token）
        assertTrue(governor.getLedger().getCalibrationRatio() > 1.0d,
                "运行期校准应被 afterReceive 驱动，而非恒为 1.0");
        assertEquals(Long.valueOf(100L), governor.getLedger().getLastActualPromptTokens());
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

    @Test
    void 输出预留计入压缩阈值_单调不降() {
        ContextBudgetLedger ledger = new ContextBudgetLedger(20000, 8192);
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.user(repeat('x', 16000))); // 4000 tokens
        assertFalse(ledger.needsCompaction(messages)); // 4000 ≤ 20000−8192
        ledger.reserveCompletionTokens(16384); // 请求配置 skillMaxTokens=16384
        assertTrue(ledger.needsCompaction(messages)); // 4000 > 20000−16384
        assertEquals(16384L, ledger.getEffectiveReserveTokens());
        ledger.reserveCompletionTokens(1024); // 更小值不降低有效预留
        assertEquals(16384L, ledger.getEffectiveReserveTokens());
    }

    @Test
    void 治理器透传输出预留() {
        ContextGovernor governor = new ContextGovernor(20000, 8192);
        governor.reserveCompletionTokens(16384);
        assertEquals(16384L, governor.getLedger().getEffectiveReserveTokens());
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
    void 载体压缩_工具骨架_签名与收据锚点保留() {
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.system("system prompt"));
        messages.add(AuditLlmMessage.user("审计载体"));
        // 中段：supplement_methods（含 ### 头 + 签名行 + 【】标记）与 read（含 receiptId）
        String supplement = "### Frame 2 [caller] com.foo.Bar.baz — Bar.java:88\n"
                + "签名: com.foo.Bar.baz(Ljava/lang/String;)\n"
                + "（完整代码见上方『审计代码』，此处从略）\n"
                + repeat('x', 2000) + "\n"
                + "【未在项目代码包中找到: com.qux.Nope.f()】\n";
        AuditLlmToolCall supplementCall = new AuditLlmToolCall();
        supplementCall.setId("call-s");
        supplementCall.setName("supplement_methods");
        supplementCall.setArguments("{}");
        messages.add(AuditLlmMessage.assistantTools("补码",
                new ArrayList<>(java.util.Arrays.asList(supplementCall))));
        AuditLlmMessage supplementMsg = AuditLlmMessage.tool("call-s", supplement);
        supplementMsg.setName("supplement_methods");
        messages.add(supplementMsg);
        AuditLlmToolCall readCall = new AuditLlmToolCall();
        readCall.setId("call-r");
        readCall.setName("read");
        readCall.setArguments("{\"path\":\"/target/Foo.java\"}");
        messages.add(AuditLlmMessage.assistantTools("读文件",
                new ArrayList<>(java.util.Arrays.asList(readCall))));
        AuditLlmMessage readMsg = AuditLlmMessage.tool("call-r",
                "package com.foo; receiptId=read-3\n" + repeat('y', 2000));
        readMsg.setName("read");
        messages.add(readMsg);
        for (int i = 0; i < 6; i++) {
            messages.add(AuditLlmMessage.user("继续" + i));
            messages.add(AuditLlmMessage.assistant("答" + i));
        }

        ContextBudgetLedger ledger = new ContextBudgetLedger(400, 50);
        ContextCompactor compactor = new ContextCompactor(3);
        assertTrue(compactor.compactIfNeeded(messages, ledger));

        String digest = null;
        for (AuditLlmMessage message : messages) {
            if (message.getContent() != null && message.getContent().contains("【上下文压缩】")) {
                digest = message.getContent();
            }
        }
        assertNotNull(digest, "应存在压缩摘要消息");
        // 骨架锚点保留：签名行 + ### 头 + 【】标记 + receiptId（代码正文与纯元数据行不搬运）
        assertTrue(digest.contains("签名: com.foo.Bar.baz(Ljava/lang/String;)"), "签名行是骨架锚点");
        assertTrue(digest.contains("### Frame 2"), "### 头行是骨架锚点");
        assertTrue(digest.contains("【未在项目代码包中找到: com.qux.Nope.f()】"), "【】标记是骨架锚点");
        assertTrue(digest.contains("receiptId=read-3"), "收据引用必须保留（audit_pass 依赖）");
        assertFalse(digest.contains(repeat('x', 2000)), "代码正文不进摘要");
        assertFalse(digest.contains(repeat('y', 2000)), "无锚点正文不搬运（read 走骨架分支仅保首行）");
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
    // ⑥ Provider 权威超长（CONTEXT_TOO_LONG）→ 强制压缩后重试
    // ------------------------------------------------------------------

    @Test
    void 强制压缩_跳过本地估算门_载体与近窗逐字保留() {
        ContextCompactor compactor = new ContextCompactor(3);
        // 大窗口账本（估算永远不超窗）：compactIfNeeded 不动，forceCompact 必须照压
        ContextBudgetLedger wideLedger = new ContextBudgetLedger(10_000_000, 100);
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.user("载体"));
        messages.add(AuditLlmMessage.assistant("答1"));
        messages.add(AuditLlmMessage.user("问2"));
        messages.add(AuditLlmMessage.assistant("答2"));
        messages.add(AuditLlmMessage.user("问3"));
        messages.add(AuditLlmMessage.assistant("答3"));
        messages.add(AuditLlmMessage.user("问4"));
        assertFalse(compactor.compactIfNeeded(messages, wideLedger), "窗口内 compactIfNeeded 不压缩");
        assertTrue(compactor.forceCompact(messages), "forceCompact 跳过估算门强制压缩");
        assertEquals("载体", messages.get(0).getContent());
        assertTrue(messages.get(1).getContent().contains("【上下文压缩】"));
        assertEquals("问4", messages.get(messages.size() - 1).getContent());
        assertTrue(messages.size() < 7, "消息数应减少");
        // 无中段可压缩（近窗贴住载体）：返回 false 不炸
        List<AuditLlmMessage> tight = new ArrayList<AuditLlmMessage>();
        tight.add(AuditLlmMessage.user("载体"));
        tight.add(AuditLlmMessage.assistant("答"));
        tight.add(AuditLlmMessage.user("问"));
        assertFalse(compactor.forceCompact(tight));
    }

    @Test
    void Provider超长_强制压缩后重试一次收束() {
        // seed 历史（chat 场景形态：多轮 user/assistant）保证存在可压缩中段
        List<AuditLlmMessage> seed = new ArrayList<AuditLlmMessage>();
        seed.add(AuditLlmMessage.user("问1"));
        seed.add(AuditLlmMessage.assistant("答1"));
        seed.add(AuditLlmMessage.user("问2"));
        seed.add(AuditLlmMessage.assistant("答2"));
        seed.add(AuditLlmMessage.user("问3"));
        seed.add(AuditLlmMessage.assistant("答3"));
        seed.add(AuditLlmMessage.user("问4"));
        seed.add(AuditLlmMessage.assistant("答4"));
        // 第 1 轮 Provider 报上下文超长（wire 码），压缩重试后第 2 轮正常收束
        PiAgentLoop.TurnRunner scripted = (messages, tools) -> {
            com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult result =
                    new com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult();
            if (messages.size() > 6) { // 未压缩的首轮
                result.setError("This model's maximum context length is 8192 tokens. "
                        + "However, you requested 20000 tokens. Please reduce the length of the messages.");
                result.setErrorCode("CONTEXT_TOO_LONG");
            } else { // 压缩后的重试轮
                result.setFullAnswer("{\"isVulnerable\":\"需要人工复核\"}");
            }
            return result;
        };
        AgentGraphRunner graph = new AgentGraphRunner(scripted, new AgentToolbox());
        com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome outcome =
                graph.run(null, "当前问题",
                        PiScenePolicy.forChat(4, java.util.Collections.<String>emptySet(), 8000),
                        null, null, seed);
        assertEquals(null, outcome.getError());
        assertEquals(2, outcome.getLlmCalls(), "压缩后恰好重试一次");
        assertEquals(1, outcome.getContextCompactions(), "强制压缩计入观测");
        assertTrue(outcome.getFullAnswer().contains("需要人工复核"));
    }

    @Test
    void Provider超长_无中段可压缩_按错误通道终止带明确码() {
        // 纯工具轮形态（无中段 user/system 边界）：无法压缩 → 终止并透传 CONTEXT_TOO_LONG
        PiAgentLoop.TurnRunner scripted = new PiAgentLoop.TurnRunner() {
            private int call;

            @Override
            public com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult complete(
                    List<AuditLlmMessage> messages, JSONArray tools) {
                com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult result =
                        new com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult();
                if (++call == 1) {
                    result.setToolCalls(new ArrayList<>(java.util.Arrays.asList(toolCall("c1"))));
                    result.setFullAnswer("");
                } else {
                    result.setError("prompt is too long: 20000 tokens > 8192 maximum");
                    result.setErrorCode("CONTEXT_TOO_LONG");
                }
                return result;
            }
        };
        AgentGraphRunner graph = new AgentGraphRunner(scripted, new AgentToolbox());
        com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome outcome =
                graph.run("sys", "载体", PiScenePolicy.forScene(
                        com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest.Scene.AUDIT,
                        2), null, null, null);
        assertEquals("CONTEXT_TOO_LONG", outcome.getErrorCode(), "无法压缩时透传明确错误码");
        assertTrue(outcome.getError().contains("prompt is too long"));
        assertEquals(2, outcome.getLlmCalls());
    }

    private static AuditLlmToolCall toolCall(String id) {
        AuditLlmToolCall call = new AuditLlmToolCall();
        call.setId(id);
        call.setName("noop");
        call.setArguments("{}");
        return call;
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
