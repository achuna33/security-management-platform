package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S9 Phase B 会话桥 / W3 跨 run 续跑在循环内核的三处配套：
 * ① 种子不是本次 run 的产出——末轮回看不得越过种子边界；
 * ② 种子里的工具回执回放进证据台账；
 * ③ 同 runId 续写时对外轮号带偏移。另：就地恢复的门槛按本次 run 自己的消息算。
 */
class AgentGraphRunnerSeedBoundaryTest {

    private static final String SEED_ANSWER =
            "{\"is_vulnerable\":\"不是漏洞\",\"status\":\"success\",\"note\":\"history\"}";
    private static final String OWN_ANSWER =
            "{\"is_vulnerable\":\"不是漏洞\",\"status\":\"success\",\"note\":\"current\"}";

    private static List<AuditLlmMessage> historySeed() {
        return Arrays.asList(AuditLlmMessage.user("首轮载体：调用链与源码"), AuditLlmMessage.assistant(SEED_ANSWER));
    }

    /** 顺序剧本：按调用次序返回预设结果（剧本用尽后重复最后一步）。 */
    private static final class ScriptedRunner implements PiAgentLoop.TurnRunner {
        final List<List<AuditLlmMessage>> invocations = new ArrayList<List<AuditLlmMessage>>();
        private final AuditLlmResult[] script;

        ScriptedRunner(AuditLlmResult... script) {
            this.script = script;
        }

        @Override
        public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools) {
            invocations.add(new ArrayList<AuditLlmMessage>(messages));
            return script[Math.min(invocations.size() - 1, script.length - 1)];
        }
    }

    private static AuditLlmResult toolOnly(String callId) {
        AuditLlmResult result = new AuditLlmResult();
        result.setToolCalls(Arrays.asList(new AuditLlmToolCall(callId, "query_callers", "{}")));
        return result;
    }

    private static AuditLlmResult answer(String content) {
        AuditLlmResult result = new AuditLlmResult();
        result.setFullAnswer(content);
        return result;
    }

    private static AuditLlmResult error(String text) {
        AuditLlmResult result = new AuditLlmResult();
        result.setError(text);
        return result;
    }

    private static AgentToolbox toolbox() {
        return new AgentToolbox().register(new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "query_callers";
            }

            @Override
            public String description() {
                return "callers";
            }

            @Override
            public String execute(Map<String, Object> args) {
                return "{}";
            }
        });
    }

    private static String roles(List<AuditLlmMessage> messages) {
        StringBuilder sb = new StringBuilder();
        for (AuditLlmMessage message : messages) {
            sb.append(sb.length() == 0 ? "" : ",").append(message.getRole());
        }
        return sb.toString();
    }

    // ── ① 回看不越种子边界 ──

    @Test
    void 种子含历史答案_末轮仅工具调用且收割无果_答案不取种子() {
        // 两轮都只调工具不给正文，末轮收割调用空响应——本次 run 没有任何 assistant 正文
        ScriptedRunner runner = new ScriptedRunner(toolOnly("c1"), toolOnly("c2"), null);
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox()).setFinalTurnHarvest(true);

        NativeAgentOutcome outcome = graph.run(null, "第二轮增量 prompt", PiScenePolicy.forInspection(2),
                null, null, historySeed());

        assertEquals(3, runner.invocations.size(), "2 轮 + 1 次收割调用");
        assertEquals("user,assistant,user", roles(runner.invocations.get(0)), "首次请求 = 种子 + 本轮 prompt，无 system");
        assertEquals("第二轮增量 prompt", runner.invocations.get(0).get(2).getContent());
        assertFalse(outcome.hasAnswer(), "末轮回看不得越过种子边界捡到上一轮的历史答案");
    }

    @Test
    void 种子含历史答案_本轮正常收束_答案取本轮末条() {
        ScriptedRunner runner = new ScriptedRunner(answer(OWN_ANSWER));
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox());

        NativeAgentOutcome outcome = graph.run(null, "第二轮增量 prompt", PiScenePolicy.forInspection(2),
                null, null, historySeed());

        assertEquals(OWN_ANSWER, outcome.getFullAnswer());
    }

    @Test
    void 无种子对照_末轮收割无果_行为不变() {
        ScriptedRunner seeded = new ScriptedRunner(toolOnly("c1"), toolOnly("c2"), null);
        ScriptedRunner plain = new ScriptedRunner(toolOnly("c1"), toolOnly("c2"), null);

        NativeAgentOutcome seededOutcome = new AgentGraphRunner(seeded, toolbox()).setFinalTurnHarvest(true)
                .run(null, "prompt", PiScenePolicy.forInspection(2), null, null, historySeed());
        NativeAgentOutcome plainOutcome = new AgentGraphRunner(plain, toolbox()).setFinalTurnHarvest(true)
                .run("prompt", "prompt", PiScenePolicy.forInspection(2), null, null, null);

        assertEquals("system,user", roles(plain.invocations.get(0)), "无种子时维持 system=user=prompt");
        assertEquals(plainOutcome.hasAnswer(), seededOutcome.hasAnswer());
        assertEquals(plainOutcome.getFullAnswer(), seededOutcome.getFullAnswer());
        assertEquals(plainOutcome.getLlmCalls(), seededOutcome.getLlmCalls());
    }

    @Test
    void 压缩原地重建列表后_种子边界仍按对象身份成立() {
        // 种子 8 条（历史答案在种子末尾）；首轮 Provider 报超长 → 强制压缩（clear 后重建，下标失效）
        List<AuditLlmMessage> seed = new ArrayList<AuditLlmMessage>();
        for (int i = 1; i <= 3; i++) {
            seed.add(AuditLlmMessage.user("历史问" + i));
            seed.add(AuditLlmMessage.assistant("历史答" + i));
        }
        seed.add(AuditLlmMessage.user("历史问4"));
        seed.add(AuditLlmMessage.assistant(SEED_ANSWER));
        AuditLlmResult tooLong = new AuditLlmResult();
        tooLong.setError("This model's maximum context length is 8192 tokens.");
        tooLong.setErrorCode("CONTEXT_TOO_LONG");
        // 压缩重试后的两轮都只调工具，末轮收割空响应
        ScriptedRunner runner = new ScriptedRunner(tooLong, toolOnly("c1"), toolOnly("c2"), null);

        NativeAgentOutcome outcome = new AgentGraphRunner(runner, toolbox()).setFinalTurnHarvest(true)
                .run(null, "当前问题", PiScenePolicy.forInspection(3), null, null, seed);

        assertEquals(4, runner.invocations.size(), "超长 1 次 + 压缩重试 2 轮 + 收割 1 次");
        List<AuditLlmMessage> afterCompaction = runner.invocations.get(1);
        assertEquals(5, afterCompaction.size(), "system/首条 user + 摘要 + 近窗 3 条");
        assertTrue(afterCompaction.get(1).getContent().contains("【上下文压缩】"));
        assertEquals(1, outcome.getContextCompactions());
        // 种子末尾的历史答案正好落在压缩保留的近窗里——压缩后仍不得被当成本轮结论
        assertEquals(SEED_ANSWER, afterCompaction.get(3).getContent());
        assertFalse(outcome.hasAnswer());
    }

    // ── ② 种子工具回执回放 ──

    @Test
    void 种子里的工具回执回放进证据台账_计入最终输入收据() {
        SourceEvidenceBundle bundle = SourceEvidenceBundle.fromSource("artifact", "Orders.java",
                "class Orders {}".getBytes(StandardCharsets.UTF_8), 1, 1, Integer.MAX_VALUE, 1000);
        String output = JSON.toJSONString(bundle);
        AuditLlmMessage receipt = AuditLlmMessage.tool("source-call", output);
        receipt.setName("read_source_file");
        List<AuditLlmMessage> seed = Arrays.asList(
                AuditLlmMessage.user("首轮载体"),
                AuditLlmMessage.assistantTools("", Arrays.asList(
                        new AuditLlmToolCall("source-call", "read_source_file", "{}"))),
                receipt);

        NativeAgentOutcome outcome = new AgentGraphRunner(new ScriptedRunner(answer(OWN_ANSWER)),
                new AgentToolbox())
                .run(null, "续跑指令", PiScenePolicy.forInspection(2), null, null, seed);

        assertEquals(1, outcome.getEvidenceDelivery().getReceipts().size(), "失败 run 已送达的源码收据不丢");
        assertTrue(outcome.getEvidenceDelivery().retains(bundle));
        assertTrue(outcome.getEvidenceDelivery().getFinalInputReceiptIds()
                .contains(bundle.getDeliveryReceiptId()), "留痕里的回执仍在续跑首请求的输入里");
    }

    @Test
    void 种子里没有工具回执_台账为空() {
        NativeAgentOutcome outcome = new AgentGraphRunner(new ScriptedRunner(answer(OWN_ANSWER)),
                new AgentToolbox())
                .run(null, "prompt", PiScenePolicy.forInspection(2), null, null, historySeed());

        assertTrue(outcome.getEvidenceDelivery().getReceipts().isEmpty());
    }

    // ── ③ 对外轮号偏移 ──

    @Test
    void 对外轮号带偏移_同runId续写时接着失败段往下编() {
        ScriptedRunner runner = new ScriptedRunner(toolOnly("c1"), answer(OWN_ANSWER));
        final List<Integer> messageTurns = new ArrayList<Integer>();
        final List<Integer> started = new ArrayList<Integer>();
        final List<Integer> completed = new ArrayList<Integer>();
        final List<Integer> toolTurns = new ArrayList<Integer>();
        AgentGraphRunner.GraphListener graphListener = new AgentGraphRunner.GraphListener() {
            @Override
            public void onTurnStarted(int turn) {
                started.add(turn);
            }

            @Override
            public void onToolExecuted(int turn, String toolName, long durationMs, boolean success) {
                toolTurns.add(turn);
            }

            @Override
            public void onTurnCompleted(int turn, int promptTokens, int completionTokens) {
                completed.add(turn);
            }
        };
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox()).setTurnOffset(5);
        graph.setMessageListener((turn, message, result) -> messageTurns.add(turn));

        graph.run(null, "prompt", PiScenePolicy.forInspection(2), null, graphListener, historySeed());

        // 失败段已发出 1..5 轮：续跑段的开场消息挂在第 5 轮下，模型轮从 6 开始
        assertEquals(Arrays.asList(5, 6, 6, 7), messageTurns);
        assertEquals(Arrays.asList(6, 7), started);
        assertEquals(Arrays.asList(6, 7), completed);
        assertEquals(Arrays.asList(6), toolTurns);
    }

    @Test
    void 无偏移_轮号与现状一致() {
        ScriptedRunner runner = new ScriptedRunner(toolOnly("c1"), answer(OWN_ANSWER));
        final List<Integer> messageTurns = new ArrayList<Integer>();
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox());
        graph.setMessageListener((turn, message, result) -> messageTurns.add(turn));

        graph.run("system", "prompt", PiScenePolicy.forInspection(2), null, null, null);

        assertEquals(Arrays.asList(0, 0, 1, 1, 2), messageTurns);
    }

    @Test
    void 偏移为负_按零处理() {
        ScriptedRunner runner = new ScriptedRunner(answer(OWN_ANSWER));
        final List<Integer> messageTurns = new ArrayList<Integer>();
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox()).setTurnOffset(-3);
        graph.setMessageListener((turn, message, result) -> messageTurns.add(turn));

        graph.run(null, "prompt", PiScenePolicy.forInspection(2), null, null, null);

        assertEquals(Arrays.asList(0, 1), messageTurns);
    }

    // ── 就地恢复门槛按本次 run 自己的消息算 ──

    @Test
    void 有种子且首次模型调用即失败_不做就地恢复_留给跨run续跑() {
        ScriptedRunner runner = new ScriptedRunner(error("HTTP 502 Bad Gateway: upstream connect error"),
                answer(OWN_ANSWER));
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox()).setErrorRecoveryEnabled(true);

        NativeAgentOutcome outcome = graph.run(null, "prompt", PiScenePolicy.forInspection(3),
                null, null, historySeed());

        assertEquals(1, runner.invocations.size(),
                "有种子时 messages.size()>2 恒成立——不能把历史当成「本轮已有工具轮」");
        assertEquals(0, outcome.getRecoveryAttempts());
        assertEquals("HTTP 502 Bad Gateway: upstream connect error", outcome.getError());
    }

    @Test
    void 无种子首次模型调用即失败_不做就地恢复_现状不变() {
        ScriptedRunner runner = new ScriptedRunner(error("HTTP 502 Bad Gateway: upstream connect error"),
                answer(OWN_ANSWER));

        NativeAgentOutcome outcome = new AgentGraphRunner(runner, toolbox()).setErrorRecoveryEnabled(true)
                .run("system", "prompt", PiScenePolicy.forInspection(3), null, null, null);

        assertEquals(1, runner.invocations.size());
        assertEquals(0, outcome.getRecoveryAttempts());
    }

    @Test
    void 有种子且本轮已有工具轮_失败后就地恢复一次() {
        ScriptedRunner runner = new ScriptedRunner(toolOnly("c1"),
                error("HTTP 502 Bad Gateway: upstream connect error"), answer(OWN_ANSWER));
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox()).setErrorRecoveryEnabled(true);

        NativeAgentOutcome outcome = graph.run(null, "prompt", PiScenePolicy.forInspection(3),
                null, null, historySeed());

        assertEquals(3, runner.invocations.size());
        assertEquals(1, outcome.getRecoveryAttempts());
        assertEquals(OWN_ANSWER, outcome.getFullAnswer());
        List<AuditLlmMessage> third = runner.invocations.get(2);
        assertEquals(AuditLlmMessage.ROLE_USER, third.get(third.size() - 1).getRole());
        assertTrue(third.get(third.size() - 1).getContent().startsWith("上一轮模型调用失败"));
    }

    // ── 续跑指令的措辞纪律 ──

    @Test
    void 续跑指令只约束流程_不含漏洞倾向性用语() {
        String instruction = String.format(AgentGraphRunner.RESUME_FROM_TRACE_INSTRUCTION, "HTTP 502 Bad Gateway");

        assertTrue(instruction.startsWith("上一轮模型调用中断（HTTP 502 Bad Gateway）。"));
        assertTrue(instruction.contains("请基于它继续完成审计"));
        // 项目硬约束：提示词只写任务、方法、输出格式，不写任何暗示结论的话
        for (String banned : new String[]{"漏洞", "注入", "缺陷", "风险", "存在", "疑似", "确认", "误报", "利用"}) {
            assertFalse(instruction.contains(banned), "续跑指令不得出现倾向性用语：" + banned);
        }
    }
}
