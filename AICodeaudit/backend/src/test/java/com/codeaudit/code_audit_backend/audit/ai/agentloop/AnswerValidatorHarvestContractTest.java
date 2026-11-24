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
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-228 / W4-1（INV-P8）：答案校验式收割契约。巡检单元的终局为叙述体、截断 JSON 或
 * 工具标签时，结论解析失败、整单元白跑（末轮 108 个单元中 20 个不可解析）。
 *
 * <p>循环自然结束、最后一份回复无错误、且未通过调用方给的格式校验器时，追加一次有界的
 * 无工具收割调用（与末轮收割共用 +1 预算，合计至多一次）；审计路径不传校验器，行为不变。</p>
 */
class AnswerValidatorHarvestContractTest {

    private static final Predicate<String> JSON_OBJECT = answer -> answer != null && answer.trim().startsWith("{");

    /** 桩：第 1 次调用直接给 narrative（无工具轮）；之后的无工具调用给 harvestAnswer 或报错。 */
    private static final class Harness {
        int calls;
        String narrative = "经核查，该入口的登录态校验由拦截器统一完成，我判断不存在问题。";
        String harvestAnswer = "{\"verdict\":\"不是漏洞\"}";
        boolean errorOnHarvest;
        final List<String> emittedContents = new ArrayList<String>();

        PiAgentLoop.TurnRunner runner() {
            return new PiAgentLoop.TurnRunner() {
                @Override
                public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools) {
                    calls++;
                    AuditLlmResult result = new AuditLlmResult();
                    if (calls == 1) {
                        result.setFullAnswer(narrative);
                        return result;
                    }
                    if (errorOnHarvest) {
                        result.setError("RATE_LIMIT");
                        return result;
                    }
                    result.setFullAnswer(harvestAnswer);
                    return result;
                }
            };
        }
    }

    private AgentGraphRunner runnerOf(Harness harness) {
        AgentGraphRunner runner = new AgentGraphRunner(harness.runner(), new AgentToolbox());
        runner.setMessageListener((turn, message, result) -> {
            if (message.getContent() != null) {
                harness.emittedContents.add(message.getContent());
            }
        });
        return runner;
    }

    private NativeAgentOutcome run(AgentGraphRunner runner) {
        return runner.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 4), null, null, null);
    }

    @Test
    void 终局为叙述体_追加一次无工具收割_收割答案成为最终答案() {
        Harness harness = new Harness();
        AgentGraphRunner runner = runnerOf(harness);
        runner.setAnswerValidator(JSON_OBJECT);

        NativeAgentOutcome outcome = run(runner);

        assertEquals(2, outcome.getLlmCalls(), "自然收束 1 次 + 有界收割 1 次");
        assertTrue(outcome.getFullAnswer().contains("verdict"), "收割得到的约定格式答案成为最终答案");
        assertTrue(harness.emittedContents.contains(AgentGraphRunner.ANSWER_FORMAT_CONVERGENCE_INSTRUCTION),
                "格式收束指令须入列（对话日志可见）");
    }

    @Test
    void 答案符合格式_不追加调用() {
        Harness harness = new Harness();
        harness.narrative = "{\"verdict\":\"需要人工复核\"}";
        AgentGraphRunner runner = runnerOf(harness);
        runner.setAnswerValidator(JSON_OBJECT);

        assertEquals(1, run(runner).getLlmCalls(), "校验通过时不追加");
    }

    @Test
    void 未设校验器_行为不变() {
        Harness harness = new Harness();
        AgentGraphRunner runner = runnerOf(harness);

        NativeAgentOutcome outcome = run(runner);

        assertEquals(1, outcome.getLlmCalls(), "审计路径不传校验器：叙述体终局照旧返回");
        assertTrue(outcome.getFullAnswer().contains("拦截器"));
        assertFalse(harness.emittedContents.contains(AgentGraphRunner.ANSWER_FORMAT_CONVERGENCE_INSTRUCTION));
    }

    @Test
    void 收割调用失败_保留原答案不报错() {
        Harness harness = new Harness();
        harness.errorOnHarvest = true;
        AgentGraphRunner runner = runnerOf(harness);
        runner.setAnswerValidator(JSON_OBJECT);

        NativeAgentOutcome outcome = run(runner);

        assertEquals(2, outcome.getLlmCalls());
        assertTrue(outcome.getFullAnswer().contains("拦截器"), "收割失败不覆盖既有答案");
        assertEquals(null, outcome.getError(), "收割失败不升级为整 run 错误");
    }

    @Test
    void 末轮收割已用掉那一次_仍不符合格式也不再追加() {
        final int[] calls = {0};
        final List<String> emitted = new ArrayList<String>();
        PiAgentLoop.TurnRunner toolRunner = new PiAgentLoop.TurnRunner() {
            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools) {
                calls[0]++;
                AuditLlmResult result = new AuditLlmResult();
                if (tools != null && !tools.isEmpty()) {
                    AuditLlmToolCall call = new AuditLlmToolCall();
                    call.setId("call-" + calls[0]);
                    call.setName("supplement_methods");
                    call.setArguments("{}");
                    result.setToolCalls(new ArrayList<AuditLlmToolCall>(Arrays.asList(call)));
                    return result;
                }
                result.setFullAnswer("仍然是一段叙述。");
                return result;
            }
        };
        AgentGraphRunner runner = new AgentGraphRunner(toolRunner, new AgentToolbox()
                .register(new AgentToolbox.Tool() {
                    @Override
                    public String name() {
                        return "supplement_methods";
                    }

                    @Override
                    public String description() {
                        return "stub";
                    }

                    @Override
                    public String execute(java.util.Map<String, Object> args) {
                        return "ok";
                    }
                }));
        runner.setFinalTurnHarvest(true);
        runner.setAnswerValidator(JSON_OBJECT);
        runner.setMessageListener((turn, message, result) -> {
            if (message.getContent() != null) {
                emitted.add(message.getContent());
            }
        });

        NativeAgentOutcome outcome = run(runner);

        assertEquals(5, outcome.getLlmCalls(), "4 轮工具轮 + 末轮收割 1 次；校验收割不得再追加（有界 +1）");
        assertFalse(emitted.contains(AgentGraphRunner.ANSWER_FORMAT_CONVERGENCE_INSTRUCTION));
    }
}
