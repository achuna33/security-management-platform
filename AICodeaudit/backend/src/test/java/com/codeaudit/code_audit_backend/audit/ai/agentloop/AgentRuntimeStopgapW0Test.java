package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * W0/TODO-165 止血包契约：
 * ① AgentGraphRunner null 轮结果不再 NPE（判空前移，杜绝被 PI→NATIVE 兜底双重掩盖）；
 * ② 取消信号以 {@link AgentCancelledException} 穿透兜底——取消后不得触发任何新的 LLM 调用；
 * ③ 契约类文档截断保头尾（HEAD_TAIL），普通输出保持保头语义（HEAD）；
 * ④ chat 工具白名单由注册清单派生（单一事实源）。
 */
class AgentRuntimeStopgapW0Test {

    // ------------------------------------------------------------------
    // ① null 轮结果不再 NPE
    // ------------------------------------------------------------------

    @Test
    void null轮结果_不再NPE_返回降级outcome() {
        PiAgentLoop.TurnRunner nullRunner = new PiAgentLoop.TurnRunner() {
            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages,
                                           com.alibaba.fastjson2.JSONArray tools) {
                return null;
            }
        };
        AgentGraphRunner runner = new AgentGraphRunner(nullRunner, new AgentToolbox());
        // 此前：tokensInTotal += result.getPromptTokens() 在判空之前 → NPE
        NativeAgentOutcome outcome = runner.run("sys", "user",
                PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 2), null, null, null);
        assertNotNull(outcome);
        assertEquals(1, outcome.getLlmCalls());
    }

    // ------------------------------------------------------------------
    // ② 取消穿透：不重试、不回退 NATIVE、不再触发 LLM 调用
    // ------------------------------------------------------------------

    @Test
    void 取消穿透_PI路径抛AgentCancelledException_兜底不进入_无LLM调用() throws Exception {
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        NativeAgentRuntime runtime = new NativeAgentRuntime(
                invoker, mock(SupplementMethodService.class), null, mock(AiChatSessionService.class));
        setField(runtime, "agentRuntime", "PI");
        setField(runtime, "piEnabledForAudit", true);
        setField(runtime, "defaultInnerSupplement", true);
        setField(runtime, "auditAgentToolbox", new AgentToolbox());

        NativeAgentAuditContext agentCtx = new NativeAgentAuditContext();
        agentCtx.setProjectId(1L);
        agentCtx.setDefectId(100L);
        agentCtx.setInnerSupplementEnabled(true);
        agentCtx.setCancelled(true); // 取消已发生：第一轮回查即命中

        NativeAgentRequest request = NativeAgentRequest.auditGraph(
                null, "prompt", null, null, null, agentCtx);
        // 取消必须以专用异常穿出 runtime（此前被 catch(Exception) 吞掉后整单回退 NATIVE 重跑）
        assertThrows(AgentCancelledException.class, () -> runtime.run(request, null));
        // INV-R0：取消后不得发生任何新的模型调用
        verifyNoInteractions(invoker);
    }

    // ------------------------------------------------------------------
    // ③ 截断模式：HEAD_TAIL 保契约尾部，HEAD 保持既有保头语义
    // ------------------------------------------------------------------

    @Test
    void keepTail截断_保留头尾两段_带截断标记_不超限() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 500; i++) {
            sb.append("head-").append(i).append(';');
        }
        String contractTail = "OUTPUT_CONTRACT: submit_findings 需要 title,type,severity,file,line 等字段";
        for (int i = 0; i < 500; i++) {
            sb.append("body-").append(i).append(';');
        }
        sb.append(contractTail);
        String output = sb.toString();

        String clipped = AgentToolbox.capOutput(output, 4000, AgentToolbox.ClipMode.HEAD_TAIL);
        assertTrue(clipped.length() <= 4000, "截断后不得超过上限");
        assertTrue(clipped.contains("[...已截断"), "必须带截断标记");
        assertTrue(clipped.endsWith(contractTail), "契约尾部必须逐字保留");
        assertTrue(clipped.startsWith("head-0;"), "头部必须保留");
    }

    @Test
    void keepTail截断_短输出原样返回() {
        assertEquals("short", AgentToolbox.capOutput("short", 100, AgentToolbox.ClipMode.HEAD_TAIL));
        assertEquals("short", AgentToolbox.capOutput("short", 100, AgentToolbox.ClipMode.HEAD));
    }

    @Test
    void HEAD截断_既有语义不变_保头带尾注() {
        String output = repeat('a', 5000);
        String clipped = AgentToolbox.capOutput(output, 1000, AgentToolbox.ClipMode.HEAD);
        assertTrue(clipped.startsWith("aaaa"));
        assertTrue(clipped.contains("【工具输出已达字符上限"), "保头模式保留既有尾注提示");
        assertTrue(clipped.length() <= 1000);
        assertFalse(clipped.contains("[...已截断"), "HEAD 模式不使用头尾标记");
    }

    // ------------------------------------------------------------------
    // ④ chat 白名单单一事实源：注册清单即白名单
    // ------------------------------------------------------------------

    @Test
    void chat白名单_由注册清单派生_注册即白名单() {
        AgentToolbox toolbox = new AgentToolbox();
        toolbox.register(new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "rag_search";
            }

            @Override
            public String description() {
                return "检索";
            }

            @Override
            public String execute(java.util.Map<String, Object> args) {
                return "ok";
            }
        });
        toolbox.register(new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "get_current_model";
            }

            @Override
            public String description() {
                return "当前模型";
            }

            @Override
            public String execute(java.util.Map<String, Object> args) {
                return "ok";
            }
        });
        java.util.Set<String> names = toolbox.toolNames();
        assertEquals(new HashSet<String>(Arrays.asList("rag_search", "get_current_model")), names);
        // 注册新工具即自动进白名单——不再有两处清单漂移
        PiScenePolicy policy = PiScenePolicy.forChat(8, names);
        assertTrue(policy.allowsTool("rag_search"));
        assertTrue(policy.allowsTool("get_current_model"));
        assertFalse(policy.allowsTool("supplement_methods"), "未注册的工具仍被拒");
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = findField(target.getClass(), name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static Field findField(Class<?> type, String name) throws NoSuchFieldException {
        for (Class<?> c = type; c != null; c = c.getSuperclass()) {
            try {
                return c.getDeclaredField(name);
            } catch (NoSuchFieldException ignored) {
                // 继续向父类找
            }
        }
        throw new NoSuchFieldException(name);
    }

    private static String repeat(char c, int count) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < count; i++) {
            sb.append(c);
        }
        return sb.toString();
    }
}
