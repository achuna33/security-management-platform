package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * AVUL-SAST-00015174 契约整改回归：PI 收束后 last-resort 兜底补码——
 * 模型以「还不确定 + requested_methods」无工具调用收束时，服务端补一轮码并复审，
 * 标记 EXHAUSTED；不再把可自动裁决的缺陷直接推入人工复核。
 */
@ExtendWith(MockitoExtension.class)
class NativeAgentRuntimeLastResortTest {

    @Mock
    private SkillEngineInvoker skillEngineInvoker;

    @Mock
    private SupplementMethodService supplementMethodService;

    @Mock
    private RagRetriever ragRetriever;

    @Mock
    private AiChatSessionService aiChatSessionService;

    @InjectMocks
    private NativeAgentRuntime runtime;

    @BeforeEach
    void enablePi() {
        ReflectionTestUtils.setField(runtime, "defaultInnerSupplement", true);
        ReflectionTestUtils.setField(runtime, "agentRuntime", "PI");
        ReflectionTestUtils.setField(runtime, "piEnabledForAudit", true);
        // PI 路由要求工具箱在场（本用例模型不调工具，仅路由判定需要）
        ReflectionTestUtils.setField(runtime, "auditAgentToolbox",
                new com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox());
    }

    @Test
    void 中间态收束且有方法点名_服务端补码再审一轮() {
        // PI 图轮：模型直接给「还不确定 + requested_methods」且未调工具 → 图收束
        //（AgentGraphRunner.executeTurn 走 completeTurn 通道）
        AuditLlmResult turn1 = new AuditLlmResult();
        turn1.setFullAnswer("{\"is_vulnerable\":\"还不确定～\",\"status\":\"processing\","
                + "\"need_more_information\":true,"
                + "\"requested_methods\":[\"com.example.vuln.service.FileUploadService\"]}");
        turn1.setPromptTokens(100L);
        turn1.setCompletionTokens(50L);
        when(skillEngineInvoker.completeTurn(any(), any(), isNull(),
                org.mockito.ArgumentMatchers.anyBoolean(), isNull(), isNull(), isNull()))
                .thenReturn(turn1);

        // last-resort 增量轮：补码后模型给出终局
        SkillEngineInvoker.EngineStreamOutcome revised = new SkillEngineInvoker.EngineStreamOutcome();
        revised.setFullAnswer("{\"is_vulnerable\":\"不是漏洞！\",\"status\":\"success\","
                + "\"taint_source_ok\":\"否\",\"taint_source_evidence\":\"入口数据为可信常量\"}");
        when(skillEngineInvoker.stream(eq(7L), contains("按需补充代码"), isNull(), isNull(), isNull(),
                isNull(), eq(true), eq(false))).thenReturn(revised);

        NativeAgentAuditContext ctx = new NativeAgentAuditContext();
        ctx.setInnerSupplementEnabled(true);
        ctx.setMaxInnerRounds(2);
        ctx.setChunkResolver((parsed, signatures) ->
                "## 按需补充代码\ncom.example.vuln.service.FileUploadService 整类源码");

        NativeAgentOutcome outcome = runtime.run(
                NativeAgentRequest.auditGraph(7L, "p", null, null, null, ctx), null);

        assertEquals(2, outcome.getLlmCalls(), "图轮 1 次 + last-resort 复审 1 次");
        assertTrue(outcome.getParsed() != null && outcome.getParsed().hasDefinitiveConclusion());
        assertEquals("不是漏洞！", outcome.getParsed().isVulnerable);
        assertEquals(NativeAgentOutcome.SUPPLEMENT_OUTCOME_EXHAUSTED, outcome.getSupplementOutcome());
        verify(skillEngineInvoker).stream(eq(7L), contains("按需补充代码"), isNull(), isNull(), isNull(),
                isNull(), eq(true), eq(false));
    }
}
