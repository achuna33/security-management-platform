package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagHit;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagQuery;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Collections;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class NativeAgentRuntimeTest {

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
    void enableInner() {
        ReflectionTestUtils.setField(runtime, "defaultInnerSupplement", true);
    }

    @Test
    void chatDoesNotRequireContextChain() {
        SkillEngineInvoker.EngineStreamOutcome engine = new SkillEngineInvoker.EngineStreamOutcome();
        engine.setFullAnswer("hello");
        when(skillEngineInvoker.stream(eq(9L), eq("hi"), isNull(), isNull(), isNull(), any(), eq(false), eq(true)))
                .thenReturn(engine);

        NativeAgentOutcome outcome = runtime.run(NativeAgentRequest.chat(9L, "hi"), null);

        assertTrue(outcome.hasAnswer());
        assertEquals("hello", outcome.getFullAnswer());
        ArgumentCaptor<Boolean> chain = ArgumentCaptor.forClass(Boolean.class);
        verify(skillEngineInvoker).stream(eq(9L), eq("hi"), isNull(), isNull(), isNull(), any(), chain.capture(), eq(true));
        assertFalse(chain.getValue());
    }

    @Test
    void auditRequiresContextChain() {
        SkillEngineInvoker.EngineStreamOutcome engine = new SkillEngineInvoker.EngineStreamOutcome();
        engine.setFullAnswer("{}");
        when(skillEngineInvoker.stream(eq(1L), eq("p"), eq("m"), eq("prov"), eq("bind"), any(), eq(true), eq(false)))
                .thenReturn(engine);

        NativeAgentOutcome outcome = runtime.run(
                NativeAgentRequest.audit(1L, "p", "m", "prov", "bind"), null);

        assertEquals("{}", outcome.getFullAnswer());
        verify(skillEngineInvoker).stream(eq(1L), eq("p"), eq("m"), eq("prov"), eq("bind"), any(), eq(true), eq(false));
    }

    @Test
    void emptyPromptFailsFast() {
        NativeAgentOutcome outcome = runtime.run(NativeAgentRequest.chat(1L, null), null);
        assertEquals("prompt 为空", outcome.getError());
    }

    @Test
    void chatSkillSectionPrependedToChatPrompt() {
        SkillEngineInvoker.EngineStreamOutcome engine = new SkillEngineInvoker.EngineStreamOutcome();
        engine.setFullAnswer("ok");
        when(skillEngineInvoker.stream(eq(9L), contains("audit_skill"),
                isNull(), isNull(), isNull(), any(), eq(false), eq(true)))
                .thenReturn(engine);

        NativeAgentOutcome outcome = runtime.run(
                NativeAgentRequest.chat(9L, "审计项目依赖", 3L, null,
                        "## 审计技能（可插拔能力包）\n<audit_skill id=\"dep-scan\"/>"), null);

        assertEquals("ok", outcome.getFullAnswer());
        // 注入段前置于原始消息（RAG 无命中时原始消息即 prompt 尾部）
        verify(skillEngineInvoker).stream(eq(9L), contains("audit_skill id=\"dep-scan\""),
                isNull(), isNull(), isNull(), any(), eq(false), eq(true));
        ArgumentCaptor<String> promptCaptor = ArgumentCaptor.forClass(String.class);
        verify(skillEngineInvoker).stream(eq(9L), promptCaptor.capture(),
                isNull(), isNull(), isNull(), any(), eq(false), eq(true));
        assertTrue(promptCaptor.getValue().endsWith("审计项目依赖"));
    }

    @Test
    void chatInjectsLocalRagHitsIntoPrompt() {
        SkillEngineInvoker.EngineStreamOutcome engine = new SkillEngineInvoker.EngineStreamOutcome();
        engine.setFullAnswer("ok");
        when(ragRetriever.retrieve(any(RagQuery.class)))
                .thenReturn(Collections.singletonList(new RagHit("Login.java", "authenticate user", 0.9d)));
        when(skillEngineInvoker.stream(eq(9L), contains("知识库摘录"),
                isNull(), isNull(), isNull(), any(), eq(false), eq(true)))
                .thenReturn(engine);

        NativeAgentOutcome outcome = runtime.run(NativeAgentRequest.chat(9L, "how to login", 3L), null);

        assertEquals("ok", outcome.getFullAnswer());
        verify(skillEngineInvoker).stream(eq(9L), contains("Login.java"),
                isNull(), isNull(), isNull(), any(), eq(false), eq(true));
    }

    @Test
    void auditGraphInjectsRagAsBackgroundOnly() {
        SkillEngineInvoker.EngineStreamOutcome engine = new SkillEngineInvoker.EngineStreamOutcome();
        engine.setFullAnswer("{\"is_vulnerable\":\"不是漏洞\"}");
        when(ragRetriever.retrieve(any(RagQuery.class)))
                .thenReturn(Collections.singletonList(new RagHit("AuthFilter.java", "sanitize", 0.5d)));
        when(skillEngineInvoker.stream(eq(2L), contains("调用链为准"),
                isNull(), isNull(), isNull(), any(), eq(true), eq(false)))
                .thenReturn(engine);

        NativeAgentAuditContext ctx = new NativeAgentAuditContext();
        ctx.setProjectId(11L);
        ctx.setInnerSupplementEnabled(false);
        NativeAgentOutcome outcome = runtime.run(
                NativeAgentRequest.auditGraph(2L, "audit this sink", null, null, null, ctx), null);

        assertTrue(outcome.getFullAnswer().contains("不是漏洞"));
        verify(skillEngineInvoker).stream(eq(2L), contains("AuthFilter.java"),
                isNull(), isNull(), isNull(), any(), eq(true), eq(false));
    }

    @Test
    void auditGraphSupplementsOnceThenStops() {
        SkillEngineInvoker.EngineStreamOutcome first = new SkillEngineInvoker.EngineStreamOutcome();
        first.setFullAnswer("{\"is_vulnerable\":\"还不确定～\",\"status\":\"processing\","
                + "\"need_more_information\":true,\"requested_methods\":[\"com.Foo.bar()V\"]}");
        SkillEngineInvoker.EngineStreamOutcome second = new SkillEngineInvoker.EngineStreamOutcome();
        second.setFullAnswer("{\"is_vulnerable\":\"不是漏洞\",\"status\":\"completed\","
                + "\"need_more_information\":false}");
        when(skillEngineInvoker.stream(eq(5L), any(), isNull(), isNull(), isNull(), any(), eq(true), eq(false)))
                .thenReturn(first, second);

        NativeAgentAuditContext ctx = new NativeAgentAuditContext();
        ctx.setInnerSupplementEnabled(true);
        ctx.setMaxInnerRounds(2);
        ctx.setChunkResolver(new NativeAgentAuditContext.ChunkResolver() {
            @Override
            public String resolve(AiAuditAnswerParser.ParsedAiAnswer parsed, Set<String> signatures) {
                return "### Foo\nvoid bar(){}";
            }
        });

        NativeAgentOutcome outcome = runtime.run(
                NativeAgentRequest.auditGraph(5L, "first prompt", null, null, null, ctx), null);

        assertEquals(2, outcome.getLlmCalls());
        assertTrue(outcome.getParsed() != null && outcome.getParsed().hasDefinitiveConclusion());
        verify(skillEngineInvoker, times(2)).stream(eq(5L), any(), isNull(), isNull(), isNull(), any(), eq(true), eq(false));
        verify(aiChatSessionService).persistUserDelta(eq(5L), contains("第 1 轮"));
    }

    @Test
    void consecutiveGuidanceStopsInnerLoop() {
        SkillEngineInvoker.EngineStreamOutcome needMore = new SkillEngineInvoker.EngineStreamOutcome();
        needMore.setFullAnswer("{\"is_vulnerable\":\"还不确定～\",\"status\":\"processing\","
                + "\"need_more_information\":true,\"requested_methods\":[]}");
        when(skillEngineInvoker.stream(eq(6L), any(), isNull(), isNull(), isNull(), any(), eq(true), eq(false)))
                .thenReturn(needMore);

        NativeAgentAuditContext ctx = new NativeAgentAuditContext();
        ctx.setInnerSupplementEnabled(true);
        ctx.setMaxInnerRounds(3);
        ctx.setChunkResolver(new NativeAgentAuditContext.ChunkResolver() {
            @Override
            public String resolve(AiAuditAnswerParser.ParsedAiAnswer parsed, Set<String> signatures) {
                return AuditPromptDefaults.EMPTY_REQUESTED_METHODS_GUIDANCE;
            }
        });

        NativeAgentOutcome outcome = runtime.run(
                NativeAgentRequest.auditGraph(6L, "p", null, null, null, ctx), null);

        assertEquals(2, outcome.getLlmCalls());
        verify(skillEngineInvoker, times(2)).stream(eq(6L), any(), isNull(), isNull(), isNull(), any(), eq(true), eq(false));
    }

    // ── TODO-224：每调用轮次预算覆盖（补码轮/段轮 turnsOverride） ──

    @Test
    void 轮次覆盖_override优先_零值回落全局配置() {
        NativeAgentAuditContext override = new NativeAgentAuditContext();
        override.setTurnsOverride(4);
        assertEquals(4, NativeAgentRuntime.effectiveAuditTurns(10, override), "覆盖优先于全局配置");
        assertEquals(10, NativeAgentRuntime.effectiveAuditTurns(10, new NativeAgentAuditContext()),
                "0=未覆盖回落全局（scene.audit.turns）");
        assertEquals(10, NativeAgentRuntime.effectiveAuditTurns(10, null), "无上下文回落全局");
        override.setTurnsOverride(-1); // setter 钳 ≥0
        assertEquals(10, NativeAgentRuntime.effectiveAuditTurns(10, override), "负值钳 0 后回落全局");
    }

    @Test
    void 墙钟联动_随轮次放大_零值禁用恒零() {
        // 深轮（10×300s=3000s）> 静态 1800s → 放大
        assertEquals(3_000_000L, NativeAgentRuntime.scaledAuditRunTimeoutMs(1800, 300, 10));
        // 浅轮（4×300s=1200s）< 1800s → 维持配置值（联动只放大不缩小）
        assertEquals(1_800_000L, NativeAgentRuntime.scaledAuditRunTimeoutMs(1800, 300, 4));
        // 显式禁用（0）恒 0——联动不得复活预算
        assertEquals(0L, NativeAgentRuntime.scaledAuditRunTimeoutMs(0, 300, 10));
        // 单轮帽 0/负 → 轮数项为 0，回落配置值
        assertEquals(1_800_000L, NativeAgentRuntime.scaledAuditRunTimeoutMs(1800, 0, 10));
    }
}
