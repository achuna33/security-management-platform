package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditChatHistoryReplayer;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * S9 Phase B 会话桥：审计 PI 路径跨轮会话记忆——开关开后以会话历史为种子（剔除编排器刚落库的
 * 当前轮副本），不再下发 system；上下文链断裂快速失败；开关关/首轮无历史=零漂移。
 */
@ExtendWith(MockitoExtension.class)
class NativeAgentRuntimeHistorySeedTest {

    private static final String PROMPT = "以下是补充的代码，请基于同一会话的调用链上下文继续审计并给出 JSON 结论。";
    private static final String CARRIER = "[漏洞#9] 首轮审计 prompt：调用链帧与源码载体";
    private static final String PREVIOUS_ANSWER =
            "{\"is_vulnerable\":\"还不确定\",\"status\":\"processing\",\"need_more_information\":true}";
    private static final String FINAL_ANSWER = "{\"is_vulnerable\":\"不是漏洞\",\"status\":\"success\"}";

    @Mock
    private SkillEngineInvoker skillEngineInvoker;

    @Mock
    private SupplementMethodService supplementMethodService;

    @Mock
    private RagRetriever ragRetriever;

    @Mock
    private AiChatSessionService aiChatSessionService;

    @Mock
    private AuditChatHistoryReplayer chatHistoryReplayer;

    @InjectMocks
    private NativeAgentRuntime runtime;

    @BeforeEach
    void enablePi() {
        ReflectionTestUtils.setField(runtime, "defaultInnerSupplement", true);
        ReflectionTestUtils.setField(runtime, "agentRuntime", "PI");
        ReflectionTestUtils.setField(runtime, "piEnabledForAudit", true);
        ReflectionTestUtils.setField(runtime, "auditAgentToolbox",
                new com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox());
        ReflectionTestUtils.setField(runtime, "auditSceneTurns", 3);
        ReflectionTestUtils.setField(runtime, "chatHistoryReplayer", chatHistoryReplayer);
    }

    private NativeAgentAuditContext auditContext() {
        NativeAgentAuditContext ctx = new NativeAgentAuditContext();
        ctx.setProjectId(7L);
        ctx.setDefectId(9L);
        ctx.setInnerSupplementEnabled(true);
        ctx.setMaxInnerRounds(2);
        return ctx;
    }

    private final List<List<AuditLlmMessage>> sent = new ArrayList<List<AuditLlmMessage>>();

    /** 模型一轮直接给终局；返回实际发给模型的消息（调用时刻的快照——循环会继续往原列表追加）。 */
    private List<AuditLlmMessage> runAndCaptureSent() {
        AuditLlmResult turn = new AuditLlmResult();
        turn.setFullAnswer(FINAL_ANSWER);
        turn.setPromptTokens(100L);
        turn.setCompletionTokens(20L);
        stubTurn(turn);

        NativeAgentOutcome outcome = runtime.run(
                NativeAgentRequest.auditGraph(7L, PROMPT, null, null, null, auditContext()), null);

        assertTrue(outcome.hasAnswer());
        assertEquals(1, sent.size());
        return sent.get(0);
    }

    @SuppressWarnings("unchecked")
    private void stubTurn(AuditLlmResult turn) {
        when(skillEngineInvoker.completeTurn(any(), any(), isNull(), anyBoolean(),
                isNull(), isNull(), isNull())).thenAnswer(invocation -> {
            sent.add(new ArrayList<AuditLlmMessage>((List<AuditLlmMessage>) invocation.getArgument(0)));
            return turn;
        });
    }

    private static String roles(List<AuditLlmMessage> messages) {
        StringBuilder sb = new StringBuilder();
        for (AuditLlmMessage message : messages) {
            sb.append(sb.length() == 0 ? "" : ",").append(message.getRole());
        }
        return sb.toString();
    }

    @Test
    void 开关关闭_不回放历史_消息仍是system加user() {
        List<AuditLlmMessage> sent = runAndCaptureSent();

        assertEquals("system,user", roles(sent));
        assertEquals(PROMPT, sent.get(0).getContent());
        assertEquals(PROMPT, sent.get(1).getContent());
        verify(chatHistoryReplayer, never()).replayHistory(any());
        verify(chatHistoryReplayer, never()).inspectContextChain(any());
    }

    @Test
    void 开关开启且历史含载体与上轮答案_发送历史种子加当前prompt_不再下发system() {
        ReflectionTestUtils.setField(runtime, "agentHistorySeedEnabled", true);
        // 编排器调用前已把本轮 prompt 落库（带短前缀）——回放历史的末条就是它
        when(chatHistoryReplayer.replayHistory(7L)).thenReturn(Arrays.asList(
                AuditLlmMessage.user(CARRIER),
                AuditLlmMessage.assistant(PREVIOUS_ANSWER),
                AuditLlmMessage.user("[漏洞#9][补码] " + PROMPT)));
        when(chatHistoryReplayer.inspectContextChain(7L))
                .thenReturn(new AuditChatHistoryReplayer.ContextChainReport());

        List<AuditLlmMessage> sent = runAndCaptureSent();

        assertEquals("user,assistant,user", roles(sent), "无 system（不出现在对话中段），末条是当前轮 prompt");
        assertEquals(CARRIER, sent.get(0).getContent());
        assertEquals(PREVIOUS_ANSWER, sent.get(1).getContent());
        assertEquals(PROMPT, sent.get(2).getContent());
        verify(chatHistoryReplayer).inspectContextChain(7L);
    }

    @Test
    void 历史里只有当前轮落库副本_视为无历史_维持现状() {
        ReflectionTestUtils.setField(runtime, "agentHistorySeedEnabled", true);
        when(chatHistoryReplayer.replayHistory(7L)).thenReturn(Collections.singletonList(
                AuditLlmMessage.user("[漏洞#9] " + PROMPT)));

        List<AuditLlmMessage> sent = runAndCaptureSent();

        assertEquals("system,user", roles(sent));
        verify(chatHistoryReplayer, never()).inspectContextChain(any());
    }

    @Test
    void 首轮无历史_零漂移() {
        ReflectionTestUtils.setField(runtime, "agentHistorySeedEnabled", true);
        when(chatHistoryReplayer.replayHistory(7L)).thenReturn(
                Collections.<AuditLlmMessage>emptyList());

        assertEquals("system,user", roles(runAndCaptureSent()));
    }

    @Test
    void 上下文链断裂_快速失败且零模型调用() {
        ReflectionTestUtils.setField(runtime, "agentHistorySeedEnabled", true);
        when(chatHistoryReplayer.replayHistory(7L)).thenReturn(Arrays.asList(
                AuditLlmMessage.user(CARRIER), AuditLlmMessage.assistant(PREVIOUS_ANSWER)));
        AuditChatHistoryReplayer.ContextChainReport broken = new AuditChatHistoryReplayer.ContextChainReport();
        ReflectionTestUtils.setField(broken, "intact", false);
        ReflectionTestUtils.setField(broken, "reason", "CONTEXT_VERSION_REGRESSION(2->1)");
        when(chatHistoryReplayer.inspectContextChain(7L)).thenReturn(broken);

        NativeAgentOutcome outcome = runtime.run(
                NativeAgentRequest.auditGraph(7L, PROMPT, null, null, null, auditContext()), null);

        assertEquals(ErrorCode.AUDIT_CONTEXT_INCOMPLETE.getCode(), outcome.getErrorCode());
        assertFalse(outcome.hasAnswer());
        assertTrue(outcome.getError().contains("CONTEXT_VERSION_REGRESSION(2->1)"));
        verify(skillEngineInvoker, never()).completeTurn(any(), any(), any(), anyBoolean(),
                any(), any(), any());
    }

    @Test
    void 历史回放异常_按无历史继续_不中断审计() {
        ReflectionTestUtils.setField(runtime, "agentHistorySeedEnabled", true);
        when(chatHistoryReplayer.replayHistory(7L)).thenThrow(new RuntimeException("db down"));

        assertEquals("system,user", roles(runAndCaptureSent()));
    }

    @Test
    void 请求自带seedMessages_优先于会话历史() {
        ReflectionTestUtils.setField(runtime, "agentHistorySeedEnabled", true);
        when(chatHistoryReplayer.replayHistory(7L)).thenReturn(
                Collections.singletonList(AuditLlmMessage.user(CARRIER)));
        AuditLlmMessage explicit = AuditLlmMessage.assistant("显式传入的种子");
        AuditLlmResult turn = new AuditLlmResult();
        turn.setFullAnswer(FINAL_ANSWER);
        stubTurn(turn);

        runtime.run(NativeAgentRequest.auditGraph(7L, PROMPT, null, null, null, auditContext())
                .withSeedMessages(Collections.singletonList(explicit)), null);

        assertEquals(1, sent.size());
        assertEquals("assistant,user", roles(sent.get(0)));
        assertEquals("显式传入的种子", sent.get(0).get(0).getContent());
        // 会话历史没有发送——不对它做链校验
        verify(chatHistoryReplayer, never()).inspectContextChain(any());
    }
}
