package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S9/TODO-077 Phase C：三态开关场景翻转语义、影子对照（契约等价四维）、
 * 会话种子（历史→消息列表）与取消桥数据面。
 */
class PhaseCContractTest {

    // ------------------------------------------------------------------
    // 影子对照
    // ------------------------------------------------------------------

    private static NativeAgentOutcome outcome(String answer, String errorCode) {
        NativeAgentOutcome o = new NativeAgentOutcome();
        o.setFullAnswer(answer);
        o.setErrorCode(errorCode);
        if (answer != null) {
            o.setParsed(AiAuditAnswerParser.parse(answer));
        }
        return o;
    }

    @Test
    void 影子对照_契约等价通过_schema与错误码一致() {
        String answer = "{\"isVulnerable\":\"存在漏洞！\",\"propagationPath\":\"a→b\"}";
        ShadowComparison.ComparisonResult result = ShadowComparison.compare(
                outcome(answer, null), outcome(answer, null), 1000, 1200);
        assertTrue(result.schemaBothValid);
        assertTrue(result.errorCodesEqual);
        assertEquals(1000, result.nativeMs);
        assertEquals(1200, result.piMs);
        assertEquals(Boolean.TRUE, result.detail.get("contractEquivalent"));
    }

    @Test
    void 影子对照_错误码不一致即不等价_时延偏差如实() {
        ShadowComparison.ComparisonResult result = ShadowComparison.compare(
                outcome("{\"isVulnerable\":\"存在漏洞！\"}", null),
                outcome(null, "RATE_LIMIT"), 800, 300);
        assertFalse(result.errorCodesEqual);
        assertEquals(Boolean.FALSE, result.detail.get("contractEquivalent"));
        assertEquals(Long.valueOf(-500L), result.detail.get("latencyDeltaMs"));
    }

    @Test
    void 影子对照_null结局_错误码填充() {
        ShadowComparison.ComparisonResult result = ShadowComparison.compare(
                null, null, 0, 0);
        assertEquals("NULL_OUTCOME", result.nativeErrorCode);
        assertEquals("NULL_OUTCOME", result.piErrorCode);
        assertTrue(result.errorCodesEqual);
    }

    // ------------------------------------------------------------------
    // 场景策略三态语义（Phase C 场景翻转的机制基础）
    // ------------------------------------------------------------------

    @Test
    void 场景翻转_audit默认开_chat_report默认关_逐场景推进() {
        PiScenePolicy audit = PiScenePolicy.forScene(NativeAgentRequest.Scene.AUDIT, 3);
        assertTrue(audit.toolsEnabled()); // audit 先翻转（有链契约兜底最可观测）
        PiScenePolicy chat = PiScenePolicy.forScene(NativeAgentRequest.Scene.CHAT, 3);
        assertTrue(chat.singleTurn()); // chat 后翻转（单轮零工具）
        PiScenePolicy report = PiScenePolicy.forScene(NativeAgentRequest.Scene.REPORT, 3);
        assertTrue(report.singleTurn()); // report 最后
    }

    // ------------------------------------------------------------------
    // 会话种子
    // ------------------------------------------------------------------

    @Test
    void 会话种子_历史轮转消息列表_空态安全() {
        List<SessionSeed.HistoryTurn> turns = new ArrayList<SessionSeed.HistoryTurn>();
        turns.add(SessionSeed.HistoryTurn.builder()
                .userPrompt("审一下这个漏洞").assistantAnswer("{\"isVulnerable\":\"需要人工复核\"}").build());
        turns.add(SessionSeed.HistoryTurn.builder()
                .userPrompt("补码后再审").assistantAnswer("{\"isVulnerable\":\"存在漏洞！\"}").build());
        // 半轮（只有 user）
        turns.add(SessionSeed.HistoryTurn.builder().userPrompt("追问").build());

        SessionSeed seed = SessionSeed.builder().turns(turns).build();
        List<AuditLlmMessage> messages = seed.toMessages();
        assertEquals(5, messages.size()); // 2×2 + 1（半轮只出 user）
        assertEquals("user", messages.get(0).getRole());
        assertEquals("assistant", messages.get(1).getRole());
        assertEquals("追问", messages.get(4).getContent());

        // 空态
        assertTrue(SessionSeed.empty().toMessages().isEmpty());
        // null 轮安全
        SessionSeed withNull = SessionSeed.builder().turns(Arrays.asList(
                (SessionSeed.HistoryTurn) null)).build();
        assertTrue(withNull.toMessages().isEmpty());
    }
}
