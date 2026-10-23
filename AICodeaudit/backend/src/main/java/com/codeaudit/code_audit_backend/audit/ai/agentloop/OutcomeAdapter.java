package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * S9/TODO-077 Phase B：OutcomeAdapter——把公共循环的逐轮 AuditLlmResult
 * 映射到 {@link NativeAgentOutcome} 门面契约（fullAnswer/fullThinking/error/errorCode/model）。
 * <p>
 * 双通道收束：final-turn 收割（末轮文本即答案）+ emit_answer 显式工具（工具调用名
 * emit_answer 的参数即最终答案——PHASE B 双保险，与 PiAgentLoop submit_findings 同构但
 * 不依赖 AI_MEM 的 finding 解析器）。
 */
public final class OutcomeAdapter {

    private OutcomeAdapter() {
    }

    public static final String EMIT_ANSWER_TOOL = "emit_answer";

    /**
     * @param messages 全部对话轮次（含 user/assistant/tool 消息）
     * @param lastResult 末轮模型返回
     * @param emitAnswerArgs emit_answer 工具调用参数（可为 null——final-turn 收割通道）
     */
    public static NativeAgentOutcome toOutcome(List<AuditLlmMessage> messages,
                                               AuditLlmResult lastResult,
                                               String emitAnswerArgs,
                                               int llmCalls) {
        NativeAgentOutcome outcome = new NativeAgentOutcome();
        outcome.setLlmCalls(llmCalls);
        if (lastResult == null) {
            outcome.setError("模型未返回响应");
            outcome.setErrorCode("EMPTY_RESPONSE");
            return outcome;
        }
        outcome.setModel(lastResult.getModel());

        // 错误通道
        if (StringUtils.hasText(lastResult.getError())) {
            outcome.setError(lastResult.getError());
            outcome.setErrorCode(lastResult.getErrorCode());
            // 错误但有部分文本：仍回传文本供前端展示
            if (StringUtils.hasText(lastResult.getFullAnswer())) {
                outcome.setFullAnswer(lastResult.getFullAnswer());
            }
            return outcome;
        }
        if (lastResult.isTimedOut()) {
            outcome.setError("模型响应超时");
            // W3/TODO-168：超时但已有部分文本——不再整轮丢弃。标 TIMEOUT_PARTIAL 并保留
            // 半截答案/思考/解析结果，处置按失败分类矩阵（AgentFailureClassifier）转
            // 「需要人工复核」，而非让编排器按无产出失败重派烧钱
            if (StringUtils.hasText(lastResult.getFullAnswer())) {
                outcome.setErrorCode(AgentFailureClassifier.CODE_TIMEOUT_PARTIAL);
                outcome.setFullAnswer(lastResult.getFullAnswer());
                outcome.setFullThinking(lastResult.getFullThinking());
                outcome.setParsed(AiAuditAnswerParser.parse(lastResult.getFullAnswer()));
            } else {
                outcome.setErrorCode(AgentFailureClassifier.CODE_TIMEOUT);
            }
            return outcome;
        }

        // 通道 1：emit_answer 显式工具（优先——模型明确声明这是最终答案）
        if (StringUtils.hasText(emitAnswerArgs)) {
            outcome.setFullAnswer(emitAnswerArgs);
            outcome.setFullThinking(lastResult.getFullThinking());
            outcome.setParsed(AiAuditAnswerParser.parse(emitAnswerArgs));
            return outcome;
        }

        // 通道 2：final-turn 收割（末轮 content 即答案）
        String answer = lastResult.getFullAnswer();
        if (!StringUtils.hasText(answer) && lastResult.getToolCalls() != null) {
            // 末轮只有 toolCalls 无 content：回看最后一个带 content 的 assistant 轮
            answer = lastAssistantContent(messages);
        }
        outcome.setFullAnswer(answer);
        outcome.setFullThinking(lastResult.getFullThinking());
        if (StringUtils.hasText(answer)) {
            outcome.setParsed(AiAuditAnswerParser.parse(answer));
        }
        return outcome;
    }

    /** 回看助手消息中最新的非空 content（跳过纯 tool_call 轮）。 */
    private static String lastAssistantContent(List<AuditLlmMessage> messages) {
        if (messages == null) {
            return null;
        }
        List<AuditLlmMessage> reversed = new ArrayList<AuditLlmMessage>(messages);
        java.util.Collections.reverse(reversed);
        for (AuditLlmMessage message : reversed) {
            if ("assistant".equals(message.getRole()) && StringUtils.hasText(message.getContent())) {
                return message.getContent();
            }
        }
        return null;
    }
}
