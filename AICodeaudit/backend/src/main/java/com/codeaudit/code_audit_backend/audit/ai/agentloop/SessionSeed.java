package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import lombok.Builder;
import lombok.Value;

import java.util.ArrayList;
import java.util.List;

/**
 * S9/TODO-077 Phase B 残留：会话种子——把历史对话轮（user/assistant 对）
 * 转为 AuditLlmMessage 列表，作为 AgentGraphRunner 的 seedMessages
 * （PHASE B 会话桥：AiChatSession 历史→消息列表→公共循环上下文）。
 * <p>
 * 旧 Dify conversationId 已废弃；历史回放走本桥——同构于 AI_MEM 的
 * conversation 消息列表重放，但适配审计场景的双轮（prompt→answer）粒度。
 */
@Value
@Builder
public class SessionSeed {

    /** 历史 user/assistant 对话对（按时间序）。 */
    List<HistoryTurn> turns;

    @Value
    @Builder
    public static class HistoryTurn {
        String userPrompt;
        String assistantAnswer;
    }

    public List<AuditLlmMessage> toMessages() {
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        if (turns != null) {
            for (HistoryTurn turn : turns) {
                if (turn == null) {
                    continue;
                }
                if (turn.getUserPrompt() != null && !turn.getUserPrompt().trim().isEmpty()) {
                    messages.add(AuditLlmMessage.user(turn.getUserPrompt()));
                }
                if (turn.getAssistantAnswer() != null && !turn.getAssistantAnswer().trim().isEmpty()) {
                    messages.add(AuditLlmMessage.assistant(turn.getAssistantAnswer()));
                }
            }
        }
        return messages;
    }

    /** 空会话。 */
    public static SessionSeed empty() {
        return SessionSeed.builder().turns(new ArrayList<HistoryTurn>()).build();
    }
}
