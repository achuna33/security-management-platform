package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * S9 Phase B 会话桥：审计 PI 路径某一轮的会话历史种子（纯函数，零 LLM 调用）。
 * <p>
 * 编排器在调用运行时之前先把本轮 prompt 落库（带 [漏洞#id] 类短前缀），所以
 * {@code AuditChatHistoryReplayer.replayHistory} 的末条就是「刚落库的当前轮 prompt」——
 * 当前轮由循环自己追加，这条必须剔除，否则同一份 prompt 在一轮里出现两次。
 * <p>
 * 剔除判定只做内容比对，不依赖编排器的前缀格式：落库副本 = 当前 prompt 前加一段短标签、
 * 超长时被截到单条上限并尾注截断标记。末条不是当前轮（如未落库就调用）则原样保留。
 */
public final class AuditHistorySeed {

    /** {@code AuditChatHistoryReplayer#cap} 的截断标记（非载体消息超过单条字符上限时的尾注）。 */
    static final String TRUNCATION_MARKER = "\n...(历史截断)";
    /** 落库前缀上限：编排器加在当前轮 prompt 前的短标签（如 [漏洞#id][补码] ）远小于此值。 */
    static final int MAX_PERSIST_PREFIX_CHARS = 64;
    /**
     * 最短匹配长度：去掉前缀后剩余部分至少要有这么多字符与当前 prompt 开头逐字一致——
     * 防止上一轮消息的尾部恰好等于当前 prompt 开头而被误剔除（短 prompt 则要求整条相等）。
     */
    static final int MIN_MATCH_CHARS = 24;

    private AuditHistorySeed() {
    }

    /**
     * 某一轮的历史种子：回放历史剔除末尾的当前轮落库副本。返回新列表（不改入参）；空列表=无历史
     * （首轮，或历史里只有当前轮）。
     */
    public static List<AuditLlmMessage> forRound(List<AuditLlmMessage> replayed, String currentPrompt) {
        List<AuditLlmMessage> seed = replayed == null
                ? new ArrayList<AuditLlmMessage>() : new ArrayList<AuditLlmMessage>(replayed);
        if (!seed.isEmpty() && isPersistedCurrentPrompt(seed.get(seed.size() - 1), currentPrompt)) {
            seed.remove(seed.size() - 1);
        }
        return seed;
    }

    /** 该消息是否为当前轮 prompt 的落库副本（user 角色 + 去短前缀后是当前 prompt 的开头）。 */
    static boolean isPersistedCurrentPrompt(AuditLlmMessage message, String currentPrompt) {
        if (message == null || !AuditLlmMessage.ROLE_USER.equals(message.getRole())
                || !StringUtils.hasText(message.getContent()) || !StringUtils.hasText(currentPrompt)) {
            return false;
        }
        String body = stripTruncationMarker(message.getContent());
        String prompt = currentPrompt.trim();
        int minMatch = Math.min(prompt.length(), MIN_MATCH_CHARS);
        int maxPrefix = Math.min(MAX_PERSIST_PREFIX_CHARS, body.length());
        for (int prefix = 0; prefix <= maxPrefix; prefix++) {
            String rest = body.substring(prefix).trim();
            if (rest.length() >= minMatch && prompt.startsWith(rest)) {
                return true;
            }
        }
        return false;
    }

    private static String stripTruncationMarker(String content) {
        String text = content.trim();
        String marker = TRUNCATION_MARKER.trim();
        if (text.endsWith(marker)) {
            return text.substring(0, text.length() - marker.length()).trim();
        }
        return text;
    }
}
