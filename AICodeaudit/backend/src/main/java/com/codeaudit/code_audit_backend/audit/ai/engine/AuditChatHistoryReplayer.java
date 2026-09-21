package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * SKILL 模式会话历史回放：从 ai_chat_messages 取最近 N 条 user/assistant 消息组装 messages，
 * 替代 Dify 服务端会话（多轮补码/分段/结构化修复依赖同一会话上下文）。
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class AuditChatHistoryReplayer {

    private final AiChatMessageRepository aiChatMessageRepository;

    /** 回放的最大消息条数 */
    @Value("${ai.audit.skill-history-max-messages:12}")
    private int maxMessages;

    /** 单条消息回放字符上限 */
    @Value("${ai.audit.skill-history-max-chars-per-message:6000}")
    private int maxCharsPerMessage;

    /** 上下文链检查结果（§4.2：多轮 SEGMENTED 后判定调用链是否仍完整可续）。 */
    public static final class ContextChainReport {
        private boolean intact = true;
        private String reason = "";
        private int contextVersions;
        private String lastMode = "";

        public boolean isIntact() {
            return intact;
        }

        public String getReason() {
            return reason;
        }

        public int getContextVersions() {
            return contextVersions;
        }

        public String getLastMode() {
            return lastMode;
        }
    }

    /**
     * §4.2/§5.5 上下文链校验：
     * ① 各轮 contextVersion 单调不减（回退视为跨实例/重置污染）；
     * ② 当前预算下回放首条仍为会话首条 user 消息（调用链载体未被裁剪）。
     * 破链时调用方必须快速失败 AUDIT_CONTEXT_INCOMPLETE，不允许带残缺调用链继续增量补码。
     */
    public ContextChainReport inspectContextChain(Long sessionId) {
        ContextChainReport report = new ContextChainReport();
        if (sessionId == null) {
            return report;
        }
        try {
            List<AiChatMessage> all = aiChatMessageRepository
                    .findBySessionIdOrderByMessageTimeAscIdAsc(sessionId);
            if (all == null || all.isEmpty()) {
                return report;
            }
            Integer lastVersion = null;
            String firstUserContent = null;
            for (AiChatMessage message : all) {
                if (!AuditLlmMessage.ROLE_USER.equalsIgnoreCase(message.getRole())) {
                    continue;
                }
                if (firstUserContent == null && StringUtils.hasText(message.getContent())) {
                    firstUserContent = message.getContent();
                }
                String metaJson = message.getContextMetadataJson();
                if (!StringUtils.hasText(metaJson)) {
                    continue;
                }
                try {
                    com.alibaba.fastjson2.JSONObject meta =
                            com.alibaba.fastjson2.JSONObject.parseObject(metaJson);
                    String mode = meta.getString("mode");
                    if (StringUtils.hasText(mode)) {
                        report.lastMode = mode;
                    }
                    Integer version = meta.getInteger("contextVersion");
                    if (version != null) {
                        report.contextVersions++;
                        if (lastVersion != null && version < lastVersion) {
                            report.intact = false;
                            report.reason = "CONTEXT_VERSION_REGRESSION(" + lastVersion + "->" + version + ")";
                            return report;
                        }
                        lastVersion = version;
                    }
                } catch (Exception ignored) {
                    // 元数据损坏按无元数据处理
                }
            }
            if (firstUserContent != null) {
                List<AuditLlmMessage> replayed = replayHistory(sessionId);
                boolean carrierRetained = !replayed.isEmpty()
                        && AuditLlmMessage.ROLE_USER.equals(replayed.get(0).getRole())
                        && firstUserContent.equals(replayed.get(0).getContent());
                if (!carrierRetained) {
                    report.intact = false;
                    report.reason = "CALL_CHAIN_CARRIER_TRUNCATED";
                }
            }
            return report;
        } catch (Exception e) {
            log.warn("上下文链检查失败 sessionId={}: {}", sessionId, e.getMessage());
            return report;
        }
    }

    /**
     * 组装请求消息：回放历史 + 本轮 user prompt（置于末尾）。
     */
    public List<AuditLlmMessage> buildMessages(Long sessionId, String prompt) {
        List<AuditLlmMessage> messages = new ArrayList<>();
        List<AuditLlmMessage> history = replayHistory(sessionId);
        messages.addAll(history);
        messages.add(AuditLlmMessage.user(prompt != null ? prompt : ""));
        return messages;
    }

    /** 最近 N 条可回放消息（user/assistant、跳过 error/system），按时间升序返回。 */
    public List<AuditLlmMessage> replayHistory(Long sessionId) {
        List<AuditLlmMessage> result = new ArrayList<>();
        if (sessionId == null) {
            return result;
        }
        try {
            List<AiChatMessage> all = aiChatMessageRepository
                    .findBySessionIdOrderByMessageTimeAscIdAsc(sessionId);
            if (all == null || all.isEmpty()) {
                return result;
            }
            List<AuditLlmMessage> usable = new ArrayList<>();
            for (AiChatMessage message : all) {
                String role = message.getRole();
                String content = message.getContent();
                if (!StringUtils.hasText(role) || !StringUtils.hasText(content)) {
                    continue;
                }
                // 落库的 error/系统类消息不回放，避免污染对话
                if ("error".equalsIgnoreCase(message.getCategory() == null ? "" : message.getCategory())) {
                    continue;
                }
                if (AuditLlmMessage.ROLE_USER.equalsIgnoreCase(role)) {
                    // §4.2：首条 user 消息是调用链载体，回放必须逐字保留——
                    // inspectContextChain 以落库原文全文相等校验，cap() 会截断载体导致每次审计快速失败
                    boolean isCarrier = usable.isEmpty();
                    usable.add(AuditLlmMessage.user(isCarrier ? content : cap(content)));
                } else if (AuditLlmMessage.ROLE_ASSISTANT.equalsIgnoreCase(role)) {
                    usable.add(AuditLlmMessage.assistant(cap(content)));
                }
            }
            // §4.2 优先保留：首条 user 消息是调用链载体，截断时不得丢弃；被裁剪中段以占位摘要替代
            int from = Math.max(0, usable.size() - maxMessages);
            if (from > 0 && AuditLlmMessage.ROLE_USER.equals(usable.get(0).getRole())
                    && maxMessages >= 3) {
                result.add(usable.get(0));
                result.add(AuditLlmMessage.user("（中间 " + from
                        + " 条历史已按预算裁剪；完整调用链与漏洞事实以上方首轮为准）"));
                result.addAll(usable.subList(usable.size() - (maxMessages - 2), usable.size()));
            } else {
                result.addAll(usable.subList(from, usable.size()));
            }
        } catch (Exception e) {
            log.warn("会话历史回放失败 sessionId={}: {}", sessionId, e.getMessage());
        }
        return result;
    }

    private String cap(String content) {
        String text = content.trim();
        if (text.length() <= maxCharsPerMessage) {
            return text;
        }
        return text.substring(0, maxCharsPerMessage) + "\n...(历史截断)";
    }
}
