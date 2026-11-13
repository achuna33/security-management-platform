package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;

import java.util.ArrayList;
import java.util.List;

/**
 * W2/TODO-167：载体保护式上下文压缩——超窗时把中段替换为结构化摘要。
 * <p>
 * 保留（逐字）：system 消息、首条 user 消息（审计 prompt 载体——调用链/规则/Sink 都在
 * 其中，对齐 {@code AuditChatHistoryReplayer} 的载体不裁剪纪律）、最近 K 条消息。
 * 中段（载体之后、近窗之前）替换为一条 user 角色的结构化摘要：assistant 一行元数据、
 * tool 消息优先提取结构骨架（方法签名/调用对/receiptId 收据——{@link ToolSkeletonExtractor}），
 * 无锚点回落一行元数据；整段摘要受 {@link #DIGEST_TOTAL_MAX_CHARS} 总预算钳制。
 * <p>
 * 协议安全：压缩边界必须落在 user/system 消息上——OpenAI 兼容协议要求 tool 消息
 * 紧跟其 assistant(toolCalls) 消息，若边界切在工具组中间会产生悬空 toolCallId。
 * 因此 kept 近窗的起点向前扩展到最近的 user 消息为止。
 */
public final class ContextCompactor {

    /** 摘要每轮的一行上限（摘要自身不得成为新的膨胀源）。 */
    private static final int DIGEST_LINE_MAX_CHARS = 200;
    /** 整段摘要总预算（骨架提取升级后防摘要自身膨胀：超限截断并列出截断标记）。 */
    static final int DIGEST_TOTAL_MAX_CHARS = 6000;

    /** 默认近窗保留条数（Governor/Runner 共用）。 */
    public static final int DEFAULT_KEEP_RECENT = 3;

    private final int keepRecent;

    public ContextCompactor(int keepRecent) {
        this.keepRecent = Math.max(2, keepRecent);
    }

    /**
     * 原地压缩（当 messages 估算超窗时调用）。
     *
     * @return true=发生了压缩（消息数减少）；false=窗口内无需压缩
     */
    public boolean compactIfNeeded(List<AuditLlmMessage> messages, ContextBudgetLedger ledger) {
        if (messages == null || messages.size() <= keepRecent + 2 || ledger == null) {
            return false;
        }
        if (!ledger.needsCompaction(messages)) {
            return false;
        }
        return doCompact(messages, ledger);
    }

    /**
     * 强制压缩——Provider 已权威判定上下文超长（CONTEXT_TOO_LONG）时跳过本地估算门：
     * chars/4 启发式可能低估（校准滞后/新会话首窗），此时仍须做载体保护压缩后重试。
     *
     * @return true=发生了压缩（消息数减少）；false=无中段可压缩（近窗已贴住载体）
     */
    public boolean forceCompact(List<AuditLlmMessage> messages) {
        if (messages == null || messages.size() <= keepRecent + 2) {
            return false;
        }
        return doCompact(messages, null);
    }

    private boolean doCompact(List<AuditLlmMessage> messages, ContextBudgetLedger ledger) {
        int firstUser = indexOfType(messages, AuditLlmMessage.ROLE_USER, 0);
        if (firstUser < 0) {
            return false; // 无载体（异常形态）：不压缩，交由 Provider 报错
        }
        // kept 近窗起点：从 size-keepRecent 向前扩展到 user/system 边界（协议安全）
        int keptStart = Math.max(firstUser + 1, messages.size() - keepRecent);
        while (keptStart > firstUser + 1 && !isSafeBoundary(messages.get(keptStart))) {
            keptStart--;
        }
        if (keptStart <= firstUser + 1) {
            return false; // 载体之后没有可压缩的中段（近窗已贴住载体）
        }
        List<AuditLlmMessage> compacted = new ArrayList<AuditLlmMessage>(keptStart + 2);
        for (int i = 0; i <= firstUser; i++) {
            compacted.add(messages.get(i)); // system + 首条 user 载体逐字保留
        }
        compacted.add(AuditLlmMessage.user(digest(messages, firstUser + 1, keptStart)));
        for (int i = keptStart; i < messages.size(); i++) {
            compacted.add(messages.get(i)); // 近窗逐字保留
        }
        messages.clear();
        messages.addAll(compacted);
        if (ledger != null) {
            ledger.incrementCompaction();
        }
        return true;
    }

    /** 安全边界：user 或 system 消息处（切在此处不会产生悬空 tool 消息）。 */
    private static boolean isSafeBoundary(AuditLlmMessage message) {
        return message != null && (AuditLlmMessage.ROLE_USER.equals(message.getRole())
                || AuditLlmMessage.ROLE_SYSTEM.equals(message.getRole()));
    }

    private static int indexOfType(List<AuditLlmMessage> messages, String role, int from) {
        for (int i = from; i < messages.size(); i++) {
            AuditLlmMessage message = messages.get(i);
            if (message != null && role.equals(message.getRole())) {
                return i;
            }
        }
        return -1;
    }

    /** 中段结构化摘要：assistant 一行元数据、tool 优先结构骨架（无锚点回落元数据行），总预算钳制。 */
    static String digest(List<AuditLlmMessage> messages, int from, int toExclusive) {
        StringBuilder sb = new StringBuilder();
        sb.append("【上下文压缩】以下为此前 ").append(toExclusive - from)
                .append(" 条中间对话的结构化摘要（原文已省略；覆盖事实以工具收据为准）：\n");
        boolean budgetCut = false;
        for (int i = from; i < toExclusive; i++) {
            AuditLlmMessage message = messages.get(i);
            if (message == null) {
                continue;
            }
            String block = describeBlock(message, i);
            if (sb.length() + block.length() + 1 > DIGEST_TOTAL_MAX_CHARS) {
                budgetCut = true;
                break;
            }
            sb.append(block).append('\n');
        }
        if (budgetCut) {
            sb.append("…（摘要总预算 ").append(DIGEST_TOTAL_MAX_CHARS)
                    .append(" 字符耗尽，其余中段消息未列出）\n");
        }
        sb.append("请基于以上摘要与后续逐字消息继续审计；不要重复请求已摘要的代码。");
        return sb.toString();
    }

    /**
     * 单条消息的摘要块：tool 消息先提取结构骨架（签名/调用对/收据引用），无锚点回落
     * 一行元数据（保留「返回 N 字符」措辞——观测面依赖此规模描述）。
     */
    private static String describeBlock(AuditLlmMessage message, int index) {
        String header = "[" + (index + 1) + "] " + describe(message);
        if (header.length() > DIGEST_LINE_MAX_CHARS) {
            header = header.substring(0, DIGEST_LINE_MAX_CHARS) + "…";
        }
        if (!AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
            return header;
        }
        String skeleton = ToolSkeletonExtractor.extract(message.getName(), message.getContent(),
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        if (skeleton == null) {
            return header;
        }
        StringBuilder sb = new StringBuilder(header).append(" 骨架：");
        for (String line : skeleton.split("\n", -1)) {
            sb.append("\n  ").append(line);
        }
        return sb.toString();
    }

    private static String describe(AuditLlmMessage message) {
        int chars = message.getContent() == null ? 0 : message.getContent().length();
        if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
            return "tool " + (message.getName() != null ? message.getName() : "unknown")
                    + " 返回 " + chars + " 字符";
        }
        if (message.hasToolCalls()) {
            StringBuilder names = new StringBuilder();
            for (int i = 0; i < message.getToolCalls().size(); i++) {
                if (i > 0) {
                    names.append(',');
                }
                Object call = message.getToolCalls().get(i);
                names.append(call != null && call instanceof com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall
                        ? ((com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall) call).getName() : "?");
            }
            return "assistant 请求工具 " + names + "（正文 " + chars + " 字符）";
        }
        return message.getRole() + " 消息 " + chars + " 字符";
    }
}
