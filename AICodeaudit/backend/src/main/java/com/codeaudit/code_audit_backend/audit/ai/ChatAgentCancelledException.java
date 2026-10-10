package com.codeaudit.code_audit_backend.audit.ai;

/**
 * chat Agent 工具循环被用户取消（轮次边界检出 ChatAgentCancelRegistry 置位）。
 * controller 捕获后按「已取消」语义收口：落库已有部分内容 + complete 事件携带 cancelled=true，
 * 不走模型错误文案。
 */
public class ChatAgentCancelledException extends RuntimeException {

    public ChatAgentCancelledException(String message) {
        super(message);
    }
}
