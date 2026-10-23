package com.codeaudit.code_audit_backend.audit.ai.agentloop;

/**
 * W0/TODO-165：取消信号专用异常——取消必须穿透一切兜底/重试，不得触发任何新的 LLM 调用。
 * <p>
 * 此前取消以裸 {@code RuntimeException("AUDIT_CANCELLED")} 表达，会被
 * {@code NativeAgentRuntime.runViaAgentGraph} 的 {@code catch (Exception)} 吞掉后
 * 整单回退 NATIVE 手卷内循环重跑——用户点取消反而多付一次模型调用。
 * 引入本类型后，兜底 catch 必须先放行本异常（rethrow），由编排器在
 * {@code nativeAgentRuntime.run} 调用点统一转 {@code AuditOneResult.failed(AUDIT_CANCELLED)}。
 */
public class AgentCancelledException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public AgentCancelledException(String message) {
        super(message);
    }

    public AgentCancelledException(String message, Throwable cause) {
        super(message, cause);
    }
}
