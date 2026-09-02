package com.codeaudit.code_audit_backend.audit.ai.engine;

/**
 * 技能引擎 LLM 传输 SPI：SKILL 模式下由协议适配器实现，DIFY 模式无需本接口
 * （Orchestrator 直接走既有 DifyStreamClient）。
 * <p>
 * 实现约定：异步提交、立即返回句柄；增量经回调抛出；结果在 {@link #sendBlocking} 聚合返回。
 */
public interface AuditLlmClient {

    LlmProtocol protocol();

    /**
     * 阻塞式流式调用（内部异步读流，阻塞至完成/超时/取消），增量经 callback 实时抛出。
     * 便于编排层沿用「latch 等待 + 超时 cancel」之外，也简化集成调用。
     */
    AuditLlmResult sendBlocking(AuditLlmRequest request, AuditLlmStreamCallback callback);
}
