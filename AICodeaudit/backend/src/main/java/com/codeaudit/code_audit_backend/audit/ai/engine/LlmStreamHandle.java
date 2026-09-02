package com.codeaudit.code_audit_backend.audit.ai.engine;

/** 流式调用句柄：用于总超时后主动断流（对齐 DifyStreamClient.StreamHandle 语义）。 */
public interface LlmStreamHandle {

    /** 断开连接并终止读取线程；幂等。 */
    void cancel();
}
