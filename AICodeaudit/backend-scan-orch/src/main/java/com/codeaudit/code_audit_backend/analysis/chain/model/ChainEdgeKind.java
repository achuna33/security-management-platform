package com.codeaudit.code_audit_backend.analysis.chain.model;

/**
 * 调用边类型：静态分析可知的边语义。边类型是边的注解，不参与 chainId 身份
 * （同一条路径无论 STATIC_CALL 还是 DYNAMIC_DISPATCH，链身份相同）。
 */
public enum ChainEdgeKind {
    STATIC_CALL,
    DYNAMIC_DISPATCH,
    REFLECTION,
    ROUTE_BINDING,
    CALLBACK_REG,
    STORAGE_MEDIATED,
    EVAL_INCLUDE,
    AGENT_INFERRED,
    /** 存量链快照未携带边语义时的占位（S1 适配器默认值）。 */
    UNKNOWN
}
