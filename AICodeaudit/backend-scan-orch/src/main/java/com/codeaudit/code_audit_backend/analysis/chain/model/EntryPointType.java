package com.codeaudit.code_audit_backend.analysis.chain.model;

/** 入口类型：等价类键的入口族维度（HTTP_ROUTE 曝光优先级最高，供代表元选择）。 */
public enum EntryPointType {
    HTTP_ROUTE,
    MQ_LISTENER,
    CRON,
    CLI,
    RPC,
    /** 图内内部调用（S3 枚举中 entry=INTERNAL 即断链断点，S4 修边对象）。 */
    INTERNAL,
    UNKNOWN
}
