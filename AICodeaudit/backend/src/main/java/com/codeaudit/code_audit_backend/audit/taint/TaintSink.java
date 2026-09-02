package com.codeaudit.code_audit_backend.audit.taint;

import lombok.Builder;
import lombok.Data;

/**
 * 污点汇聚点
 * 表示敏感操作
 */
@Data
@Builder
public class TaintSink {
    /**
     * 汇聚点类型
     */
    private SinkType type;

    /**
     * 操作名称
     */
    private String name;

    /**
     * 操作描述
     */
    private String description;

    /**
     * 代码位置
     */
    private CodeLocation location;

    /**
     * 风险级别
     */
    private Severity severity;

    /**
     * 汇聚点类型枚举
     */
    public enum SinkType {
        /**
         * SQL执行
         */
        SQL_EXECUTION,
        /**
         * 命令执行
         */
        COMMAND_EXECUTION,
        /**
         * 文件操作
         */
        FILE_OPERATION,
        /**
         * 网络请求
         */
        NETWORK_REQUEST,
        /**
         * 反序列化
         */
        DESERIALIZATION,
        /**
         * 日志记录
         */
        LOGGING,
        /**
         * 反射调用
         */
        REFLECTION,
        /**
         * 加密操作
         */
        ENCRYPTION,
        /**
         * 认证操作
         */
        AUTHENTICATION,
        /**
         * 授权操作
         */
        AUTHORIZATION,
        /**
         * 其他操作
         */
        OTHER
    }

    /**
     * 风险级别枚举
     */
    public enum Severity {
        /**
         * 低风险
         */
        LOW,
        /**
         * 中风险
         */
        MEDIUM,
        /**
         * 高风险
         */
        HIGH,
        /**
         * 严重风险
         */
        CRITICAL
    }
}
