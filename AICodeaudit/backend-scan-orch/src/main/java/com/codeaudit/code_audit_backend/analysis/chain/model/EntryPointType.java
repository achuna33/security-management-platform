package com.codeaudit.code_audit_backend.analysis.chain.model;

import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/** 入口类型：等价类键的入口族维度（HTTP_ROUTE 曝光优先级最高，供代表元选择）。 */
public enum EntryPointType {
    HTTP_ROUTE,
    MQ_LISTENER,
    CRON,
    CLI,
    RPC,
    /** 图内内部调用（S3 枚举中 entry=INTERNAL 即断链断点，S4 修边对象）。 */
    INTERNAL,
    UNKNOWN;

    /**
     * worker 链 entry.type / 路由表 method → 入口族。枚举名直接命中；语义上已有归属族、但没有独立枚举值的
     * worker 类型按最近族归并——WebSocket 与 GraphQL 都经 HTTP 暴露，gRPC 是 RPC，Celery 任务是队列消费；
     * 这些类型此前一律落 UNKNOWN，入口族（曝光面优先级）在链上丢失。其余未知回 UNKNOWN（ref 原文保留）。
     */
    public static EntryPointType fromWire(String wireType) {
        if (wireType == null || wireType.trim().isEmpty()) {
            return UNKNOWN;
        }
        String normalized = wireType.trim().toUpperCase(Locale.ROOT);
        try {
            return Enum.valueOf(EntryPointType.class, normalized);
        } catch (IllegalArgumentException ignored) {
            // 走别名表
        }
        EntryPointType aliased = WORKER_ALIASES.get(normalized);
        return aliased == null ? UNKNOWN : aliased;
    }

    private static final Map<String, EntryPointType> WORKER_ALIASES;

    static {
        Map<String, EntryPointType> aliases = new HashMap<String, EntryPointType>();
        // Python worker 的非 HTTP 入口：链 entry.type 与路由表 method 两种来源
        aliases.put("WEBSOCKET", HTTP_ROUTE);
        aliases.put("WS", HTTP_ROUTE);
        aliases.put("GRAPHQL", HTTP_ROUTE);
        aliases.put("GRPC", RPC);
        aliases.put("CELERY_TASK", MQ_LISTENER);
        aliases.put("TASK", MQ_LISTENER);
        WORKER_ALIASES = Collections.unmodifiableMap(aliases);
    }
}
