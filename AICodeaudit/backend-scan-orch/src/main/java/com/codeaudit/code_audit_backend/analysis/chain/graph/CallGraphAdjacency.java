package com.codeaudit.code_audit_backend.analysis.chain.graph;

import lombok.Builder;
import lombok.Value;

import java.util.List;

/**
 * S3/TODO-071：调用图邻接只读接口——枚举器与图实现解耦的缝。
 * Neo4j 实现见 {@link Neo4jAdjacencyProvider}；测试用内存实现。
 * 节点键 = S1 canonical method key（file#method(params) 或 logicalId 直通）。
 */
public interface CallGraphAdjacency {

    /** 返回 key 的直接调用者（按 key 字典序稳定排序由实现保证）。 */
    List<CallerEdge> callersOf(String nodeKey);

    /**
     * 返回 key 的直接被调用者（CALLEES 方向，按 toKey 字典序稳定排序由实现保证）。
     * 缺省抛不支持——与 {@code Neo4jService#executeMergeWrite} 同款约定：不提供该方向的实现
     * 必须响亮失败，由调用方转成明确的 UNSUPPORTED 引导语，不得静默返回空结果
     * （「没有调用任何方法」与「本实现不提供该方向」是两件事）。
     */
    default List<CalleeEdge> calleesOf(String nodeKey) {
        throw new UnsupportedOperationException("此实现不提供 CALLEES 方向邻接");
    }

    /** 节点是否入口（HTTP_ROUTE/MQ/CRON/CLI/RPC）；非入口即 INTERNAL。 */
    EntryInfo entryInfoOf(String nodeKey);

    @Value
    @Builder
    class CallerEdge {
        String fromKey;
        /** S1 边类型名（STATIC_CALL/DYNAMIC_DISPATCH/.../UNKNOWN）。 */
        String kind;
        /** SAST_SEEDED / LLM_PROPOSED。 */
        String origin;
        /** 启发式桥接边（接口桥/反射）标记。 */
        boolean heuristic;
        /** TODO-194：边来源标签（SOURCE/BYTECODE/SYNTHETIC，可能多条逗号拼接）；反射增强器合成边含 SYNTHETIC。 */
        String sources;
        /** TODO-194：合成边成因（reflection-dynamic-fallback 等）；非合成边为 null。 */
        String syntheticReason;
    }

    /** CALLEES 方向的一条邻接边：nodeKey --CALLS--> toKey（字段口径与 {@link CallerEdge} 对称）。 */
    @Value
    @Builder
    class CalleeEdge {
        String toKey;
        /** S1 边类型名（STATIC_CALL/DYNAMIC_DISPATCH/.../UNKNOWN）。 */
        String kind;
        /** SAST_SEEDED / LLM_PROPOSED。 */
        String origin;
        /** 启发式桥接边（接口桥/反射）标记。 */
        boolean heuristic;
        /** TODO-194：边来源标签（SOURCE/BYTECODE/SYNTHETIC，可能多条逗号拼接）。 */
        String sources;
        /** TODO-194：合成边成因；非合成边为 null。 */
        String syntheticReason;
    }

    @Value
    @Builder
    class EntryInfo {
        boolean entry;
        /** EntryPointType 名；非入口为 INTERNAL。 */
        String type;
        String ref;
    }
}
