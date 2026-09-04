package com.codeaudit.code_audit_backend.audit.cpg.taint;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Applies argument-sensitive checks for APIs whose non-SQL arguments are commonly tainted safely. */
public final class TaintSinkArgumentPolicy {

    private TaintSinkArgumentPolicy() {
    }

    /**
     * 无规则 Sink 参数位信息时的命中判定（逐跳诊断等无 TaintSinkSpec 场景）。
     * SQL 族要求 SQL 文本参数（arg0）被污染；非 SQL 族至少要求有一个实参索引被污染，
     * 不再无条件命中（M2 修复：indices 为空说明没有任何实参被确认污染，不能判确认命中）。
     */
    public static boolean isConfirmedHit(String sinkLogicalId, List<Integer> taintedArgumentIndices) {
        if (requiresSqlTextArgument(sinkLogicalId)) {
            return taintedArgumentIndices != null
                    && taintedArgumentIndices.contains(Integer.valueOf(0));
        }
        return taintedArgumentIndices != null && !taintedArgumentIndices.isEmpty();
    }

    /**
     * 带规则危险参数位的命中判定（污点引擎末跳使用）：
     * <ul>
     *   <li>SQL 族：仍要求 arg0（SQL 文本）被污染；</li>
     *   <li>危险参数位为 RECEIVER_INDEX（-1，如 readObject）的 Sink：多跳索引无法表达
     *       receiver 污染，污点到达该调用即视为命中（与历史口径一致，避免回归）；</li>
     *   <li>其他已声明危险参数位的 Sink：污染索引必须与危险位有交集，
     *       与单方法分析（SingleMethodTaintAnalyzer）口径一致；</li>
     *   <li>未声明危险参数位的 Sink：回退为"至少一个实参索引被污染"。</li>
     * </ul>
     */
    public static boolean isConfirmedHit(String sinkLogicalId,
                                         List<Integer> taintedArgumentIndices,
                                         Set<Integer> dangerousArgumentIndices) {
        if (requiresSqlTextArgument(sinkLogicalId)) {
            return taintedArgumentIndices != null
                    && taintedArgumentIndices.contains(Integer.valueOf(0));
        }
        if (dangerousArgumentIndices != null && !dangerousArgumentIndices.isEmpty()) {
            if (dangerousArgumentIndices.contains(Integer.valueOf(TaintSinkSpec.RECEIVER_INDEX))) {
                return true;
            }
            if (taintedArgumentIndices == null || taintedArgumentIndices.isEmpty()) {
                return false;
            }
            for (Integer index : taintedArgumentIndices) {
                if (index != null && dangerousArgumentIndices.contains(index)) {
                    return true;
                }
            }
            return false;
        }
        return taintedArgumentIndices != null && !taintedArgumentIndices.isEmpty();
    }

    static boolean requiresSqlTextArgument(String sinkLogicalId) {
        String normalized = sinkLogicalId == null
                ? ""
                : sinkLogicalId.toLowerCase(Locale.ROOT);
        return normalized.startsWith("java.sql.statement.")
                || normalized.startsWith("java.sql.preparedstatement.")
                || normalized.startsWith("java.sql.callablestatement.")
                || normalized.startsWith("java.sql.connection.preparestatement")
                || normalized.startsWith("java.sql.connection.preparecall")
                || normalized.startsWith("org.springframework.jdbc.")
                || normalized.startsWith("org.springframework.r2dbc.")
                || normalized.startsWith("jakarta.persistence.entitymanager.")
                || normalized.startsWith("javax.persistence.entitymanager.")
                || normalized.startsWith("org.hibernate.")
                || normalized.startsWith("org.jdbi.")
                || normalized.startsWith("org.jooq.dslcontext.");
    }
}
