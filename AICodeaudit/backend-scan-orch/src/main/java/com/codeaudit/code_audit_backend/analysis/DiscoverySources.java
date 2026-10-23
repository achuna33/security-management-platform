package com.codeaudit.code_audit_backend.analysis;

import org.springframework.util.StringUtils;

/**
 * 发现来源（discovery_source）取值口径（TODO-159 / A1）。
 * <p>
 * 三值：SAST（引擎规则，含外部 SARIF）/ LLM（Agent 巡检等 AI 通道）/ HYBRID（同 sink 双源合并）。
 * <ul>
 *   <li>空值语义：存量与引擎侧产出行可能为 NULL/空串，一律视为 SAST（不破坏存量）；</li>
 *   <li>INV-A1：HYBRID 只能由跨引擎合并服务（CrossStreamMergeService）写入，
 *       引擎/持久化派生点（FindingEvidencePersistenceService）只产 SAST/LLM 二值；</li>
 *   <li>取值只增不改：契约测试锁定 {SAST, LLM, HYBRID}，新增来源值必须走契约变更。</li>
 * </ul>
 */
public final class DiscoverySources {

    public static final String SAST = "SAST";
    public static final String LLM = "LLM";
    public static final String HYBRID = "HYBRID";

    private DiscoverySources() {
    }

    /** 规范化取值：NULL/空白 → SAST（存量兜底）；其余大写原样返回（未知值不吞——统计口径可暴露）。 */
    public static String resolve(String value) {
        if (!StringUtils.hasText(value)) {
            return SAST;
        }
        return value.trim().toUpperCase();
    }

    /** 是否为合并服务专属取值（引擎侧不得产出）。 */
    public static boolean isMergeOnly(String value) {
        return HYBRID.equals(resolve(value));
    }

    private static final java.util.Set<String> KNOWN = java.util.Collections.unmodifiableSet(
            new java.util.LinkedHashSet<>(java.util.Arrays.asList(SAST, LLM, HYBRID)));

    /** 契约锁定用：当前全部合法取值（只增不改）。 */
    public static java.util.Set<String> knownValues() {
        return KNOWN;
    }
}
