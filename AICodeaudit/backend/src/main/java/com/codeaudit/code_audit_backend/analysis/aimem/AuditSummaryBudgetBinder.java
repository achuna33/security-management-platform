package com.codeaudit.code_audit_backend.analysis.aimem;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 覆盖声明预算硬绑定（TODO-160 / A2，INV-A2）。
 * <p>
 * 落库前的最后一道诚实闸：运行期预算（token/时间/文件数/轮次）触顶时，模型自报的
 * {@code COMPLETE} 一律强制降为 {@code PARTIAL + bound{reason, 界}}；模型自报 PARTIAL
 * 而 bound 缺失时补 {@code MODEL_SELF_PARTIAL}（或触顶原因）。
 * <ul>
 *   <li>触顶口径与 {@link AiMemRunContext#checkAbort()} 一致（{@code used > limit}）：
 *       恰好用满（{@code used == limit}）且覆盖已证毕时允许 COMPLETE——临界行为确定可测；</li>
 *   <li>优先级：BUDGET_TOKENS &gt; BUDGET_TIME &gt; BUDGET_FILES &gt; BUDGET_TURNS
 *       （先发生的中止原因优先，token/时间为运行期硬闸）；</li>
 *   <li>幂等：bound 已存在时不改写（模型按新协议自报的界保留原样）；</li>
 *   <li>不抛异常：任何输入异常都保持原样返回（诚实降级交给上游 fallback）。</li>
 * </ul>
 * 本类不感知 Spring；引擎收束处单点调用。
 */
public final class AuditSummaryBudgetBinder {

    public static final String REASON_BUDGET_FILES = "BUDGET_FILES";
    public static final String REASON_BUDGET_TURNS = "BUDGET_TURNS";
    public static final String REASON_BUDGET_TOKENS = "BUDGET_TOKENS";
    public static final String REASON_BUDGET_TIME = "BUDGET_TIME";
    public static final String REASON_MODEL_SELF_PARTIAL = "MODEL_SELF_PARTIAL";

    private AuditSummaryBudgetBinder() {
    }

    /** 预算用量快照（引擎收束时从 run context / properties / 摘要计数提取）。 */
    public static final class BudgetUsage {
        public final long maxTokens;
        public final long usedTokens;
        public final boolean tokensUnknown;
        public final long deadlineMillis;
        public final long nowMillis;
        public final int maxFiles;
        public final Integer turnsUsed;
        public final Integer maxTurns;

        public BudgetUsage(long maxTokens, long usedTokens, boolean tokensUnknown,
                           long deadlineMillis, long nowMillis,
                           int maxFiles, Integer turnsUsed, Integer maxTurns) {
            this.maxTokens = maxTokens;
            this.usedTokens = usedTokens;
            this.tokensUnknown = tokensUnknown;
            this.deadlineMillis = deadlineMillis;
            this.nowMillis = nowMillis;
            this.maxFiles = maxFiles;
            this.turnsUsed = turnsUsed;
            this.maxTurns = maxTurns;
        }
    }

    /** 绑定结果：摘要（可能为原对象——未改动时）+ 命中的触顶原因（null=未触顶）。 */
    public static final class BindResult {
        public final Map<String, Object> summary;
        public final String exhaustionReason;

        BindResult(Map<String, Object> summary, String exhaustionReason) {
            this.summary = summary;
            this.exhaustionReason = exhaustionReason;
        }
    }

    /**
     * 应用预算硬绑定。
     * <ul>
     *   <li>触顶 + COMPLETE → force PARTIAL + bound（覆盖模型自报，INV-A2）；</li>
     *   <li>PARTIAL + bound 缺失 → 补 bound（reason=触顶原因，无触顶则 MODEL_SELF_PARTIAL）；</li>
     *   <li>COMPLETE + 未触顶 → 原样（COMPLETE 不携带 bound——界只描述"为何不完整"）。</li>
     * </ul>
     */
    public static BindResult bind(Object rawSummary, BudgetUsage usage) {
        Map<String, Object> summary = AuditSummaryValidator.copy(rawSummary);
        if (summary == null || usage == null) {
            return new BindResult(summary, null);
        }
        String status = String.valueOf(summary.get("status")).trim().toUpperCase(java.util.Locale.ROOT);
        String exhaustion = firstExhaustedReason(summary, usage);
        if ("COMPLETE".equals(status)) {
            if (exhaustion == null) {
                return new BindResult(summary, null);
            }
            // 触顶压过模型自报：forcePartial 保留模型计数并注入债务行，再附 bound
            Map<String, Object> forced = AuditSummaryValidator.forcePartial(summary,
                    "run budget exhausted (" + exhaustion.toLowerCase(java.util.Locale.ROOT)
                            + ") overrides model-reported COMPLETE");
            if (forced == null) {
                forced = summary;
                forced.put("status", "PARTIAL");
            }
            forced.put("bound", buildBound(exhaustion, summary, usage, true));
            return new BindResult(forced, exhaustion);
        }
        if ("PARTIAL".equals(status) && !summary.containsKey("bound")) {
            String reason = exhaustion != null ? exhaustion : REASON_MODEL_SELF_PARTIAL;
            summary.put("bound", buildBound(reason, summary, usage, false));
            return new BindResult(summary, exhaustion);
        }
        return new BindResult(summary, exhaustion);
    }

    /** 触顶判定（与 checkAbort 同口径 used &gt; limit；文件口径见注释）。优先级 token&gt;time&gt;files&gt;turns。 */
    private static String firstExhaustedReason(Map<String, Object> summary, BudgetUsage usage) {
        if (usage.maxTokens > 0 && usage.usedTokens > usage.maxTokens) {
            return REASON_BUDGET_TOKENS;
        }
        if (usage.deadlineMillis > 0 && usage.nowMillis > usage.deadlineMillis) {
            return REASON_BUDGET_TIME;
        }
        Map<?, ?> inventory = summary.get("inventory") instanceof Map
                ? (Map<?, ?>) summary.get("inventory") : null;
        long filesDiscovered = inventory != null ? nonNegative(inventory.get("filesDiscovered")) : 0L;
        long filesUnread = inventory != null ? nonNegative(inventory.get("filesUnread")) : 0L;
        long filesReviewed = inventory != null ? nonNegative(inventory.get("filesReviewed")) : 0L;
        // 文件口径：发现数超过预算上限（必然漏读），或已有漏读且读数已达上限
        if (usage.maxFiles > 0 && (filesDiscovered > usage.maxFiles
                || (filesUnread > 0 && filesReviewed >= usage.maxFiles))) {
            return REASON_BUDGET_FILES;
        }
        if (usage.turnsUsed != null && usage.maxTurns != null && usage.maxTurns > 0
                && usage.turnsUsed > usage.maxTurns) {
            return REASON_BUDGET_TURNS;
        }
        return null;
    }

    /** 构造 bound（界）：reason + 预算界 + 摘要计数快照。未知项省略（validator 允许可选计数）。 */
    private static Map<String, Object> buildBound(String reason, Map<String, Object> summary,
                                                  BudgetUsage usage, boolean budgetForced) {
        Map<String, Object> bound = new LinkedHashMap<String, Object>();
        bound.put("reason", reason);
        Map<?, ?> inventory = summary.get("inventory") instanceof Map
                ? (Map<?, ?>) summary.get("inventory") : null;
        if (REASON_BUDGET_TOKENS.equals(reason) && usage.maxTokens > 0) {
            bound.put("limit", Long.valueOf(usage.maxTokens));
            bound.put("used", Long.valueOf(usage.usedTokens));
        } else if (REASON_BUDGET_TIME.equals(reason) && usage.deadlineMillis > 0) {
            bound.put("limit", Long.valueOf(usage.deadlineMillis));
            bound.put("used", Long.valueOf(Math.min(usage.nowMillis, usage.deadlineMillis)));
        } else if (REASON_BUDGET_FILES.equals(reason) && usage.maxFiles > 0) {
            bound.put("limit", Integer.valueOf(usage.maxFiles));
            bound.put("used", Long.valueOf(inventory != null
                    ? nonNegative(inventory.get("filesReviewed")) : 0L));
        } else if (REASON_BUDGET_TURNS.equals(reason) && usage.turnsUsed != null) {
            bound.put("limit", usage.maxTurns);
            bound.put("used", usage.turnsUsed);
        }
        if (inventory != null) {
            bound.put("filesConsidered", Long.valueOf(nonNegative(inventory.get("filesDiscovered"))));
            bound.put("filesRead", Long.valueOf(nonNegative(inventory.get("filesReviewed"))));
            bound.put("filesSkipped", Long.valueOf(nonNegative(inventory.get("filesSkipped"))));
        }
        Object passLedger = summary.get("passLedger");
        if (passLedger instanceof java.util.Collection) {
            java.util.Collection<?> rows = (java.util.Collection<?>) passLedger;
            long closed = 0L;
            for (Object row : rows) {
                if (row instanceof Map && "COMPLETE".equalsIgnoreCase(
                        String.valueOf(((Map<?, ?>) row).get("status")))) {
                    closed++;
                }
            }
            bound.put("passesClosed", Long.valueOf(closed));
            bound.put("passesTotal", Long.valueOf(rows.size()));
        }
        if (budgetForced) {
            bound.put("budgetForced", Boolean.TRUE);
        }
        return bound;
    }

    private static long nonNegative(Object value) {
        return value instanceof Number && ((Number) value).longValue() >= 0
                ? ((Number) value).longValue() : 0L;
    }
}
