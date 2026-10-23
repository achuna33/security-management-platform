package com.codeaudit.code_audit_backend.analysis.aimem;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 覆盖口径对齐器（TODO-160 / A2）：运行级 scope（auditSummary+bound）与批次级台账
 * （CoverageLedger.SkipReason）两段式呈现的唯一映射点——报告只读这两段结构化数据，
 * 不做自由文本。
 * <p>
 * 映射表（SkipReason → bound.reason；无运行级对位的诚实保留为 batch-only）：
 * <ul>
 *   <li>BUDGET_SAMPLE_UNSELECTED → BUDGET_FILES（采样预算未选 ≈ 文件预算界）；</li>
 *   <li>CONTEXT_OVERFLOW → BUDGET_TOKENS（上下文溢出 ≈ token 界）；</li>
 *   <li>BUDGET_DIFF_ONLY / ENGINE_ERROR / SUPERSET_VIOLATION_HOLD → batch-only
 *       （增量口径/引擎故障/超集守门是批次侧语义，运行级无对位，不强行映射）。</li>
 * </ul>
 * 展示纪律（出口强制）：run scope 缺失 → {@code displayStatus=UNDECLARED}，
 * <b>绝不显示 COMPLETE</b>（"未声明覆盖（历史数据）"）；run scope 存在 → 其 status。
 */
public final class CoverageScopeAligner {

    public static final String DISPLAY_COMPLETE = "COMPLETE";
    public static final String DISPLAY_PARTIAL = "PARTIAL";
    public static final String DISPLAY_UNDECLARED = "UNDECLARED";

    private CoverageScopeAligner() {
    }

    /** SkipReason → bound.reason 映射；batch-only 原因返回 null（不强行对位）。 */
    public static String toBoundReason(String skipReason) {
        if (skipReason == null) {
            return null;
        }
        switch (skipReason.trim().toUpperCase(java.util.Locale.ROOT)) {
            case "BUDGET_SAMPLE_UNSELECTED":
                return AuditSummaryBudgetBinder.REASON_BUDGET_FILES;
            case "CONTEXT_OVERFLOW":
                return AuditSummaryBudgetBinder.REASON_BUDGET_TOKENS;
            default:
                return null;
        }
    }

    /**
     * 两段式 scope 视图。
     *
     * @param runAuditSummary  运行级 auditSummary（含 bound；null=历史数据未声明覆盖）
     * @param batchSkipReasons 批次级台账跳过计数（SkipReason → 数量；null=无批次台账）
     */
    public static Map<String, Object> buildScopeView(Object runAuditSummary,
                                                     Map<String, Object> batchSkipReasons) {
        Map<String, Object> view = new LinkedHashMap<String, Object>();
        Map<String, Object> run = runScope(runAuditSummary);
        boolean declared = run != null;
        view.put("declared", Boolean.valueOf(declared));
        if (!declared) {
            view.put("displayStatus", DISPLAY_UNDECLARED);
            view.put("note", "未声明覆盖（历史数据）——本任务早于覆盖声明协议，不代表完整覆盖");
        } else {
            view.put("displayStatus", run.get("status"));
            view.put("run", run);
        }
        Map<String, Object> batch = batchScope(batchSkipReasons);
        if (batch != null) {
            view.put("batch", batch);
        }
        return view;
    }

    /** 运行级段：status + bound + 文件计数 + 未闭合计数；非 Map/无 status 视为未声明。 */
    private static Map<String, Object> runScope(Object rawSummary) {
        if (!(rawSummary instanceof Map)) {
            return null;
        }
        Map<?, ?> summary = (Map<?, ?>) rawSummary;
        Object status = summary.get("status");
        if (!(status instanceof String)) {
            return null;
        }
        String normalized = ((String) status).trim().toUpperCase(java.util.Locale.ROOT);
        if (!DISPLAY_COMPLETE.equals(normalized) && !DISPLAY_PARTIAL.equals(normalized)) {
            return null;
        }
        Map<String, Object> run = new LinkedHashMap<String, Object>();
        run.put("status", normalized);
        if (DISPLAY_PARTIAL.equals(normalized)) {
            if (summary.get("bound") instanceof Map) {
                run.put("bound", summary.get("bound"));
            } else {
                // 协议过渡期旧 PARTIAL 无 bound：不伪造界，显式暴露缺失（binder 已对新数据兜底）
                run.put("boundMissing", Boolean.TRUE);
            }
        }
        Map<?, ?> inventory = summary.get("inventory") instanceof Map
                ? (Map<?, ?>) summary.get("inventory") : null;
        if (inventory != null) {
            run.put("filesConsidered", inventory.get("filesDiscovered"));
            run.put("filesRead", inventory.get("filesReviewed"));
            run.put("filesSkipped", inventory.get("filesSkipped"));
            run.put("filesUnread", inventory.get("filesUnread"));
        }
        if (summary.get("unresolved") instanceof Collection) {
            run.put("unresolvedCount", Integer.valueOf(((Collection<?>) summary.get("unresolved")).size()));
        }
        return run;
    }

    /** 批次级段：跳过计数原样 + 映射到 bound.reason 侧 + batch-only 原因清单（不吞不改）。 */
    private static Map<String, Object> batchScope(Map<String, Object> batchSkipReasons) {
        if (batchSkipReasons == null || batchSkipReasons.isEmpty()) {
            return null;
        }
        Map<String, Object> batch = new LinkedHashMap<String, Object>();
        Map<String, Object> skippedByReason = new LinkedHashMap<String, Object>();
        Map<String, List<String>> mapped = new LinkedHashMap<String, List<String>>();
        Set<String> batchOnly = new LinkedHashSet<String>();
        for (Map.Entry<String, Object> entry : batchSkipReasons.entrySet()) {
            String reason = entry.getKey();
            skippedByReason.put(reason, entry.getValue());
            String boundReason = toBoundReason(reason);
            if (boundReason != null) {
                List<String> sources = mapped.get(boundReason);
                if (sources == null) {
                    sources = new ArrayList<String>();
                    mapped.put(boundReason, sources);
                }
                sources.add(reason);
            } else {
                batchOnly.add(reason);
            }
        }
        batch.put("skippedByReason", skippedByReason);
        if (!mapped.isEmpty()) {
            batch.put("mappedBoundReasons", mapped);
        }
        if (!batchOnly.isEmpty()) {
            batch.put("batchOnlyReasons", new ArrayList<String>(batchOnly));
        }
        return batch;
    }
}
