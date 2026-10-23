package com.codeaudit.code_audit_backend.analysis.aimem;

import org.springframework.util.StringUtils;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Validates the small, machine-readable coverage handoff emitted by the Pi
 * audit agent.  Keeping this separate from finding parsing makes it possible
 * to evolve the Web finding contract without silently accepting a false
 * "clean" result.
 */
public final class AuditSummaryValidator {

    private static final String[] INVENTORY_COUNTS = {
            "filesDiscovered", "filesReviewed", "filesPartial", "filesSkipped", "filesUnread",
            "artifactsDiscovered", "services"
    };
    private static final String[] COVERAGE_COUNTS = {
            "entriesDiscovered", "entriesReviewed", "callablesReviewed", "branchesDiscovered",
            "branchesReviewed", "sinksDiscovered", "sinksReviewed", "callersReconciled"
    };
    private static final String[] COMPLETE_REVIEW_PASSES = {
            "inventory", "entrypoints-authz", "injections-dataflow", "files-boundaries",
            "business-state", "configuration-deployment", "sinks-callers", "independent-review"
    };

    private AuditSummaryValidator() {
    }

    static String validate(Object value) {
        if (!(value instanceof Map)) {
            return "auditSummary must be an object";
        }
        Map<?, ?> summary = (Map<?, ?>) value;
        Object status = summary.get("status");
        if (!(status instanceof String)
                || !("COMPLETE".equalsIgnoreCase(((String) status).trim())
                || "PARTIAL".equalsIgnoreCase(((String) status).trim()))) {
            return "auditSummary.status must be COMPLETE or PARTIAL";
        }
        String error = validateCounts(summary.get("inventory"), "inventory", INVENTORY_COUNTS);
        if (error != null) {
            return error;
        }
        error = validateCounts(summary.get("coverage"), "coverage", COVERAGE_COUNTS);
        if (error != null) {
            return error;
        }
        error = validateArray(summary.get("unresolved"), "unresolved", false);
        if (error != null) {
            return error;
        }
        error = validateUnresolved((Collection<?>) summary.get("unresolved"));
        if (error != null) {
            return error;
        }
        error = validateArray(summary.get("exclusions"), "exclusions", false);
        if (error != null) {
            return error;
        }
        error = validateExclusions((Collection<?>) summary.get("exclusions"));
        if (error != null) {
            return error;
        }
        error = validateArray(summary.get("limitations"), "limitations", true);
        if (error != null) {
            return error;
        }
        error = validateArray(summary.get("reviewPasses"), "reviewPasses", true);
        if (error != null) {
            return error;
        }
        if (summary.containsKey("passLedger")) {
            error = validatePassLedger(summary.get("passLedger"));
            if (error != null) {
                return error;
            }
        }
        if (summary.containsKey("semanticCoverage")) {
            error = validateSemanticCoverage(summary.get("semanticCoverage"));
            if (error != null) {
                return error;
            }
        }
        if (summary.containsKey("shardProgress")) {
            error = validateShardProgress(summary.get("shardProgress"));
            if (error != null) {
                return error;
            }
        }
        if (summary.containsKey("bound")) {
            error = validateBound(summary.get("bound"));
            if (error != null) {
                return error;
            }
        }
        if ("COMPLETE".equalsIgnoreCase(String.valueOf(status).trim())
                && summary.containsKey("bound")) {
            return "auditSummary.status COMPLETE cannot carry a bound (bound describes why coverage is partial)";
        }
        if ("COMPLETE".equalsIgnoreCase(String.valueOf(status).trim())) {
            Map<?, ?> inventory = (Map<?, ?>) summary.get("inventory");
            Map<?, ?> coverage = (Map<?, ?>) summary.get("coverage");
            Collection<?> unresolved = (Collection<?>) summary.get("unresolved");
            Collection<?> exclusions = (Collection<?>) summary.get("exclusions");
            Collection<?> limitations = (Collection<?>) summary.get("limitations");
            Collection<?> reviewPasses = (Collection<?>) summary.get("reviewPasses");
            if (number(inventory.get("filesUnread")) != 0
                    || number(inventory.get("filesPartial")) != 0
                    || !unresolved.isEmpty()) {
                return "auditSummary.status COMPLETE requires filesUnread=0, filesPartial=0 and unresolved=[]";
            }
            if (!limitations.isEmpty()) {
                return "auditSummary.status COMPLETE cannot contain limitations";
            }
            String missingPass = missingCompletePass(reviewPasses);
            if (missingPass != null) {
                return "auditSummary.status COMPLETE missing review pass " + missingPass;
            }
            if (summary.containsKey("passLedger")) {
                String missingReceiptPass = missingCompleteLedgerPass(summary.get("passLedger"));
                if (missingReceiptPass != null) {
                    return "auditSummary.status COMPLETE missing pass receipt " + missingReceiptPass;
                }
            }
            if (number(inventory.get("filesSkipped")) > 0 && exclusions.isEmpty()) {
                return "auditSummary.status COMPLETE requires exclusions for skipped files";
            }
            if (number(inventory.get("filesReviewed")) + number(inventory.get("filesSkipped"))
                    != number(inventory.get("filesDiscovered"))) {
                return "auditSummary.status COMPLETE requires every discovered file reviewed exactly once or explicitly excluded";
            }
            if (number(inventory.get("filesSkipped")) > 0
                    && ((Collection<?>) summary.get("exclusions")).size()
                    < number(inventory.get("filesSkipped"))) {
                return "auditSummary.status COMPLETE requires one exclusion record per skipped file";
            }
            if (number(inventory.get("filesReviewed")) < number(inventory.get("filesDiscovered"))
                    || number(coverage.get("entriesReviewed")) < number(coverage.get("entriesDiscovered"))
                    || number(coverage.get("branchesReviewed")) < number(coverage.get("branchesDiscovered"))
                    || number(coverage.get("sinksReviewed")) < number(coverage.get("sinksDiscovered"))) {
                return "auditSummary.status COMPLETE requires reviewed counts to cover discovered counts";
            }
            if (number(coverage.get("entriesReviewed")) > number(coverage.get("entriesDiscovered"))
                    || number(coverage.get("branchesReviewed")) > number(coverage.get("branchesDiscovered"))
                    || number(coverage.get("sinksReviewed")) > number(coverage.get("sinksDiscovered"))) {
                return "auditSummary.status COMPLETE cannot report reviewed coverage above discovered coverage";
            }
            if (number(coverage.get("sinksDiscovered")) > 0
                    && number(coverage.get("callersReconciled")) < number(coverage.get("sinksDiscovered"))) {
                return "auditSummary.status COMPLETE requires callersReconciled to cover discovered sinks";
            }
            if (summary.containsKey("semanticCoverage")
                    && semanticCoverageOpen(summary.get("semanticCoverage"))) {
                return "auditSummary.status COMPLETE requires semanticCoverage to be CLOSED";
            }
            if (summary.containsKey("shardProgress") && summary.get("shardProgress") instanceof Map
                    && !"COMPLETE".equals(String.valueOf(
                    ((Map<?, ?>) summary.get("shardProgress")).get("status")))) {
                return "auditSummary.status COMPLETE requires all source shards to be complete";
            }
        }
        return null;
    }

    public static boolean isComplete(Object value) {
        return validate(value) == null
                && value instanceof Map
                && "COMPLETE".equalsIgnoreCase(String.valueOf(((Map<?, ?>) value).get("status")).trim());
    }

    /**
     * 存储边界断言（TODO-160/INV-A2）：PARTIAL 摘要必须携带 bound{reason, 界}，
     * 缺失即返回错误文案（引擎绑定器 {@link AuditSummaryBudgetBinder} 负责在落库前补齐）。
     * 协议过渡期 {@link #validate(Object)} 对"PARTIAL 无 bound"保持宽容（Agent 提交层不改断），
     * 本方法只在引擎收束/落库闸调用。
     */
    static String requireBoundForPartial(Object value) {
        if (!(value instanceof Map)) {
            return null;
        }
        Map<?, ?> summary = (Map<?, ?>) value;
        if (!"PARTIAL".equalsIgnoreCase(String.valueOf(summary.get("status")).trim())) {
            return null;
        }
        if (!summary.containsKey("bound")) {
            return "auditSummary.status PARTIAL requires bound{reason, ...} (engine budget binder must attach it)";
        }
        return validateBound(summary.get("bound"));
    }

    /** bound 结构校验（TODO-160）：reason ∈ 枚举；limit/used 与计数字段为非负整数（可选但出现即严格）。 */
    private static String validateBound(Object value) {
        if (!(value instanceof Map)) {
            return "auditSummary.bound must be an object";
        }
        Map<?, ?> bound = (Map<?, ?>) value;
        Object reason = bound.get("reason");
        if (!(reason instanceof String) || !isKnownBoundReason((String) reason)) {
            return "auditSummary.bound.reason must be one of BUDGET_FILES|BUDGET_TURNS|BUDGET_TOKENS|BUDGET_TIME|MODEL_SELF_PARTIAL";
        }
        String[] numericFields = {
                "limit", "used", "filesConsidered", "filesRead", "filesSkipped",
                "passesClosed", "passesTotal"
        };
        for (String field : numericFields) {
            Object number = bound.get(field);
            if (number == null) {
                continue;
            }
            if (!(number instanceof Number) || ((Number) number).longValue() < 0
                    || ((Number) number).doubleValue() != Math.rint(((Number) number).doubleValue())) {
                return "auditSummary.bound." + field + " must be a non-negative integer when present";
            }
        }
        Object forced = bound.get("budgetForced");
        if (forced != null && !(forced instanceof Boolean)) {
            return "auditSummary.bound.budgetForced must be a boolean when present";
        }
        Object note = bound.get("note");
        if (note != null && !(note instanceof String)) {
            return "auditSummary.bound.note must be a string when present";
        }
        return null;
    }

    private static boolean isKnownBoundReason(String value) {
        if (value == null) {
            return false;
        }
        String normalized = value.trim().toUpperCase(java.util.Locale.ROOT);
        return AuditSummaryBudgetBinder.REASON_BUDGET_FILES.equals(normalized)
                || AuditSummaryBudgetBinder.REASON_BUDGET_TURNS.equals(normalized)
                || AuditSummaryBudgetBinder.REASON_BUDGET_TOKENS.equals(normalized)
                || AuditSummaryBudgetBinder.REASON_BUDGET_TIME.equals(normalized)
                || AuditSummaryBudgetBinder.REASON_MODEL_SELF_PARTIAL.equals(normalized);
    }

    /** Honest compatibility fallback for older agents that submitted only findings. */
    static Map<String, Object> partialFallback(String reason) {
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("status", "PARTIAL");
        Map<String, Object> inventory = new LinkedHashMap<String, Object>();
        for (String field : INVENTORY_COUNTS) {
            inventory.put(field, Integer.valueOf(0));
        }
        Map<String, Object> coverage = new LinkedHashMap<String, Object>();
        for (String field : COVERAGE_COUNTS) {
            coverage.put(field, Integer.valueOf(0));
        }
        summary.put("inventory", inventory);
        summary.put("coverage", coverage);
        java.util.List<Map<String, Object>> unresolved = new java.util.ArrayList<Map<String, Object>>();
        Map<String, Object> debt = new LinkedHashMap<String, Object>();
        debt.put("kind", "runtime");
        debt.put("id", "audit-summary");
        debt.put("reason", StringUtils.hasText(reason) ? reason : "coverage summary was not submitted");
        debt.put("nextAction", "rerun with the coverage-completeness protocol");
        unresolved.add(debt);
        summary.put("unresolved", unresolved);
        summary.put("exclusions", new java.util.ArrayList<Map<String, Object>>());
        summary.put("limitations", java.util.Collections.singletonList(
                StringUtils.hasText(reason) ? reason : "coverage summary was not submitted"));
        summary.put("reviewPasses", new java.util.ArrayList<String>());
        summary.put("semanticCoverage", openSemanticCoverage(reason));
        summary.put("bound", minimalBound(reason));
        return summary;
    }

    /** 过渡期兜底 bound：模型/引擎未闭合时只声明 MODEL_SELF_PARTIAL 与自由文本注记（无界数字可假造）。 */
    private static Map<String, Object> minimalBound(String note) {
        Map<String, Object> bound = new LinkedHashMap<String, Object>();
        bound.put("reason", AuditSummaryBudgetBinder.REASON_MODEL_SELF_PARTIAL);
        bound.put("note", StringUtils.hasText(note) ? note : "coverage summary was not submitted");
        return bound;
    }

    /**
     * A bounded one-shot/context fallback never has the agent tool trace needed
     * to prove global source coverage.  Preserve the model's counters, but make
     * the handoff visibly PARTIAL and retain a resumable debt item.
     */
    static Map<String, Object> forcePartial(Object value, String reason) {
        Map<String, Object> summary = copy(value);
        if (summary == null) {
            return partialFallback(reason);
        }
        summary.put("status", "PARTIAL");
        if (!(summary.get("inventory") instanceof Map)
                || !(summary.get("coverage") instanceof Map)
                || !(summary.get("unresolved") instanceof Collection)
                || !(summary.get("exclusions") instanceof Collection)
                || !(summary.get("limitations") instanceof Collection)
                || !(summary.get("reviewPasses") instanceof Collection)) {
            return partialFallback(reason);
        }
        Object rawDebt = summary.get("unresolved");
        java.util.List<Object> debt = new java.util.ArrayList<Object>();
        if (rawDebt instanceof Collection) {
            debt.addAll((Collection<?>) rawDebt);
        }
        Map<String, Object> item = new LinkedHashMap<String, Object>();
        item.put("kind", "runtime");
        item.put("id", "bounded-one-shot");
        item.put("reason", StringUtils.hasText(reason) ? reason : "one-shot source context was bounded");
        item.put("nextAction", "rerun the multi-turn agent with complete find/read pagination");
        debt.add(item);
        summary.put("unresolved", debt);
        Object rawLimitations = summary.get("limitations");
        java.util.List<String> limitations = new java.util.ArrayList<String>();
        if (rawLimitations instanceof Collection) {
            for (Object limitation : (Collection<?>) rawLimitations) {
                if (limitation != null) {
                    limitations.add(String.valueOf(limitation));
                }
            }
        }
        limitations.add(StringUtils.hasText(reason) ? reason : "one-shot source context was bounded");
        summary.put("limitations", limitations);
        Object semanticValue = summary.get("semanticCoverage");
        if (semanticValue instanceof Map) {
            Map<String, Object> semantic = new LinkedHashMap<String, Object>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) semanticValue).entrySet()) {
                if (entry.getKey() != null) {
                    semantic.put(String.valueOf(entry.getKey()), entry.getValue());
                }
            }
            semantic.put("status", "OPEN");
            Object semanticDebt = semantic.get("unresolved");
            java.util.List<Object> semanticUnresolved = new java.util.ArrayList<Object>();
            if (semanticDebt instanceof Collection) {
                semanticUnresolved.addAll((Collection<?>) semanticDebt);
            }
            Map<String, Object> semanticRow = new LinkedHashMap<String, Object>();
            semanticRow.put("kind", "runtime");
            semanticRow.put("id", "bounded-semantic-coverage");
            semanticRow.put("reason", StringUtils.hasText(reason) ? reason : "source context was bounded");
            semanticRow.put("nextAction", "rerun the multi-turn agent and read every finding location");
            semanticUnresolved.add(semanticRow);
            semantic.put("unresolved", semanticUnresolved);
            summary.put("semanticCoverage", semantic);
        } else {
            summary.put("semanticCoverage", openSemanticCoverage(reason));
        }
        if (validate(summary) != null) {
            return partialFallback(reason);
        }
        if (!summary.containsKey("bound")) {
            summary.put("bound", minimalBound(reason));
        }
        return summary;
    }

    private static Map<String, Object> openSemanticCoverage(String reason) {
        Map<String, Object> semantic = new LinkedHashMap<String, Object>();
        semantic.put("status", "OPEN");
        semantic.put("files", new java.util.ArrayList<String>());
        semantic.put("observed", new LinkedHashMap<String, Object>());
        Map<String, Object> debt = new LinkedHashMap<String, Object>();
        debt.put("kind", "runtime");
        debt.put("id", "semantic-coverage");
        debt.put("reason", StringUtils.hasText(reason) ? reason : "source context was bounded");
        debt.put("nextAction", "rerun the multi-turn agent and read every finding location");
        semantic.put("unresolved", java.util.Collections.singletonList(debt));
        return semantic;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> copy(Object value) {
        if (!(value instanceof Map)) {
            return null;
        }
        Map<String, Object> copy = new LinkedHashMap<String, Object>();
        for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
            if (entry.getKey() != null) {
                copy.put(String.valueOf(entry.getKey()), entry.getValue());
            }
        }
        return copy;
    }

    private static String validateCounts(Object value, String name, String[] fields) {
        if (!(value instanceof Map)) {
            return "auditSummary." + name + " must be an object";
        }
        Map<?, ?> map = (Map<?, ?>) value;
        for (String field : fields) {
            Object number = map.get(field);
            if (!(number instanceof Number) || number(number) < 0) {
                return "auditSummary." + name + "." + field + " must be a non-negative integer";
            }
            double decimal = ((Number) number).doubleValue();
            if (Double.isNaN(decimal) || Double.isInfinite(decimal) || decimal != Math.rint(decimal)) {
                return "auditSummary." + name + "." + field + " must be a non-negative integer";
            }
        }
        return null;
    }

    private static String validateArray(Object value, String name, boolean stringsOnly) {
        if (!(value instanceof Collection)) {
            return "auditSummary." + name + " must be an array";
        }
        Collection<?> collection = (Collection<?>) value;
        if (collection.size() > 512) {
            return "auditSummary." + name + " exceeds 512 items";
        }
        int index = 0;
        for (Object item : collection) {
            if (stringsOnly) {
                if (!(item instanceof String) || !StringUtils.hasText((String) item)) {
                    return "auditSummary." + name + "[" + index + "] must be a non-empty string";
                }
            } else if (!(item instanceof Map)) {
                return "auditSummary." + name + "[" + index + "] must be an object";
            }
            index++;
        }
        return null;
    }

    private static String validateExclusions(Collection<?> exclusions) {
        int index = 0;
        for (Object item : exclusions) {
            Map<?, ?> row = (Map<?, ?>) item;
            Object path = row.get("path");
            Object reason = row.get("reason");
            if (!(path instanceof String) || !StringUtils.hasText((String) path)
                    || !(reason instanceof String) || !StringUtils.hasText((String) reason)) {
                return "auditSummary.exclusions[" + index + "] requires non-empty path and reason";
            }
            index++;
        }
        return null;
    }

    private static String validateUnresolved(Collection<?> unresolved) {
        String[] kinds = {"file", "entry", "branch", "sink", "dispatch", "dependency", "archive", "runtime"};
        java.util.Set<String> allowed = new java.util.HashSet<String>(java.util.Arrays.asList(kinds));
        int index = 0;
        for (Object item : unresolved) {
            Map<?, ?> row = (Map<?, ?>) item;
            Object kind = row.get("kind");
            Object id = row.get("id");
            Object reason = row.get("reason");
            Object nextAction = row.get("nextAction");
            if (!(kind instanceof String) || !allowed.contains(((String) kind).trim().toLowerCase(java.util.Locale.ROOT))
                    || !(id instanceof String) || !StringUtils.hasText((String) id)
                    || !(reason instanceof String) || !StringUtils.hasText((String) reason)
                    || !(nextAction instanceof String) || !StringUtils.hasText((String) nextAction)) {
                return "auditSummary.unresolved[" + index
                        + "] requires kind, id, reason and nextAction";
            }
            index++;
        }
        return null;
    }

    private static String validatePassLedger(Object value) {
        if (!(value instanceof Collection)) {
            return "auditSummary.passLedger must be an array";
        }
        Collection<?> rows = (Collection<?>) value;
        if (rows.size() > COMPLETE_REVIEW_PASSES.length) {
            return "auditSummary.passLedger contains too many pass rows";
        }
        java.util.Set<String> seen = new java.util.HashSet<String>();
        int index = 0;
        for (Object item : rows) {
            if (!(item instanceof Map)) {
                return "auditSummary.passLedger[" + index + "] must be an object";
            }
            Map<?, ?> row = (Map<?, ?>) item;
            Object passId = row.get("passId");
            Object status = row.get("status");
            Object receiptIds = row.get("receiptIds");
            Object paths = row.get("paths");
            Object operations = row.get("operations");
            Object note = row.get("note");
            if (!(passId instanceof String) || !isKnownPass((String) passId)
                    || !seen.add(((String) passId).trim().toLowerCase(java.util.Locale.ROOT))) {
                return "auditSummary.passLedger[" + index + "] has an invalid or duplicate passId";
            }
            if (!(status instanceof String)
                    || !("COMPLETE".equalsIgnoreCase((String) status)
                    || "PARTIAL".equalsIgnoreCase((String) status))) {
                return "auditSummary.passLedger[" + index + "].status must be COMPLETE or PARTIAL";
            }
            if (!(receiptIds instanceof Collection) || !(paths instanceof Collection)
                    || !(operations instanceof Number) || ((Number) operations).doubleValue() < 0
                    || ((Number) operations).doubleValue() != Math.rint(((Number) operations).doubleValue())
                    || Double.isInfinite(((Number) operations).doubleValue())
                    || Double.isNaN(((Number) operations).doubleValue())
                    || !(note instanceof String) || !StringUtils.hasText((String) note)) {
                return "auditSummary.passLedger[" + index
                        + "] requires receiptIds, paths, non-negative operations and note";
            }
            if ("COMPLETE".equalsIgnoreCase((String) status)
                    && ((Collection<?>) receiptIds).isEmpty()) {
                return "auditSummary.passLedger[" + index
                        + ".receiptIds must not be empty for COMPLETE";
            }
            for (Object receipt : (Collection<?>) receiptIds) {
                if (!(receipt instanceof String) || !StringUtils.hasText((String) receipt)) {
                    return "auditSummary.passLedger[" + index + "].receiptIds must contain strings";
                }
            }
            for (Object path : (Collection<?>) paths) {
                if (!(path instanceof String) || !StringUtils.hasText((String) path)) {
                    return "auditSummary.passLedger[" + index + "].paths must contain strings";
                }
            }
            Object receipts = row.get("receipts");
            if (receipts != null) {
                if (!(receipts instanceof Collection)) {
                    return "auditSummary.passLedger[" + index + "].receipts must be an array";
                }
                for (Object receipt : (Collection<?>) receipts) {
                    if (!(receipt instanceof Map)) {
                        return "auditSummary.passLedger[" + index + "].receipts must contain objects";
                    }
                    Map<?, ?> detail = (Map<?, ?>) receipt;
                    if (!(detail.get("receiptId") instanceof String)
                            || !(detail.get("operation") instanceof String)
                            || !(detail.get("path") instanceof String)
                            || !(detail.get("paths") instanceof Collection)
                            || !(detail.get("complete") instanceof Boolean)
                            || !(detail.get("detail") instanceof String)) {
                        return "auditSummary.passLedger[" + index + "].receipts contains an invalid operation row";
                    }
                }
            }
            Object observed = row.get("observed");
            if (observed != null && !(observed instanceof Map)) {
                return "auditSummary.passLedger[" + index + "].observed must be an object";
            }
            Object scopeStatus = row.get("scopeStatus");
            if (scopeStatus != null && (!(scopeStatus instanceof String)
                    || !("DECLARED".equalsIgnoreCase((String) scopeStatus)
                    || "INCOMPLETE".equalsIgnoreCase((String) scopeStatus)
                    || "MISSING".equalsIgnoreCase((String) scopeStatus)))) {
                return "auditSummary.passLedger[" + index + "].scopeStatus is invalid";
            }
            Object scopeDimensions = row.get("scopeDimensions");
            if (scopeDimensions != null) {
                if (!(scopeDimensions instanceof Collection)) {
                    return "auditSummary.passLedger[" + index + "].scopeDimensions must be an array";
                }
                for (Object dimension : (Collection<?>) scopeDimensions) {
                    if (!(dimension instanceof String)
                            || !isScopeDimension((String) dimension)) {
                        return "auditSummary.passLedger[" + index
                                + "].scopeDimensions contains an invalid dimension";
                    }
                }
            }
            Object scope = row.get("scope");
            if (scope != null) {
                String scopeError = validatePassScope(scope, index);
                if (scopeError != null) {
                    return scopeError;
                }
            }
            index++;
        }
        return null;
    }

    private static String validatePassScope(Object value, int index) {
        if (!(value instanceof Map)) {
            return "auditSummary.passLedger[" + index + "].scope must be an object";
        }
        Map<?, ?> scope = (Map<?, ?>) value;
        Object dimensions = scope.get("dimensions");
        if (!(dimensions instanceof Collection)) {
            return "auditSummary.passLedger[" + index + "].scope.dimensions must be an array";
        }
        for (Object dimension : (Collection<?>) dimensions) {
            if (!(dimension instanceof String) || !isScopeDimension((String) dimension)) {
                return "auditSummary.passLedger[" + index
                        + "].scope.dimensions contains an invalid dimension";
            }
        }
        for (String dimension : new String[]{"entries", "branches", "sinks", "callers", "locations"}) {
            Object rows = scope.get(dimension);
            if (rows != null && !(rows instanceof Collection)) {
                return "auditSummary.passLedger[" + index + "].scope." + dimension
                        + " must be an array";
            }
        }
        Object files = scope.get("files");
        if (files != null && !(files instanceof Collection)) {
            return "auditSummary.passLedger[" + index + "].scope.files must be an array";
        }
        return null;
    }

    private static boolean isScopeDimension(String value) {
        if (value == null) {
            return false;
        }
        String normalized = value.trim().toLowerCase(java.util.Locale.ROOT);
        return "entries".equals(normalized) || "branches".equals(normalized)
                || "sinks".equals(normalized) || "callers".equals(normalized);
    }

    private static String validateSemanticCoverage(Object value) {
        if (!(value instanceof Map)) {
            return "auditSummary.semanticCoverage must be an object";
        }
        Map<?, ?> semantic = (Map<?, ?>) value;
        Object status = semantic.get("status");
        if (!(status instanceof String)
                || !("CLOSED".equalsIgnoreCase((String) status)
                || "OPEN".equalsIgnoreCase((String) status))) {
            return "auditSummary.semanticCoverage.status must be CLOSED or OPEN";
        }
        Object files = semantic.get("files");
        if (files != null) {
            if (!(files instanceof Collection)) {
                return "auditSummary.semanticCoverage.files must be an array";
            }
            for (Object file : (Collection<?>) files) {
                if (!(file instanceof String) || !StringUtils.hasText((String) file)) {
                    return "auditSummary.semanticCoverage.files must contain non-empty strings";
                }
            }
        }
        Object unresolved = semantic.get("unresolved");
        if (unresolved != null) {
            String error = validateArray(unresolved, "semanticCoverage.unresolved", false);
            if (error != null) {
                return error;
            }
            error = validateUnresolved((Collection<?>) unresolved);
            if (error != null) {
                return "auditSummary.semanticCoverage." + error.substring("auditSummary.".length());
            }
        }
        Object observed = semantic.get("observed");
        if (observed != null && !(observed instanceof Map)) {
            return "auditSummary.semanticCoverage.observed must be an object";
        }
        return null;
    }

    static final int SHARD_PROGRESS_VERSION = 2;

    private static String validateShardProgress(Object value) {
        if (!(value instanceof Map)) {
            return "auditSummary.shardProgress must be an object";
        }
        Map<?, ?> progress = (Map<?, ?>) value;
        Object version = progress.get("version");
        Object mode = progress.get("mode");
        Object status = progress.get("status");
        Object completed = progress.get("completed");
        Object total = progress.get("total");
        Object nextShard = progress.get("nextShard");
        Object resumable = progress.get("resumable");
        if (!(version instanceof Number) || number(version) != SHARD_PROGRESS_VERSION
                || !(mode instanceof String) || !"ONE_SHOT".equals(mode)
                || !(status instanceof String)
                || !("RUNNING".equals(status) || "FAILED".equals(status) || "COMPLETE".equals(status))
                || !(completed instanceof Number) || number(completed) < 0
                || !(total instanceof Number) || number(total) < 0
                || !(nextShard instanceof Number) || number(nextShard) < 0
                || !(resumable instanceof Boolean)) {
            return "auditSummary.shardProgress has invalid version/mode/status/counts";
        }
        long done = number(completed);
        long count = number(total);
        if (done > count) {
            return "auditSummary.shardProgress.completed cannot exceed total";
        }
        for (String field : new String[]{"nextOffset", "totalCandidates"}) {
            if (!(progress.get(field) instanceof Number) || number(progress.get(field)) < 0) {
                return "auditSummary.shardProgress." + field + " must be a non-negative integer";
            }
        }
        if (!(progress.get("hasMore") instanceof Boolean)) {
            return "auditSummary.shardProgress.hasMore must be a boolean";
        }
        if (!(progress.get("inventoryFingerprint") instanceof String)) {
            return "auditSummary.shardProgress.inventoryFingerprint must be a string";
        }
        if ("COMPLETE".equals(status) && (done != count || ((Boolean) resumable).booleanValue()
                || Boolean.TRUE.equals(progress.get("hasMore"))
                || number(progress.get("nextOffset")) != number(progress.get("totalCandidates")))) {
            return "auditSummary.shardProgress COMPLETE requires completed=total, resumable=false, hasMore=false and nextOffset=totalCandidates";
        }
        if (progress.get("shardKeys") != null && !(progress.get("shardKeys") instanceof Collection)) {
            return "auditSummary.shardProgress.shardKeys must be an array";
        }
        if (progress.get("failure") != null && !(progress.get("failure") instanceof String)) {
            return "auditSummary.shardProgress.failure must be a string";
        }
        return null;
    }

    private static boolean semanticCoverageOpen(Object value) {
        if (!(value instanceof Map)) {
            return true;
        }
        Map<?, ?> semantic = (Map<?, ?>) value;
        if ("OPEN".equalsIgnoreCase(String.valueOf(semantic.get("status")))) {
            return true;
        }
        Object unresolved = semantic.get("unresolved");
        return unresolved instanceof Collection && !((Collection<?>) unresolved).isEmpty();
    }

    private static boolean isKnownPass(String value) {
        if (value == null) {
            return false;
        }
        String normalized = value.trim().toLowerCase(java.util.Locale.ROOT);
        for (String pass : COMPLETE_REVIEW_PASSES) {
            if (pass.equals(normalized)) {
                return true;
            }
        }
        return false;
    }

    private static String missingCompleteLedgerPass(Object value) {
        if (!(value instanceof Collection)) {
            return "inventory";
        }
        Map<String, String> states = new java.util.HashMap<String, String>();
        for (Object item : (Collection<?>) value) {
            if (item instanceof Map) {
                Map<?, ?> row = (Map<?, ?>) item;
                if (row.get("passId") != null && row.get("status") != null) {
                    states.put(String.valueOf(row.get("passId")).trim().toLowerCase(java.util.Locale.ROOT),
                            String.valueOf(row.get("status")).trim().toUpperCase(java.util.Locale.ROOT));
                }
            }
        }
        for (String pass : COMPLETE_REVIEW_PASSES) {
            if (!"COMPLETE".equals(states.get(pass))) {
                return pass;
            }
        }
        return null;
    }

    private static String missingCompletePass(Collection<?> reviewPasses) {
        java.util.Set<String> normalized = new java.util.HashSet<String>();
        for (Object pass : reviewPasses) {
            normalized.add(String.valueOf(pass).trim().toLowerCase(java.util.Locale.ROOT));
        }
        for (String required : COMPLETE_REVIEW_PASSES) {
            if (!normalized.contains(required)) {
                return required;
            }
        }
        return null;
    }

    private static long number(Object value) {
        return value instanceof Number ? ((Number) value).longValue() : -1L;
    }
}
