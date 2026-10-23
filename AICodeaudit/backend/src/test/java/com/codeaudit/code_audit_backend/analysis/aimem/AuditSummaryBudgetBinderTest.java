package com.codeaudit.code_audit_backend.analysis.aimem;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 覆盖声明预算硬绑定验收（TODO-160 / A2，INV-A2）：
 * 三用例（正常 COMPLETE / BUDGET_FILES 触顶 / MODEL_SELF_PARTIAL）、
 * 对抗用例（触顶但模型自报 COMPLETE → 落库必须 PARTIAL）、
 * 预算临界用例（used==limit 与 used==limit+1 行为确定）、
 * validator bound 结构校验与存储断言（requireBoundForPartial）。
 */
class AuditSummaryBudgetBinderTest {

    private static Map<String, Object> completeSummary() {
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("status", "COMPLETE");
        Map<String, Object> inventory = new LinkedHashMap<String, Object>();
        for (String field : new String[]{"filesDiscovered", "filesReviewed", "filesPartial",
                "filesSkipped", "filesUnread", "artifactsDiscovered", "services"}) {
            inventory.put(field, 8);
        }
        inventory.put("filesUnread", 0);
        inventory.put("filesPartial", 0);
        inventory.put("filesSkipped", 0);
        inventory.put("filesDiscovered", 8);
        inventory.put("filesReviewed", 8);
        summary.put("inventory", inventory);
        Map<String, Object> coverage = new LinkedHashMap<String, Object>();
        for (String field : new String[]{"entriesDiscovered", "entriesReviewed", "callablesReviewed",
                "branchesDiscovered", "branchesReviewed", "sinksDiscovered", "sinksReviewed",
                "callersReconciled"}) {
            coverage.put(field, 3);
        }
        summary.put("coverage", coverage);
        summary.put("unresolved", new java.util.ArrayList<Object>());
        summary.put("exclusions", new java.util.ArrayList<Object>());
        summary.put("limitations", new java.util.ArrayList<Object>());
        summary.put("reviewPasses", java.util.Arrays.asList(
                "inventory", "entrypoints-authz", "injections-dataflow", "files-boundaries",
                "business-state", "configuration-deployment", "sinks-callers", "independent-review"));
        return summary;
    }

    private static Map<String, Object> partialSummary(int discovered, int reviewed, int unread) {
        Map<String, Object> summary = completeSummary();
        summary.put("status", "PARTIAL");
        Map<String, Object> inventory = (Map<String, Object>) summary.get("inventory");
        inventory.put("filesDiscovered", discovered);
        inventory.put("filesReviewed", reviewed);
        inventory.put("filesUnread", unread);
        return summary;
    }

    private static AuditSummaryBudgetBinder.BudgetUsage usage(
            long maxTokens, long usedTokens, long deadline, long now, int maxFiles) {
        return new AuditSummaryBudgetBinder.BudgetUsage(
                maxTokens, usedTokens, false, deadline, now, maxFiles, null, null);
    }

    @Test
    void budgetNotExhaustedKeepsModelCompleteWithoutBound() {
        // 用例①：预算未触顶正常收束——COMPLETE 保持、不携带 bound（界只描述为何不完整）
        Map<String, Object> summary = completeSummary();
        AuditSummaryBudgetBinder.BindResult result = AuditSummaryBudgetBinder.bind(summary,
                usage(2_000_000L, 120_000L, 0L, System.currentTimeMillis(), 40));
        assertEquals("COMPLETE", result.summary.get("status"));
        assertFalse(result.summary.containsKey("bound"));
        assertNull(result.exhaustionReason);
        assertNull(AuditSummaryValidator.validate(result.summary));
        assertTrue(AuditSummaryValidator.isComplete(result.summary));
    }

    @Test
    void budgetExhaustedOverridesModelReportedComplete() {
        // 对抗用例（INV-A2）：token 触顶但模型自报 COMPLETE → 落库必须 PARTIAL + BUDGET_TOKENS 界
        Map<String, Object> summary = completeSummary();
        AuditSummaryBudgetBinder.BindResult result = AuditSummaryBudgetBinder.bind(summary,
                usage(2_000_000L, 2_000_001L, 0L, System.currentTimeMillis(), 40));
        assertEquals("PARTIAL", result.summary.get("status"));
        assertEquals(AuditSummaryBudgetBinder.REASON_BUDGET_TOKENS, result.exhaustionReason);
        Map<?, ?> bound = (Map<?, ?>) result.summary.get("bound");
        assertNotNull(bound);
        assertEquals("BUDGET_TOKENS", bound.get("reason"));
        assertEquals(2_000_000L, bound.get("limit"));
        assertEquals(2_000_001L, bound.get("used"));
        assertEquals(Boolean.TRUE, bound.get("budgetForced"));
        assertFalse(AuditSummaryValidator.isComplete(result.summary));
        // 落库断言：绑定后的 PARTIAL 必有合法 bound
        assertNull(AuditSummaryValidator.requireBoundForPartial(result.summary));
        assertNull(AuditSummaryValidator.validate(result.summary));
    }

    @Test
    void maxFilesExhaustedForcesPartialWithBudgetFilesBound() {
        // 用例②：max-files 触顶（发现数超过上限必然漏读）→ PARTIAL + BUDGET_FILES
        Map<String, Object> summary = completeSummary();
        Map<String, Object> inventory = (Map<String, Object>) summary.get("inventory");
        inventory.put("filesDiscovered", 1200);
        inventory.put("filesReviewed", 40);
        inventory.put("filesUnread", 1160);
        AuditSummaryBudgetBinder.BindResult result = AuditSummaryBudgetBinder.bind(summary,
                usage(2_000_000L, 120_000L, 0L, System.currentTimeMillis(), 40));
        assertEquals(AuditSummaryBudgetBinder.REASON_BUDGET_FILES, result.exhaustionReason);
        Map<?, ?> bound = (Map<?, ?>) result.summary.get("bound");
        assertEquals("BUDGET_FILES", bound.get("reason"));
        assertEquals(40, bound.get("limit"));
        assertEquals(40L, bound.get("used"));
        assertEquals(1200L, bound.get("filesConsidered"));
        assertNull(AuditSummaryValidator.requireBoundForPartial(result.summary));
    }

    @Test
    void modelSelfPartialWithoutBoundGetsAttached() {
        // 用例③：模型自报 PARTIAL 未带 bound（预算未触顶：24/24 文件全读、token/时间未界）
        // → 补 MODEL_SELF_PARTIAL（界数字来自摘要计数）
        Map<String, Object> summary = partialSummary(24, 24, 0);
        AuditSummaryBudgetBinder.BindResult result = AuditSummaryBudgetBinder.bind(summary,
                usage(2_000_000L, 120_000L, 0L, System.currentTimeMillis(), 40));
        assertEquals("PARTIAL", result.summary.get("status"));
        assertNull(result.exhaustionReason);
        Map<?, ?> bound = (Map<?, ?>) result.summary.get("bound");
        assertEquals("MODEL_SELF_PARTIAL", bound.get("reason"));
        assertEquals(24L, bound.get("filesConsidered"));
        assertEquals(24L, bound.get("filesRead"));
        assertNull(AuditSummaryValidator.requireBoundForPartial(result.summary));
    }

    @Test
    void existingBoundIsPreservedNotRewritten() {
        // 幂等：模型按新协议自报的 bound 保留原样（不改写、不重复附加）
        Map<String, Object> summary = partialSummary(120, 24, 96);
        Map<String, Object> declared = new LinkedHashMap<String, Object>();
        declared.put("reason", "MODEL_SELF_PARTIAL");
        declared.put("note", "agent stopped at authz review");
        summary.put("bound", declared);
        AuditSummaryBudgetBinder.BindResult result = AuditSummaryBudgetBinder.bind(summary,
                usage(2_000_000L, 120_000L, 0L, System.currentTimeMillis(), 40));
        assertSameMap(declared, (Map<?, ?>) result.summary.get("bound"));
    }

    private static void assertSameMap(Map<String, Object> expected, Map<?, ?> actual) {
        assertEquals(expected.size(), actual.size());
        for (Map.Entry<String, Object> entry : expected.entrySet()) {
            assertEquals(entry.getValue(), actual.get(entry.getKey()));
        }
    }

    @Test
    void budgetBoundaryUsedEqualsLimitAllowsComplete() {
        // 临界用例（评审新增）：恰好用满预算（used == limit）且覆盖已证毕 → COMPLETE 保持。
        // 触顶口径与 checkAbort 一致（used > limit），临界行为确定不抖动。
        Map<String, Object> summary = completeSummary();
        AuditSummaryBudgetBinder.BindResult atLimit = AuditSummaryBudgetBinder.bind(summary,
                usage(2_000_000L, 2_000_000L, 0L, System.currentTimeMillis(), 40));
        assertEquals("COMPLETE", atLimit.summary.get("status"));
        assertNull(atLimit.exhaustionReason);
        // 恰好越过 1 token 即触顶
        AuditSummaryBudgetBinder.BindResult overLimit = AuditSummaryBudgetBinder.bind(completeSummary(),
                usage(2_000_000L, 2_000_001L, 0L, System.currentTimeMillis(), 40));
        assertEquals("PARTIAL", overLimit.summary.get("status"));
        assertEquals("BUDGET_TOKENS", overLimit.exhaustionReason);
    }

    @Test
    void budgetBoundaryFilesReviewedAtMaxWithUnreadExhausts() {
        // 文件临界：读满上限且仍有漏读 → BUDGET_FILES；读满上限但零漏读（全覆盖）→ 不触顶
        Map<String, Object> atMaxWithUnread = partialSummary(60, 40, 20);
        AuditSummaryBudgetBinder.BindResult exhausted = AuditSummaryBudgetBinder.bind(atMaxWithUnread,
                usage(2_000_000L, 1L, 0L, System.currentTimeMillis(), 40));
        assertEquals("BUDGET_FILES", exhausted.exhaustionReason);

        Map<String, Object> atMaxCovered = completeSummary(); // 8/8 读满零漏读，maxFiles=40 未达界
        AuditSummaryBudgetBinder.BindResult covered = AuditSummaryBudgetBinder.bind(atMaxCovered,
                usage(2_000_000L, 1L, 0L, System.currentTimeMillis(), 40));
        assertNull(covered.exhaustionReason);
    }

    @Test
    void deadlineExhaustedForcesPartialWithBudgetTimeBound() {
        Map<String, Object> summary = completeSummary();
        long deadline = 1_000L;
        AuditSummaryBudgetBinder.BindResult result = AuditSummaryBudgetBinder.bind(summary,
                usage(2_000_000L, 1L, deadline, deadline + 1, 40));
        assertEquals("BUDGET_TIME", result.exhaustionReason);
        Map<?, ?> bound = (Map<?, ?>) result.summary.get("bound");
        assertEquals("BUDGET_TIME", bound.get("reason"));
        assertEquals(deadline, bound.get("limit"));
        // used 截断到界（不虚报超出量）
        assertEquals(deadline, bound.get("used"));
    }

    @Test
    void nullSummaryAndUnknownInputsPassThroughUntouched() {
        // 不抛异常契约：null 摘要原样返回（fallback 路径处理）；非 Map 输入归 null（copy 语义）
        assertNull(AuditSummaryBudgetBinder.bind(null, usage(100, 1, 0, 0, 40)).summary);
        assertNull(AuditSummaryBudgetBinder.bind("not-a-map", usage(100, 1, 0, 0, 40)).summary);
        assertNull(AuditSummaryBudgetBinder.bind(completeSummary(), null).exhaustionReason);
    }

    // -------------------------------------------------------------- validator 侧

    @Test
    void validatorRejectsMalformedBound() {
        Map<String, Object> summary = partialSummary(120, 24, 96);
        Map<String, Object> badReason = new LinkedHashMap<String, Object>();
        badReason.put("reason", "BECAUSE_I_SAID_SO");
        summary.put("bound", badReason);
        assertTrue(AuditSummaryValidator.validate(summary).contains("bound.reason"));

        Map<String, Object> negative = new LinkedHashMap<String, Object>();
        negative.put("reason", "BUDGET_TOKENS");
        negative.put("used", Long.valueOf(-5));
        summary.put("bound", negative);
        assertTrue(AuditSummaryValidator.validate(summary).contains("bound.used"));

        Map<String, Object> fractional = new LinkedHashMap<String, Object>();
        fractional.put("reason", "BUDGET_FILES");
        fractional.put("limit", Double.valueOf(40.5));
        summary.put("bound", fractional);
        assertTrue(AuditSummaryValidator.validate(summary).contains("bound.limit"));
    }

    @Test
    void validatorKeepsProtocolTransitionLenientButStorageGateStrict() {
        // 协议过渡：validate() 对"PARTIAL 无 bound"宽容（Agent 提交层不改断）；
        // requireBoundForPartial（存储闸）必须红——引擎绑定器负责落库前补齐
        Map<String, Object> summary = partialSummary(120, 24, 96);
        assertNull(AuditSummaryValidator.validate(summary));
        String gateError = AuditSummaryValidator.requireBoundForPartial(summary);
        assertNotNull(gateError);
        assertTrue(gateError.contains("requires bound"));

        // COMPLETE + bound 矛盾：validate 红（界只描述为何不完整）
        Map<String, Object> completeWithBound = completeSummary();
        Map<String, Object> bound = new LinkedHashMap<String, Object>();
        bound.put("reason", "MODEL_SELF_PARTIAL");
        completeWithBound.put("bound", bound);
        assertTrue(AuditSummaryValidator.validate(completeWithBound)
                .contains("COMPLETE cannot carry a bound"));
    }

    @Test
    void fallbackSummariesCarryMinimalBound() {
        // partialFallback/forcePartial 产物过存储闸（MODEL_SELF_PARTIAL + note）
        Map<String, Object> fallback = AuditSummaryValidator.partialFallback("agent omitted auditSummary");
        assertEquals("PARTIAL", fallback.get("status"));
        Map<?, ?> bound = (Map<?, ?>) fallback.get("bound");
        assertEquals("MODEL_SELF_PARTIAL", bound.get("reason"));
        assertEquals("agent omitted auditSummary", bound.get("note"));
        assertNull(AuditSummaryValidator.requireBoundForPartial(fallback));

        Map<String, Object> forced = AuditSummaryValidator.forcePartial(completeSummary(),
                "one-shot source context was bounded");
        assertEquals("PARTIAL", forced.get("status"));
        assertNull(AuditSummaryValidator.requireBoundForPartial(forced));
    }
}
