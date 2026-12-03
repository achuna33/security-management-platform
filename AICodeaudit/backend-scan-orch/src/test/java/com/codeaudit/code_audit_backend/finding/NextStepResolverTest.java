package com.codeaudit.code_audit_backend.finding;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 共享向量之外的边界：分桶顺序、hit 取值归一、豁免/未审计与审计失败的先后。
 * 规则主体以 {@link NextStepResolverVectorsTest} 的共享向量为准，这里只钉前端实现里的细节。
 */
class NextStepResolverTest {

    @Test
    void reviewBucketFollowsFrontendOrderSupplyBeforeUncertain() {
        // 主码是模型未决、后缀归因是补码用尽：送码缺口优先于模型未决
        assertEquals(NextStepResolver.REASON_SUPPLY,
                NextStepResolver.reviewBucketOf("MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_EXHAUSTED"));
        assertEquals(NextStepResolver.REASON_UNCERTAIN,
                NextStepResolver.reviewBucketOf("MODEL_UNCERTAIN_NOT_TERMINAL"));
        assertEquals(NextStepResolver.REASON_INFRA, NextStepResolver.reviewBucketOf("PATH_AUDIT_SKIPPED[NON_EXEMPT]"));
        assertEquals(NextStepResolver.REASON_PARSE, NextStepResolver.reviewBucketOf("CONCLUSION_UNPARSEABLE"));
        assertEquals(NextStepResolver.REASON_EVIDENCE, NextStepResolver.reviewBucketOf("EVIDENCE_INCOMPLETE"));
        // 码为空且需分桶时 → 模型未决
        assertEquals(NextStepResolver.REASON_UNCERTAIN, NextStepResolver.reviewBucketOf(null));
        assertEquals(NextStepResolver.REASON_UNCERTAIN, NextStepResolver.reviewBucketOf("   "));
    }

    @Test
    void hitCoercionMatchesJavaScriptStrictValues() {
        assertEquals(NextStepResolver.ENGINE_PROVEN, NextStepResolver.engineVerdictOf(null, "1"));
        assertEquals(NextStepResolver.ENGINE_PROVEN, NextStepResolver.engineVerdictOf(null, "true"));
        assertEquals(NextStepResolver.ENGINE_PROVEN, NextStepResolver.engineVerdictOf(null, 1L));
        assertEquals(NextStepResolver.ENGINE_NOT_REACHABLE, NextStepResolver.engineVerdictOf(null, "0"));
        assertEquals(NextStepResolver.ENGINE_NOT_REACHABLE, NextStepResolver.engineVerdictOf(null, "false"));
        // 前端是严格相等："TRUE"/"yes" 都不算，也不冒充候选
        assertEquals(NextStepResolver.ENGINE_NONE, NextStepResolver.engineVerdictOf(null, "TRUE"));
        assertEquals(NextStepResolver.ENGINE_NONE, NextStepResolver.engineVerdictOf(" ", "yes"));
        // proofStatus 优先于 hit，且大小写、首尾空白不敏感
        assertEquals(NextStepResolver.ENGINE_SANITIZED, NextStepResolver.engineVerdictOf(" sanitized ", true));
    }

    @Test
    void unauditedIsDecidedBeforeAuditFailure() {
        // 前端先判未审计、再判审计失败：没有结论文本时即使复核码在 infra 桶也是「未审计」
        NextStepResolver.Result result = NextStepResolver.resolve(new NextStepResolver.Input()
                .status("open").reviewReasonCode("PATH_AUDIT_FAILED[STREAM_ERROR]").proofStatus("PROVEN"));
        assertEquals(NextStepResolver.AI_UNAUDITED, result.getAi());
        assertEquals(NextStepResolver.STEP_PENDING_AI, result.getStep());
    }

    @Test
    void exemptCodeAloneOverridesVulnerableConclusion() {
        NextStepResolver.Result result = NextStepResolver.resolve(new NextStepResolver.Input()
                .status("open").aiAuditConclusion("存在漏洞！").reviewReasonCode("EXEMPT_CODE_ZONE").proofStatus("PROVEN"));
        assertEquals(NextStepResolver.AI_EXEMPT, result.getAi());
        assertEquals(NextStepResolver.STEP_NEEDS_HUMAN, result.getStep());
        assertEquals(NextStepResolver.REASON_NONE, result.getReasonBucket());
    }

    @Test
    void blankStatusBehavesAsOpenAndNullInputIsSafe() {
        assertEquals(NextStepResolver.STEP_PENDING_AI, NextStepResolver.resolve(null).getStep());
        NextStepResolver.Result blank = NextStepResolver.resolve(new NextStepResolver.Input().status("   "));
        assertEquals(NextStepResolver.STEP_PENDING_AI, blank.getStep());
    }

    @Test
    void disposedDivergenceOnlyForOppositeHumanVerdicts() {
        // 已确认不再是一律「已处置」：不能通报的项目里落到「通报后待跟进」
        NextStepResolver.Result agreed = NextStepResolver.resolve(new NextStepResolver.Input()
                .status("Confirmed").aiAuditConclusion("存在漏洞！"));
        assertEquals(NextStepResolver.STEP_FOLLOW_UP, agreed.getStep());
        assertFalse(agreed.isDivergent());
        assertTrue(agreed.getNote() == null);

        NextStepResolver.Result manualClosed = NextStepResolver.resolve(new NextStepResolver.Input()
                .status("fixed").resolutionType("manual_closed"));
        assertTrue(manualClosed.isUnverifiedFix());
        // 修复方式的比较是严格相等（与前端一致），不做归一
        assertFalse(NextStepResolver.resolve(new NextStepResolver.Input()
                .status("fixed").resolutionType("Manual_Closed")).isUnverifiedFix());
    }

    @Test
    void jsTrimHandlesNonBreakingSpaceLikeTheFrontend() {
        assertEquals("", NextStepResolver.jsTrim("\u00A0 \t\uFEFF"));
        assertEquals("PROVEN", NextStepResolver.engineVerdictOf("\u00A0proven\u00A0", null));
        assertEquals("", NextStepResolver.jsTrim(null));
    }
}
