package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 证据完整性护栏回归（2026-10 整改：默认值 关闭→开启）：
 * 护栏开启时，"AI 否定结论 + 引擎证据不完整"必须转人工复核——
 * 护栏关闭会让证据链断裂被 AI 当作"不是漏洞"落定，静默漏检。
 * 同时锁定配置文件默认值，防止被悄悄改回。
 */
class EvidenceGuardTest {

    private static CallChainAuditContext context(AuditEvidenceContext evidence) {
        return CallChainAuditContext.builder()
                .auditEvidence(evidence)
                .build();
    }

    private static AuditEvidenceContext completeEvidence() {
        return AuditEvidenceContext.builder()
                .available(true)
                .evidenceComplete(true)
                .build();
    }

    private static AuditEvidenceContext incompleteEvidence() {
        return AuditEvidenceContext.builder()
                .available(true)
                .evidenceComplete(false)
                .degradationReason("chains truncated")
                .build();
    }

    @Test
    void guardOnForcesReviewWhenEvidenceIncompleteAndConclusionNegative() {
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(incompleteEvidence()), "不是漏洞", true),
                "护栏开启：否定结论 + 证据不完整 → 强制人工复核");
    }

    @Test
    void guardOnDoesNotForceReviewWhenEvidenceComplete() {
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(completeEvidence()), "不是漏洞", true),
                "证据完整的否定结论可作为终局落库");
    }

    @Test
    void guardOnDoesNotForceReviewForPositiveConclusion() {
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(incompleteEvidence()), "确认存在漏洞", true));
    }

    @Test
    void guardOffDisablesForceReview() {
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(incompleteEvidence()), "不是漏洞", false),
                "护栏显式关闭时不禁（kill switch 语义保留）");
    }

    @Test
    void missingEvidenceCountsAsIncomplete() {
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(null), "false positive", true),
                "证据缺失同样触发护栏");
    }

    @Test
    void configDefaultsKeepGuardEnabled() throws Exception {
        Path mainProps = Paths.get("src/main/resources/application.properties");
        String main = new String(Files.readAllBytes(mainProps), StandardCharsets.UTF_8);
        assertTrue(main.contains("ai.audit.evidence-guard-enabled=true"),
                "主配置护栏默认必须开启");

        Path dockerProps = Paths.get("src/main/resources/application-docker.properties");
        String docker = new String(Files.readAllBytes(dockerProps), StandardCharsets.UTF_8);
        assertTrue(docker.contains("${AI_AUDIT_EVIDENCE_GUARD_ENABLED:true}"),
                "docker profile 护栏默认必须开启（env 未设时）");
    }

    // ── G20（TODO-198 守门标记动态消除）：信封标记只作初值，本轮送达后动态消除 ──

    /** 无补码帧形态：信封缺码 + 未补 → 维持守门（动态视图不放松基线）。 */
    private static CallChainAuditContext guardedMissingCodeContext() {
        CallChainFrame missing = CallChainFrame.builder()
                .logicalSignature("com.foo.Bar.baz()V")
                .className("com.foo.Bar")
                .methodName("baz")
                .role(CallChainFrame.FrameRole.INTERMEDIATE)
                .index(0)
                .build();
        CallChainFrame sink = CallChainFrame.builder()
                .logicalSignature("com.foo.Sink.exec()V")
                .className("com.foo.Sink")
                .methodName("exec")
                .role(CallChainFrame.FrameRole.SINK)
                .methodBlock("sink code")
                .index(1)
                .build();
        return CallChainAuditContext.builder()
                .auditEvidence(completeEvidence())
                .chainFrames(Arrays.asList(missing, sink))
                .missingCode(true)
                .build();
    }

    @Test
    void unprovenFrameTextDoesNotClearMissingCodeGuard() {
        CallChainAuditContext ctx = guardedMissingCodeContext();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(ctx, "不是漏洞", true),
                "信封缺码未补 → 维持守门");
        CallChainFrame missing = ctx.getChainFrames().get(0);
        ctx.applyMethodBlockToFrame(missing, "public void baz() { /* delivered */ }");
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(ctx, "不是漏洞", true, null, null),
                "非空代码没有方法边界和交付证明，不能解除缺口");
    }

    @Test
    void supplementedSignatureAloneCannotClearUnresolvedRelatedGuard() {
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .auditEvidence(completeEvidence())
                .unresolvedRelatedMethods(Arrays.asList("com.foo.Bar.baz()V"))
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(ctx, "不是漏洞", true),
                "未解析相关方法未送达 → 维持守门");
        Set<String> delivered = new HashSet<>();
        delivered.add("com.foo.Bar.baz()V");
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                ctx, "不是漏洞", true, null, delivered),
                "去重签名不是代码交付证明");
        assertTrue(HitDefectAuditOrchestrator.forcedReviewReason(
                        ctx, AiAuditAnswerParser.CONCLUSION_NOT_VULNERABLE, true, null, null, delivered)
                        .contains("RELATED_METHOD_UNRESOLVED"));
    }

    @Test
    void wholeClassDedupeKeysCannotProveMethodDelivery() {
        Set<String> delivered = new HashSet<>();
        delivered.add("class:com.foo.Outer");
        CallChainAuditContext nested = CallChainAuditContext.builder()
                .auditEvidence(completeEvidence())
                .unresolvedRelatedMethods(Arrays.asList("com.foo.Outer$Inner.run()V"))
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                        nested, "不是漏洞", true, null, delivered),
                "整类去重键不证明嵌套方法边界或完整交付");
        CallChainAuditContext flat = CallChainAuditContext.builder()
                .auditEvidence(completeEvidence())
                .unresolvedRelatedMethods(Arrays.asList("com.foo.Outer.run()V"))
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                        flat, "不是漏洞", true, null, delivered),
                "整类去重键不证明方法交付");
    }

    @Test
    void fuzzyAndFuzzycodeDedupeKeysAreNotMethodDeliveryProof() {
        CallChainAuditContext ctx = guardedMissingCodeContext();
        Set<String> dedupeOnly = new HashSet<>();
        dedupeOnly.add("fuzzy:Bar"); // 多候选清单也记账的去重键，不代表代码已送达
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                        ctx, "不是漏洞", true, null, dedupeOnly),
                "fuzzy: 去重键不作送达信号——候选清单≠代码");
        Set<String> delivered = new HashSet<>();
        delivered.add("fuzzycode:Bar"); // 唯一命中整类回传的正向记账键
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                        ctx, "不是漏洞", true, null, delivered),
                "fuzzycode 去重键仍不是方法交付回执");
    }

    @Test
    void actualCompleteMethodEvidenceClearsMatchingMissingAndRelatedGaps() {
        String signature = "com.foo.Bar.baz()V";
        CallChainFrame frame = CallChainFrame.builder().logicalSignature(signature).methodName("baz")
                .file("Bar.java").role(CallChainFrame.FrameRole.INTERMEDIATE).build();
        CallChainAuditContext ctx = CallChainAuditContext.builder().auditEvidence(completeEvidence())
                .chainFrames(Arrays.asList(frame)).missingCode(true)
                .unresolvedRelatedMethods(Arrays.asList(signature)).build();
        com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle evidence =
                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodResolver.resolve("artifact.zip", "Bar.java",
                        "class Bar { public void baz() { return; } }".getBytes(StandardCharsets.UTF_8), "baz", 1, 24000);
        ctx.applyMethodEvidenceToFrame(frame, evidence);
        assertTrue(ctx.getChainFrames().get(0).isFullCode());
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(ctx, "不是漏洞", true, null, null));
        assertTrue(HitDefectAuditOrchestrator.forcedReviewReason(ctx,
                AiAuditAnswerParser.CONCLUSION_NOT_VULNERABLE, true).contains("CODE_DELIVERY_UNPROVEN"));
        com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger ledger =
                new com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger();
        String delivered = com.alibaba.fastjson2.JSON.toJSONString(evidence);
        ledger.record("method", delivered);
        ledger.beforeSend(java.util.Collections.singletonList(
                com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage.tool("method", delivered)));
        ctx.setEvidenceDelivery(ledger.report());
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(ctx, "不是漏洞", true, null, null));
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(ctx, AiAuditAnswerParser.CONCLUSION_NOT_VULNERABLE, true));
        ledger.beforeSend(java.util.Collections.singletonList(
                com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage.user("compressed method summary")));
        ctx.setEvidenceDelivery(ledger.report());
        ctx.setType("JWT");
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(ctx, "不是漏洞", true, null, null));
    }

    @Test
    void familyExemptionsCannotOverrideUnprovenVisibleCode() {
        for (String type : Arrays.asList("JWT", "REFLECTION")) {
            CallChainFrame frame = CallChainFrame.builder().methodBlock("return permitted;")
                    .fullCode(true).codeExtent("METHOD_COMPLETE").build();
            CallChainAuditContext ctx = CallChainAuditContext.builder().type(type).auditEvidence(completeEvidence())
                    .frames(Arrays.asList(frame)).build();
            assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(ctx, "不是漏洞", true));
            assertTrue(HitDefectAuditOrchestrator.forcedReviewReason(ctx,
                    AiAuditAnswerParser.CONCLUSION_NOT_VULNERABLE, true).contains("CODE_EXTENT_UNPROVEN"));
        }
    }
}
