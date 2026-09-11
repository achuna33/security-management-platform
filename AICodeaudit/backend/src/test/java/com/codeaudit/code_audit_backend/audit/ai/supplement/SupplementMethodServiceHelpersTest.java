package com.codeaudit.code_audit_backend.audit.ai.supplement;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SupplementMethodServiceHelpersTest {

    @Test
    void collectHints_prefersListOverLegacy() {
        SupplementMethodRequest req = SupplementMethodRequest.builder()
                .requestedMethods(Arrays.asList(" a.A.m()V ", "", null, "b.B.n()V"))
                .legacyMethod("legacy.Only()V")
                .build();
        assertEquals(Arrays.asList("a.A.m()V", "b.B.n()V"),
                SupplementMethodService.collectHints(req));
    }

    @Test
    void collectHints_fallsBackToLegacy() {
        SupplementMethodRequest req = SupplementMethodRequest.builder()
                .requestedMethods(Collections.emptyList())
                .legacyMethod("  legacy.Only()V  ")
                .build();
        assertEquals(Collections.singletonList("legacy.Only()V"),
                SupplementMethodService.collectHints(req));
    }

    @Test
    void appendSupplementLine_joinsWithBlankLine() {
        StringBuilder sb = new StringBuilder("first");
        SupplementMethodService.appendSupplementLine(sb, "second");
        assertEquals("first\n\nsecond", sb.toString());
    }

    @Test
    void classFqnFromSignature_parsesOwner() {
        assertEquals("org.example.Foo",
                SupplementMethodService.classFqnFromSignature(
                        "org.example.Foo.bar(Ljava/lang/String;)V"));
        assertEquals("org.example.Outer$Inner",
                SupplementMethodService.classFqnFromSignature(
                        "org.example.Outer$Inner.m()V"));
    }

    @Test
    void fallbackCandidates_preferChainImplementationOverInterfaceHint() {
        // 链上只有实现类 RewardServiceImpl，模型却点名接口 RewardService.getList：
        // 候选必须派生出实现类全签名（含返回类型），避免只回拿到无方法体的接口声明
        com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext ctx =
                com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext.builder()
                        .chainFrames(Collections.singletonList(
                                com.codeaudit.code_audit_backend.audit.ai.CallChainFrame.builder()
                                        .logicalSignature("com.xq.tmall.service.impl.RewardServiceImpl.getList("
                                                + "Lcom/xq/tmall/entity/Reward;[Ljava/lang/Byte;"
                                                + "Lcom/xq/tmall/util/OrderUtil;Lcom/xq/tmall/util/PageUtil;"
                                                + ")Ljava/util/List;")
                                        .build()))
                        .build();
        String hint = "com.xq.tmall.service.RewardService.getList("
                + "Lcom/xq/tmall/entity/Reward;[Ljava/lang/Byte;"
                + "Lcom/xq/tmall/util/OrderUtil;Lcom/xq/tmall/util/PageUtil;)Ljava/util/List;";

        java.util.List<String> candidates = SupplementMethodService.buildFallbackSignatureCandidates(hint, ctx);

        assertEquals(hint, candidates.get(0));
        assertTrue(candidates.contains("com.xq.tmall.service.impl.RewardServiceImpl.getList("
                        + "Lcom/xq/tmall/entity/Reward;[Ljava/lang/Byte;"
                        + "Lcom/xq/tmall/util/OrderUtil;Lcom/xq/tmall/util/PageUtil;)Ljava/util/List;"),
                "接口提示应派生出 Impl 实现类候选: " + candidates);
    }

    @Test
    void dualPath_fallbackCandidates_delegateToSharedSpi() {
        com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext javaCtx =
                com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext.builder()
                        .language("java")
                        .chainFrames(Collections.singletonList(
                                com.codeaudit.code_audit_backend.audit.ai.CallChainFrame.builder()
                                        .logicalSignature("com.example.OrderService.getList()Ljava/util/List;")
                                        .className("com.example.OrderService")
                                        .methodName("getList")
                                        .build()))
                        .build();
        String javaHint = "OrderService.getList";
        assertEquals(
                com.codeaudit.code_audit_backend.audit.ai.lang.MethodHintResolvers
                        .fallbackCandidates(javaHint, javaCtx),
                SupplementMethodService.buildFallbackSignatureCandidates(javaHint, javaCtx));

        com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext goCtx =
                com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext.builder()
                        .language("go")
                        .chainFrames(Collections.singletonList(
                                com.codeaudit.code_audit_backend.audit.ai.CallChainFrame.builder()
                                        .logicalSignature(
                                                "go:github.com/org/proj#UserService.Query func(string) error")
                                        .methodName("Query")
                                        .build()))
                        .build();
        String goHint = "go:github.com/org/proj#UserService.Query func(string) error@L42";
        assertEquals(
                com.codeaudit.code_audit_backend.audit.ai.lang.MethodHintResolvers
                        .fallbackCandidates(goHint, goCtx),
                SupplementMethodService.buildFallbackSignatureCandidates(goHint, goCtx));
    }
}
