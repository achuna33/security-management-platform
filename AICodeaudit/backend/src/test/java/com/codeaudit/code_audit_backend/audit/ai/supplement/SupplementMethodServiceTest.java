package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainCodeExtractor;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SupplementMethodServiceTest {

    @Mock
    private CallChainCodeExtractor extractor;

    @Mock
    private ProjectArchiveSession archiveSession;

    private SupplementMethodService service;

    @BeforeEach
    void setUp() {
        service = new SupplementMethodService(extractor,
                new com.codeaudit.code_audit_backend.audit.ai.codestore.SupplementSourceRouter(null, null, null, null, extractor, null, null));
    }

    @Test
    void emptyHints_returnsGuidance() {
        CallChainAuditContext ctx = baseCtx(frame("com.example.Foo.bar()V", "Foo", "bar", "int x;"));
        SupplementMethodResult result = service.resolve(ctx, archiveSession,
                SupplementMethodRequest.builder().build());

        assertTrue(result.isOk());
        assertEquals(SupplementMethodService.EMPTY_METHODS_GUIDANCE, result.getSupplementText());
        assertTrue(result.getItems().isEmpty());
        assertEquals(0, result.getSentThisRound());
    }

    @Test
    void legacyMethod_usedWhenListEmpty() {
        CallChainFrame f = frame("com.example.Foo.bar()V", "com.example.Foo", "bar",
                "void bar() { return; }");
        CallChainAuditContext ctx = baseCtx(f);
        when(extractor.buildSupplementCodeBlocks(any())).thenReturn("### Foo.bar\nvoid bar(){}");

        SupplementMethodResult result = service.resolve(ctx, archiveSession,
                SupplementMethodRequest.builder().legacyMethod("com.example.Foo.bar()V").build());

        assertEquals(1, result.getSentThisRound());
        assertEquals(SupplementMethodStatus.FOUND, result.getItems().get(0).getStatus());
        assertNotNull(result.getSupplementText());
        assertTrue(result.getSupplementText().contains("Foo.bar"));
    }

    @Test
    void existingSnippetIsRetainedWhenArchiveCannotProveBoundary() {
        CallChainFrame f = frame("com.example.Svc.helper(Ljava/lang/String;)Ljava/lang/String;",
                "com.example.Svc", "helper", "String helper(String s){ return s; }");
        CallChainAuditContext ctx = baseCtx(f);
        when(extractor.buildSupplementCodeBlocks(any())).thenReturn("CHUNK_HELPER");

        SupplementMethodResult result = service.resolve(ctx, archiveSession,
                SupplementMethodRequest.builder()
                        .requestedMethods(Collections.singletonList(
                                "com.example.Svc.helper(Ljava/lang/String;)Ljava/lang/String;"))
                        .build());

        assertEquals(SupplementMethodStatus.FOUND, result.getItems().get(0).getStatus());
        assertEquals("CHUNK_HELPER", result.getSupplementText());
        assertEquals("WINDOW", result.getItems().get(0).getSourceEvidence().getExtent());
        assertFalse(f.isFullCode());
    }

    @Test
    void loadsFromArchiveWhenFrameBlockEmpty() {
        CallChainFrame f = frame("com.example.Svc.helper()V", "com.example.Svc", "helper", null);
        CallChainAuditContext ctx = baseCtx(f);
        when(extractor.loadFullMethodBlock(eq(archiveSession), eq("com.example.Svc.helper()V")))
                .thenReturn("void helper(){}");
        when(extractor.buildSupplementCodeBlocks(any())).thenReturn("LOADED");

        SupplementMethodResult result = service.resolve(ctx, archiveSession,
                SupplementMethodRequest.builder()
                        .requestedMethods(Collections.singletonList("com.example.Svc.helper()V"))
                        .build());

        assertEquals(SupplementMethodStatus.FOUND, result.getItems().get(0).getStatus());
        assertEquals("LOADED", result.getSupplementText());
    }

    @Test
    void previouslySentUnprovenSnippetCanBeRequestedAgain() {
        CallChainFrame f = frame("com.example.Foo.bar()V", "com.example.Foo", "bar", "code");
        CallChainAuditContext ctx = baseCtx(f);
        Set<String> already = new LinkedHashSet<>();
        already.add("com.example.Foo.bar()V");
        when(extractor.buildSupplementCodeBlocks(any())).thenReturn("UNPROVEN_SNIPPET");

        SupplementMethodResult result = service.resolve(ctx, archiveSession,
                SupplementMethodRequest.builder()
                        .requestedMethods(Collections.singletonList("com.example.Foo.bar()V"))
                        .alreadySupplemented(already)
                        .build());

        assertEquals(SupplementMethodStatus.FOUND, result.getItems().get(0).getStatus());
        assertEquals("UNPROVEN_SNIPPET", result.getSupplementText());
        assertEquals(1, result.getSentThisRound());
        assertEquals("WINDOW", result.getItems().get(0).getSourceEvidence().getExtent());
        assertFalse(f.isFullCode());
    }

    /**
     * TODO-129：模糊去重命中后的裸名重点名——必须如实告知「已回传」，
     * 不得落入「未在项目代码包中找到」的误导文案（AVUL-SAST-00016209 三审教训：
     * 模型据此错误否证 SysBaseApiImpl 调查方向）。
     */
    @Test
    void fuzzyDedupe_bareNameRerequest_returnsAlreadySentGuidance_notNotFound() {
        CallChainFrame f = frame("com.example.Foo.bar()V", "com.example.Foo", "bar", "code");
        CallChainAuditContext ctx = baseCtx(f);
        Set<String> already = new LinkedHashSet<>();
        already.add("fuzzy:SysBaseApiImpl");

        SupplementMethodResult result = service.resolve(ctx, archiveSession,
                SupplementMethodRequest.builder()
                        .requestedMethods(Collections.singletonList(
                                "org.jeecg.modules.system.service.impl.SysBaseApiImpl.sendTemplateMessage"))
                        .alreadySupplemented(already)
                        .build());

        SupplementMethodItem item = result.getItems().get(0);
        assertEquals(SupplementMethodStatus.ALREADY_SENT, item.getStatus());
        assertNotNull(item.getChunk());
        assertTrue(item.getChunk().contains("未重复回传"));
        assertTrue(item.getChunk().contains("SysBaseApiImpl"));
        assertFalse(item.getChunk().contains("未在项目代码包中找到"));
        // chunk 送达模型（supplementText 非空），不静默
        assertTrue(result.getSupplementText().contains("未重复回传"));
        assertEquals(0, result.getSentThisRound());
    }

    @Test
    void quota_capsAtEight() {
        List<CallChainFrame> frames = new ArrayList<>();
        List<String> hints = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            String sig = "com.example.C.m" + i + "()V";
            frames.add(frame(sig, "com.example.C", "m" + i, "body" + i));
            hints.add(sig);
        }
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .defectId(1L)
                .chainFrames(frames)
                .build();
        when(extractor.buildSupplementCodeBlocks(any())).thenReturn("X");

        SupplementMethodResult result = service.resolve(ctx, archiveSession,
                SupplementMethodRequest.builder().requestedMethods(hints).build());

        assertEquals(8, result.getItems().size());
        assertEquals(8, result.getSentThisRound());
        assertEquals(SupplementMethodService.MAX_METHODS_PER_ROUND, result.getMaxPerRound());
    }

    @Test
    void missing_whenFrameInClosureButNoSource() {
        CallChainFrame helper = frame("com.example.App.helper()V", "com.example.App", "helper", null);
        CallChainAuditContext ctx = baseCtx(helper);
        when(extractor.loadFullMethodBlock(eq(archiveSession), eq("com.example.App.helper()V")))
                .thenReturn(null);
        when(extractor.buildMissingNotice(any())).thenReturn("【未在项目代码包中找到: com.example.App.helper()V】\n");

        SupplementMethodResult result = service.resolve(ctx, archiveSession,
                SupplementMethodRequest.builder()
                        .requestedMethods(Collections.singletonList("com.example.App.helper()V"))
                        .build());

        assertEquals(SupplementMethodStatus.MISSING, result.getItems().get(0).getStatus());
        assertTrue(result.getSupplementText().contains("未在项目代码包中找到"));
    }

    @Test
    void outOfClosure_whenUnrelatedHint() {
        CallChainFrame sink = frame("com.example.App.doPost()V", "com.example.App", "doPost", "x");
        CallChainAuditContext ctx = baseCtx(sink);
        when(extractor.loadFullMethodBlock(eq(archiveSession), any(String.class))).thenReturn(null);

        SupplementMethodResult result = service.resolve(ctx, archiveSession,
                SupplementMethodRequest.builder()
                        .requestedMethods(Collections.singletonList(
                                "com.other.TotallyUnrelated.foo()V"))
                        .build());

        assertEquals(SupplementMethodStatus.OUT_OF_CLOSURE, result.getItems().get(0).getStatus());
    }

    @Test
    void ambiguousDistinctSignatures_rejected() {
        CallChainFrame a = frame("com.example.Foo.bar(I)V", "com.example.Foo", "bar", "a");
        CallChainFrame b = frame("com.example.Foo.bar(Ljava/lang/String;)V",
                "com.example.Foo", "bar", "b");
        // Craft hint that equals both via endsWith matching — use partial that matches both?
        // Our detectExactAmbiguity uses signatureMatches equality/endsWith.
        // Use hint that equals neither fully but... better: put two frames whose logical
        // signatures both equal the same hint is impossible. Use hint that is suffix of both?
        // Actually: h.equals(s) || s.endsWith(h) || h.endsWith(s)
        // If hint is "bar(I)V" — only first ends with it? com.example.Foo.bar(I)V ends with bar(I)V
        // second doesn't. So not ambiguous.
        // If hint is the full first signature, only one exact. Need two different sigs both matching.
        // Use hint "Foo.bar" with endsWith — neither ends with Foo.bar typically.
        // Simpler approach: call detect via two frames with same method and use hint equal to both
        // logical signatures somehow — can't.
        // Instead test AMBIGUOUS by making signatureMatches true for both with hint "bar":
        // signatureMatches: h.equals(s) || s.endsWith(h) || h.endsWith(s)
        // "com.example.Foo.bar(I)V".endsWith("bar") is false
        // Change service? Or use hint that is prefix... h.endsWith(s) if s is short.
        // If s1 and s2 are both "x" — no.
        // Put logicalSignature of both as ending with same string "Foo.bar()V" with different packages:
        CallChainFrame c1 = frame("a.Foo.bar()V", "a.Foo", "bar", "1");
        CallChainFrame c2 = frame("b.Foo.bar()V", "b.Foo", "bar", "2");
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .chainFrames(Arrays.asList(c1, c2))
                .build();
        // hint "Foo.bar()V" → both signatures end with Foo.bar()V
        SupplementMethodResult result = service.resolve(ctx, archiveSession,
                SupplementMethodRequest.builder()
                        .requestedMethods(Collections.singletonList("Foo.bar()V"))
                        .build());

        assertEquals(SupplementMethodStatus.AMBIGUOUS, result.getItems().get(0).getStatus());
        assertEquals(0, result.getSentThisRound());
    }

    @Test
    void buildFallbackCandidates_addsInnerClassVariant() {
        CallChainFrame outer = frame(
                "org.owasp.BenchmarkTest.doPost(Ljavax/servlet/http/HttpServletRequest;)V",
                "org.owasp.BenchmarkTest", "doPost", "x");
        CallChainAuditContext ctx = baseCtx(outer);
        List<String> candidates = SupplementMethodService.buildFallbackSignatureCandidates(
                "Test.doSomething(Ljava/lang/String;)Ljava/lang/String;", ctx);

        assertTrue(candidates.contains("Test.doSomething(Ljava/lang/String;)Ljava/lang/String;"));
        assertTrue(candidates.stream().anyMatch(c ->
                c.contains("BenchmarkTest$Test.doSomething")));
    }

    @Test
    void nullContext_okFalse() {
        SupplementMethodResult result = service.resolve(null, archiveSession,
                SupplementMethodRequest.builder()
                        .requestedMethods(Collections.singletonList("x.y()V"))
                        .build());
        assertFalse(result.isOk());
    }

    private static CallChainAuditContext baseCtx(CallChainFrame... frames) {
        return CallChainAuditContext.builder()
                .defectId(42L)
                .chainFrames(Arrays.asList(frames))
                .build();
    }

    private static CallChainFrame frame(String sig, String className, String method, String block) {
        return CallChainFrame.builder()
                .logicalSignature(sig)
                .normalizedSignature(sig)
                .className(className)
                .methodName(method)
                .methodBlock(block)
                .fullCode(block != null)
                .codeSource(block != null ? CallChainFrame.CodeSource.PROJECT
                        : CallChainFrame.CodeSource.MISSING)
                .role(CallChainFrame.FrameRole.INTERMEDIATE)
                .index(0)
                .build();
    }
}
