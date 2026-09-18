package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CsharpMethodHintResolverTest {

    @Test
    void exactLogicalIdResolves() {
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("csharp:Home.cs#HomeController.Index")
                .methodName("Index")
                .build();
        assertSame(frame, CsharpMethodHintResolver.INSTANCE.resolveFrame(
                "csharp:Home.cs#HomeController.Index", Collections.singletonList(frame)));
    }

    @Test
    void uniqueMethodNameResolvesWhenLanguageIsCsharp() {
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("csharp:Db.cs#Db.Query")
                .methodName("Query")
                .build();
        assertSame(frame, CsharpMethodHintResolver.INSTANCE.resolveFrame(
                "Query", Collections.singletonList(frame)));
    }

    @Test
    void ambiguousMethodNameRefusesToGuess() {
        CallChainFrame a = CallChainFrame.builder()
                .logicalSignature("csharp:A.cs#A.Run")
                .methodName("Run")
                .build();
        CallChainFrame b = CallChainFrame.builder()
                .logicalSignature("csharp:B.cs#B.Run")
                .methodName("Run")
                .build();
        assertEquals(null, CsharpMethodHintResolver.INSTANCE.resolveFrame("Run", Arrays.asList(a, b)));
    }

    @Test
    void supportsCsharpPrefixAndLanguage() {
        assertTrue(CsharpMethodHintResolver.INSTANCE.supports(null, "csharp:Home.cs#Index"));
        assertTrue(CsharpMethodHintResolver.INSTANCE.supports(null, "csharp-il:App::T::M"));
        assertTrue(CsharpMethodHintResolver.INSTANCE.supports(null, "asp:default.asp#line3"));
        assertTrue(CsharpMethodHintResolver.INSTANCE.supports("csharp", "Index"));
        assertFalse(CsharpMethodHintResolver.INSTANCE.supports("java", "com.foo.Bar.baz"));
    }

    @Test
    void hitDefectFenceIsCsharpWhenDialectOrLanguageSet() {
        CallChainAuditContext withDialect = CallChainAuditContext.builder()
                .language("csharp")
                .auditDialect(AuditDialectResolver.fromLanguage("csharp"))
                .build();
        assertEquals("csharp", withDialect.supplementFence());
        CallChainAuditContext languageOnly = CallChainAuditContext.builder()
                .language("csharp")
                .build();
        assertEquals("csharp", languageOnly.supplementFence());
    }
}
