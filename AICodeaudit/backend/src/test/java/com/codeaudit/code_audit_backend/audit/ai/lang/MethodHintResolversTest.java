package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * L3 SPI 调度与 CallChainAuditContext 委托。
 */
class MethodHintResolversTest {

    @Test
    void select_goHint_prefersGoEvenWhenLanguageIsJava() {
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("go:github.com/org/proj#UserService.Query func(string) error")
                .methodName("Query")
                .build();
        CallChainFrame resolved = MethodHintResolvers.resolveFrame("java",
                "go:github.com/org/proj#UserService.Query func(string) error",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void select_goLanguage_usesGoEvenWithoutPrefix() {
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("go:github.com/org/proj#UserService.Query func(string) error")
                .methodName("Query")
                .build();
        CallChainFrame resolved = MethodHintResolvers.resolveFrame("go", "UserService.Query",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void select_java_default() {
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("com.example.OrderService.getList()Ljava/util/List;")
                .className("com.example.OrderService")
                .methodName("getList")
                .build();
        CallChainFrame resolved = MethodHintResolvers.resolveFrame("java", "OrderService.getList",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void select_phpLanguage_usesPhpResolver() {
        assertSame(PhpMethodHintResolver.INSTANCE, MethodHintResolvers.select("php", "Foo::bar"));
    }

    @Test
    void select_phpHint_prefersPhpEvenWhenLanguageIsJava() {
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("php:app/Http/Controllers/UserController.php#show#18")
                .methodName("show")
                .build();
        CallChainFrame resolved = MethodHintResolvers.resolveFrame("java",
                "php:app/Http/Controllers/UserController.php#show#18",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void select_jsLanguage_usesJsResolver() {
        assertSame(JsMethodHintResolver.INSTANCE, MethodHintResolvers.select("javascript", "Validator.check"));
    }

    @Test
    void select_jsHint_prefersJsEvenWhenLanguageIsJava() {
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("js:src/services/userService.js#queryUser#24")
                .methodName("queryUser")
                .build();
        CallChainFrame resolved = MethodHintResolvers.resolveFrame("java",
                "js:src/services/userService.js#queryUser#24",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void fallbackCandidates_jsStripsPrefixAndLine() {
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .language("javascript")
                .chainFrames(Collections.singletonList(CallChainFrame.builder()
                        .logicalSignature("js:src/services/userService.js#queryUser#24")
                        .className("src/services/userService.js")
                        .methodName("queryUser")
                        .build()))
                .build();
        List<String> viaSpi = MethodHintResolvers.fallbackCandidates(
                "js:src/services/userService.js#queryUser#24", ctx);
        assertTrue(viaSpi.contains("js:src/services/userService.js#queryUser#24"));
        assertTrue(viaSpi.contains("src/services/userService.js#queryUser#24"));
        assertTrue(viaSpi.contains("src/services/userService.js#queryUser"));
    }

    @Test
    void fallbackCandidates_javaIncludesImplAndInnerVariants() {
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .language("java")
                .chainFrames(Collections.singletonList(CallChainFrame.builder()
                        .logicalSignature("com.example.OrderService.getList()Ljava/util/List;")
                        .className("com.example.OrderService")
                        .methodName("getList")
                        .build()))
                .build();
        List<String> viaSpi = MethodHintResolvers.fallbackCandidates("OrderService.getList", ctx);
        assertTrue(viaSpi.contains("OrderService.getList"));
        assertTrue(viaSpi.stream().anyMatch(s -> s.contains("com.example.OrderService.getList")));
    }

    @Test
    void fallbackCandidates_phpStripsPrefixAndLine() {
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .language("php")
                .chainFrames(Collections.singletonList(CallChainFrame.builder()
                        .logicalSignature("php:app/Services/UserService.php#handle#27")
                        .className("app/Services/UserService.php")
                        .methodName("handle")
                        .build()))
                .build();
        List<String> viaSpi = MethodHintResolvers.fallbackCandidates(
                "php:app/Services/UserService.php#handle#27", ctx);
        assertTrue(viaSpi.contains("php:app/Services/UserService.php#handle#27"));
        assertTrue(viaSpi.contains("app/Services/UserService.php#handle#27"));
        assertTrue(viaSpi.contains("app/Services/UserService.php#handle"));
    }

    @Test
    void fallbackCandidates_goStripsLineSuffix() {
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .language("go")
                .chainFrames(Collections.singletonList(CallChainFrame.builder()
                        .logicalSignature("go:github.com/org/proj#UserService.Query func(string) error")
                        .methodName("Query")
                        .build()))
                .build();
        String hint = "go:github.com/org/proj#UserService.Query func(string) error@L42";
        List<String> viaSpi = MethodHintResolvers.fallbackCandidates(hint, ctx);
        assertTrue(viaSpi.size() >= 2);
        assertTrue(viaSpi.stream().anyMatch(s -> !s.contains("@L")));
    }

    @Test
    void context_resolveFrame_delegatesToSpi() {
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .language("java")
                .chainFrames(Arrays.asList(
                        CallChainFrame.builder()
                                .logicalSignature("com.example.A.readFile(Ljava/lang/String;)V")
                                .className("com.example.A")
                                .methodName("readFile")
                                .build(),
                        CallChainFrame.builder()
                                .logicalSignature("com.example.B.readFile(Ljava/lang/String;)V")
                                .className("com.example.B")
                                .methodName("readFile")
                                .build()))
                .build();
        assertNull(ctx.resolveFrameByMethodHint("readFile"));
        CallChainFrame hit = ctx.resolveFrameByMethodHint("com.example.A.readFile");
        assertNotNull(hit);
        assertEquals("com.example.A", hit.getClassName());
    }

    @Test
    void select_csharpLanguage_usesCsharpResolver() {
        assertSame(CsharpMethodHintResolver.INSTANCE, MethodHintResolvers.select("csharp", "Index"));
    }

    @Test
    void select_csharpHint_prefersCsharpEvenWhenLanguageIsJava() {
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("csharp:Home.cs#HomeController.Index")
                .methodName("Index")
                .build();
        CallChainFrame resolved = MethodHintResolvers.resolveFrame("java",
                "csharp:Home.cs#HomeController.Index",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }
}
