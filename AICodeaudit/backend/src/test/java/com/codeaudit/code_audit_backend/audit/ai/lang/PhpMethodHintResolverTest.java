package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PHP 补码 hint 解析矩阵(docs/multi-language-dify-audit-dsl-design.md §6.4)。
 */
class PhpMethodHintResolverTest {

    private static CallChainFrame phpFrame(String file, String method, String line) {
        String sig = "php:" + file + "#" + method + (line != null ? "#" + line : "");
        return CallChainFrame.builder()
                .logicalSignature(sig)
                .className(file)
                .methodName(method)
                .file(file)
                .line(line)
                .build();
    }

    @Test
    void exactFullSignature() {
        CallChainFrame frame = phpFrame("app/Http/Controllers/UserController.php", "show", "18");
        CallChainFrame resolved = PhpMethodHintResolver.INSTANCE.resolveFrame(
                "php:app/Http/Controllers/UserController.php#show#18",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void signatureWithoutLineMatchesByFileAndMethod() {
        CallChainFrame frame = phpFrame("app/Http/Controllers/UserController.php", "show", "18");
        CallChainFrame resolved = PhpMethodHintResolver.INSTANCE.resolveFrame(
                "php:app/Http/Controllers/UserController.php#show",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void relativeFilePathTailAligns() {
        CallChainFrame frame = phpFrame("app/Http/Controllers/UserController.php", "show", "18");
        CallChainFrame resolved = PhpMethodHintResolver.INSTANCE.resolveFrame(
                "php:Http/Controllers/UserController.php#show",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void degradedClassMethod() {
        CallChainFrame frame = phpFrame("app/Http/Controllers/UserController.php", "show", "18");
        CallChainFrame resolved = PhpMethodHintResolver.INSTANCE.resolveFrame(
                "UserController::show", Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void namespacedClassMethodUsesTerminalClassName() {
        CallChainFrame frame = phpFrame("app/Http/Controllers/UserController.php", "show", "18");
        CallChainFrame resolved = PhpMethodHintResolver.INSTANCE.resolveFrame(
                "App\\Http\\Controllers\\UserController::show",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void identifiersAreCaseInsensitive() {
        CallChainFrame frame = phpFrame("app/Services/UserService.php", "getUser", "42");
        CallChainFrame resolved = PhpMethodHintResolver.INSTANCE.resolveFrame(
                "USERSERVICE::GETUSER", Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void bareFunctionNameUniqueOnChain() {
        CallChainFrame target = phpFrame("app/helpers.php", "load_config", "5");
        CallChainFrame other = phpFrame("app/Services/UserService.php", "getUser", "42");
        CallChainFrame resolved = PhpMethodHintResolver.INSTANCE.resolveFrame(
                "load_config", Arrays.asList(target, other));
        assertSame(target, resolved);
    }

    @Test
    void frameWithoutPhpSignatureFallsBackToMethodNameAndFile() {
        // PHP 引擎合成图形态:className 承载文件路径,无逻辑签名前缀
        CallChainFrame frame = CallChainFrame.builder()
                .className("app/Services/UserService.php")
                .methodName("handle")
                .file("app/Services/UserService.php")
                .build();
        CallChainFrame resolved = PhpMethodHintResolver.INSTANCE.resolveFrame(
                "UserService::handle", Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void ambiguousMethodRejected() {
        CallChainFrame a = phpFrame("app/Http/Controllers/AdminController.php", "show", "10");
        CallChainFrame b = phpFrame("app/Http/Controllers/UserController.php", "show", "20");
        assertNull(PhpMethodHintResolver.INSTANCE.resolveFrame(
                "show", Arrays.asList(a, b)));
    }

    @Test
    void ambiguousSameFileMethodDisambiguatedByLine() {
        CallChainFrame a = phpFrame("app/Http/Controllers/UserController.php", "show", "10");
        CallChainFrame b = phpFrame("app/Http/Controllers/UserController.php", "show", "20");
        CallChainFrame resolved = PhpMethodHintResolver.INSTANCE.resolveFrame(
                "php:app/Http/Controllers/UserController.php#show#20", Arrays.asList(a, b));
        assertSame(b, resolved);
    }

    @Test
    void filePathOnlyHintResolvesNoFrame() {
        CallChainFrame frame = phpFrame("app/Models/User.php", "find", "1");
        assertNull(PhpMethodHintResolver.INSTANCE.resolveFrame(
                "app/Models/User.php", Collections.singletonList(frame)));
    }

    @Test
    void candidatesForAmbiguousHintListsFullSignatures() {
        CallChainFrame a = phpFrame("app/Http/Controllers/AdminController.php", "show", "10");
        CallChainFrame b = phpFrame("app/Http/Controllers/UserController.php", "show", "20");
        List<String> candidates = PhpMethodHintResolver.candidatesFor(
                "show", Arrays.asList(a, b));
        assertEquals(2, candidates.size());
        assertTrue(candidates.contains(a.getLogicalSignature()));
        assertTrue(candidates.contains(b.getLogicalSignature()));
    }

    @Test
    void fallbackCandidatesStripPrefixAndLine() {
        List<String> candidates = PhpMethodHintResolver.INSTANCE.fallbackCandidates(
                "php:app/Http/Controllers/UserController.php#show#18", null);
        assertEquals(Arrays.asList(
                "php:app/Http/Controllers/UserController.php#show#18",
                "app/Http/Controllers/UserController.php#show#18",
                "php:app/Http/Controllers/UserController.php#show",
                "app/Http/Controllers/UserController.php#show"), candidates);
    }

    @Test
    void fallbackCandidatesKeepDegradedFormAsIs() {
        List<String> candidates = PhpMethodHintResolver.INSTANCE.fallbackCandidates(
                "UserController::show", null);
        assertEquals(Collections.singletonList("UserController::show"), candidates);
    }

    @Test
    void supportsMatrix() {
        assertTrue(PhpMethodHintResolver.INSTANCE.supports(null, "php:app/Foo.php#bar#1"));
        assertTrue(PhpMethodHintResolver.INSTANCE.supports(null, "Foo::bar"));
        assertTrue(PhpMethodHintResolver.INSTANCE.supports("php", "some_function"));
        assertFalse(PhpMethodHintResolver.INSTANCE.supports("java", "com.foo.Bar.baz"));
        assertFalse(PhpMethodHintResolver.INSTANCE.supports("go", "pkg.A.B"));
    }

    @Test
    void parseRejectsIncompleteForms() {
        assertNull(PhpMethodHintResolver.parse("php:"));
        assertNull(PhpMethodHintResolver.parse("php:nofile.php"));
        assertNull(PhpMethodHintResolver.parse("::noClass"));
        assertNull(PhpMethodHintResolver.parse("Class::"));
        assertNull(PhpMethodHintResolver.parse("app/Models/User.php"));
    }
}
