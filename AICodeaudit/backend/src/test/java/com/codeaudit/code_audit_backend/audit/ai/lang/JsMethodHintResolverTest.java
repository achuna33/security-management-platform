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
 * JS 补码 hint 解析矩阵(docs/multi-language-dify-audit-dsl-design.md §6.5)。
 */
class JsMethodHintResolverTest {

    private static CallChainFrame jsFrame(String file, String symbol, String line) {
        return CallChainFrame.builder()
                .logicalSignature("js:" + file + "#" + symbol + (line != null ? "#" + line : ""))
                .className(file)
                .methodName(symbol.contains(".")
                        ? symbol.substring(symbol.lastIndexOf('.') + 1) : symbol)
                .file(file)
                .line(line)
                .build();
    }

    @Test
    void exactFullSignature() {
        CallChainFrame frame = jsFrame("src/services/userService.js", "queryUser", "24");
        CallChainFrame resolved = JsMethodHintResolver.INSTANCE.resolveFrame(
                "js:src/services/userService.js#queryUser#24",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void signatureWithoutLineMatchesByFileAndExport() {
        CallChainFrame frame = jsFrame("src/services/userService.js", "queryUser", "24");
        CallChainFrame resolved = JsMethodHintResolver.INSTANCE.resolveFrame(
                "js:src/services/userService.js#queryUser",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void relativeFilePathTailAligns() {
        CallChainFrame frame = jsFrame("src/services/userService.js", "queryUser", "24");
        CallChainFrame resolved = JsMethodHintResolver.INSTANCE.resolveFrame(
                "js:services/userService.js#queryUser",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void classMethodSymbolMatchesByQualifier() {
        CallChainFrame frame = jsFrame("src/utils/Validator.js", "Validator.check", "8");
        CallChainFrame resolved = JsMethodHintResolver.INSTANCE.resolveFrame(
                "js:src/utils/Validator.js#Validator.check",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void moduleExportsPrefixResolvesBareExport() {
        CallChainFrame target = jsFrame("src/services/userService.js", "queryUser", "24");
        CallChainFrame other = jsFrame("src/other.js", "loadConfig", "3");
        CallChainFrame resolved = JsMethodHintResolver.INSTANCE.resolveFrame(
                "module.exports.queryUser", Arrays.asList(target, other));
        assertSame(target, resolved);
    }

    @Test
    void pathHashSymbolDegradedForm() {
        CallChainFrame frame = jsFrame("src/services/userService.js", "queryUser", "24");
        CallChainFrame resolved = JsMethodHintResolver.INSTANCE.resolveFrame(
                "src/services/userService.js#queryUser",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void bareExportNameUniqueOnChain() {
        CallChainFrame target = jsFrame("src/helpers.js", "sanitizeInput", "5");
        CallChainFrame other = jsFrame("src/services/userService.js", "queryUser", "24");
        CallChainFrame resolved = JsMethodHintResolver.INSTANCE.resolveFrame(
                "sanitizeInput", Arrays.asList(target, other));
        assertSame(target, resolved);
    }

    @Test
    void identifiersAreCaseSensitive() {
        CallChainFrame frame = jsFrame("src/services/userService.js", "queryUser", "24");
        // JS 标识符区分大小写:大小写变体不得命中(对齐 Go 纪律,与 PHP 相反)
        assertNull(JsMethodHintResolver.INSTANCE.resolveFrame(
                "module.exports.QUERYUSER", Collections.singletonList(frame)));
    }

    @Test
    void frameWithoutJsSignatureFallsBackToMethodNameAndFile() {
        // JS 合成图形态:className 承载文件路径,无逻辑签名前缀
        CallChainFrame frame = CallChainFrame.builder()
                .className("src/services/userService.js")
                .methodName("handle")
                .file("src/services/userService.js")
                .build();
        CallChainFrame resolved = JsMethodHintResolver.INSTANCE.resolveFrame(
                "src/services/userService.js#handle",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void ambiguousExportRejected() {
        CallChainFrame a = jsFrame("src/services/adminService.js", "queryUser", "10");
        CallChainFrame b = jsFrame("src/services/userService.js", "queryUser", "20");
        assertNull(JsMethodHintResolver.INSTANCE.resolveFrame(
                "queryUser", Arrays.asList(a, b)));
    }

    @Test
    void ambiguousSameFileExportDisambiguatedByLine() {
        CallChainFrame a = jsFrame("src/services/userService.js", "queryUser", "10");
        CallChainFrame b = jsFrame("src/services/userService.js", "queryUser", "20");
        CallChainFrame resolved = JsMethodHintResolver.INSTANCE.resolveFrame(
                "js:src/services/userService.js#queryUser#20", Arrays.asList(a, b));
        assertSame(b, resolved);
    }

    @Test
    void scriptFilePathOnlyHintResolvesNoFrame() {
        CallChainFrame frame = jsFrame("src/services/userService.js", "queryUser", "24");
        assertNull(JsMethodHintResolver.INSTANCE.resolveFrame(
                "src/services/userService.js", Collections.singletonList(frame)));
    }

    @Test
    void candidatesForAmbiguousHintListsFullSignatures() {
        CallChainFrame a = jsFrame("src/services/adminService.js", "queryUser", "10");
        CallChainFrame b = jsFrame("src/services/userService.js", "queryUser", "20");
        List<String> candidates = JsMethodHintResolver.candidatesFor(
                "queryUser", Arrays.asList(a, b));
        assertEquals(2, candidates.size());
        assertTrue(candidates.contains(a.getLogicalSignature()));
        assertTrue(candidates.contains(b.getLogicalSignature()));
    }

    @Test
    void fallbackCandidatesStripPrefixAndLine() {
        List<String> candidates = JsMethodHintResolver.INSTANCE.fallbackCandidates(
                "js:src/services/userService.js#queryUser#24", null);
        assertEquals(Arrays.asList(
                "js:src/services/userService.js#queryUser#24",
                "src/services/userService.js#queryUser#24",
                "js:src/services/userService.js#queryUser",
                "src/services/userService.js#queryUser"), candidates);
    }

    @Test
    void fallbackCandidatesKeepDegradedFormAsIs() {
        List<String> candidates = JsMethodHintResolver.INSTANCE.fallbackCandidates(
                "module.exports.queryUser", null);
        assertEquals(Collections.singletonList("module.exports.queryUser"), candidates);
    }

    @Test
    void supportsMatrix() {
        assertTrue(JsMethodHintResolver.INSTANCE.supports(null, "js:src/Foo.js#bar#1"));
        assertTrue(JsMethodHintResolver.INSTANCE.supports(null, "module.exports.foo"));
        assertTrue(JsMethodHintResolver.INSTANCE.supports("javascript", "someFunction"));
        assertFalse(JsMethodHintResolver.INSTANCE.supports("java", "com.foo.Bar.baz"));
        assertFalse(JsMethodHintResolver.INSTANCE.supports("go", "pkg.A.B"));
        assertFalse(JsMethodHintResolver.INSTANCE.supports("php", "Foo::bar"));
    }

    @Test
    void fileScopeLineRoundTrip() {
        CallChainFrame frame = jsFrame("app.js", "file-scope", "8");
        CallChainFrame resolved = JsMethodHintResolver.INSTANCE.resolveFrame(
                "js:app.js#file-scope#8",
                Collections.singletonList(frame));
        assertSame(frame, resolved);
    }

    @Test
    void parseRejectsIncompleteForms() {
        assertNull(JsMethodHintResolver.parse("js:"));
        assertNull(JsMethodHintResolver.parse("js:nofile.js"));
        assertNull(JsMethodHintResolver.parse("src/services/userService.js"));
        assertNull(JsMethodHintResolver.parse("foo bar"));
        assertNull(JsMethodHintResolver.parse("foo("));
    }
}
