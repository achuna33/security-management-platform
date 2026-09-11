package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * GoMethodHintResolver 匹配矩阵与拒猜纪律的单测
 * (docs/multi-language-dify-audit-dsl-design.md §6.2 / §15)。
 */
class GoMethodHintResolverTest {

    private static final String USER_QUERY =
            "go:github.com/acme/pay/internal/service#UserService.Query func(string) (*Rows, error)";
    private static final String ORDER_QUERY =
            "go:github.com/acme/pay/internal/service#OrderService.Query func(string) (*Rows, error)";
    private static final String LOAD_CONFIG =
            "go:github.com/acme/pay/internal/util#LoadConfig func(string) error";

    private static CallChainFrame goFrame(String logicalSignature, String methodName, String line) {
        return CallChainFrame.builder()
                .logicalSignature(logicalSignature)
                .methodName(methodName)
                .line(line)
                .role(CallChainFrame.FrameRole.INTERMEDIATE)
                .build();
    }

    private static List<CallChainFrame> defaultScope() {
        return new ArrayList<>(Arrays.asList(
                goFrame(USER_QUERY, "Query", "41"),
                goFrame(ORDER_QUERY, "Query", "77"),
                goFrame(LOAD_CONFIG, "LoadConfig", "12")));
    }

    @Test
    void exactFullLogicalIdWins() {
        CallChainFrame frame = GoMethodHintResolver.resolveFrame(USER_QUERY, defaultScope());
        assertEquals(USER_QUERY, frame.getLogicalSignature());
    }

    @Test
    void hintWithoutFuncSuffixMatchesByPkgReceiverMethod() {
        CallChainFrame frame = GoMethodHintResolver.resolveFrame(
                "go:github.com/acme/pay/internal/service#UserService.Query", defaultScope());
        assertEquals(USER_QUERY, frame.getLogicalSignature());
    }

    @Test
    void hintWithLineSuffixVariantMatches() {
        CallChainFrame frame = GoMethodHintResolver.resolveFrame(
                "go:github.com/acme/pay/internal/service#UserService.Query@L41", defaultScope());
        assertEquals(USER_QUERY, frame.getLogicalSignature());
    }

    @Test
    void degradedFullPackagePathMatches() {
        CallChainFrame frame = GoMethodHintResolver.resolveFrame(
                "github.com/acme/pay/internal/service.UserService.Query", defaultScope());
        assertEquals(USER_QUERY, frame.getLogicalSignature());
    }

    @Test
    void degradedShortPackageSuffixMatches() {
        List<String> hints = Arrays.asList(
                "acme/pay/internal/service.UserService.Query",
                "internal/service.UserService.Query",
                "service.UserService.Query");
        for (String hint : hints) {
            CallChainFrame frame = GoMethodHintResolver.resolveFrame(hint, defaultScope());
            assertEquals(USER_QUERY, frame.getLogicalSignature(), "hint 应命中 UserService.Query: " + hint);
        }
    }

    @Test
    void degradedPackageLevelFunctionMatches() {
        CallChainFrame frame = GoMethodHintResolver.resolveFrame(
                "internal/util.LoadConfig", defaultScope());
        assertEquals(LOAD_CONFIG, frame.getLogicalSignature());
    }

    @Test
    void receiverMethodMatches() {
        CallChainFrame frame = GoMethodHintResolver.resolveFrame("UserService.Query", defaultScope());
        assertEquals(USER_QUERY, frame.getLogicalSignature());
    }

    @Test
    void pointerReceiverHintMatches() {
        CallChainFrame frame = GoMethodHintResolver.resolveFrame("(*UserService).Query", defaultScope());
        assertEquals(USER_QUERY, frame.getLogicalSignature());
    }

    @Test
    void bareMethodNameUniqueMatches() {
        CallChainFrame frame = GoMethodHintResolver.resolveFrame("LoadConfig", defaultScope());
        assertEquals(LOAD_CONFIG, frame.getLogicalSignature());
    }

    @Test
    void bareMethodNameAmbiguousRefusesToGuess() {
        // UserService.Query 与 OrderService.Query 同名方法,裸名必须拒猜
        assertNull(GoMethodHintResolver.resolveFrame("Query", defaultScope()));
        List<String> candidates = GoMethodHintResolver.candidatesFor("Query", defaultScope());
        assertTrue(candidates.contains(USER_QUERY));
        assertTrue(candidates.contains(ORDER_QUERY));
        assertEquals(2, candidates.size());
    }

    @Test
    void ambiguityResolvedByReceiver() {
        CallChainFrame frame = GoMethodHintResolver.resolveFrame("OrderService.Query", defaultScope());
        assertEquals(ORDER_QUERY, frame.getLogicalSignature());
    }

    @Test
    void lineDisambiguatesSameReceiverDuplicates() {
        // 同接收者同名方法(多路径调用点变体),行号消歧
        CallChainFrame dup = goFrame(
                "go:github.com/acme/pay/internal/service#UserService.Query func(string) (*Rows, error)@L99",
                "Query", "99");
        List<CallChainFrame> scope = new ArrayList<>(Arrays.asList(
                goFrame(USER_QUERY, "Query", "41"), dup));
        CallChainFrame frame = GoMethodHintResolver.resolveFrame(
                "go:github.com/acme/pay/internal/service#UserService.Query@L99", scope);
        assertEquals("99", frame.getLine());
        // 无行号则拒猜
        assertNull(GoMethodHintResolver.resolveFrame(
                "go:github.com/acme/pay/internal/service#UserService.Query@L77", scope));
    }

    @Test
    void javaFramesIgnoredInGoScope() {
        CallChainFrame javaFrame = CallChainFrame.builder()
                .logicalSignature("com.example.Foo.query(Ljava/lang/String;)V")
                .className("com.example.Foo")
                .methodName("query")
                .build();
        List<CallChainFrame> scope = new ArrayList<>(defaultScope());
        scope.add(javaFrame);
        CallChainFrame frame = GoMethodHintResolver.resolveFrame("query", scope);
        // Java 帧不参与 Go 匹配;scope 内无 Go 的 query 方法 → miss
        assertNull(frame);
    }

    @Test
    void fallbackCandidatesGenerateVariants() {
        List<String> candidates = GoMethodHintResolver.fallbackCandidates(
                "go:github.com/acme/pay/internal/service#UserService.Query func(string) (*Rows, error)@L41");
        assertEquals("go:github.com/acme/pay/internal/service#UserService.Query func(string) (*Rows, error)@L41",
                candidates.get(0));
        assertTrue(candidates.contains("go:github.com/acme/pay/internal/service#UserService.Query func(string) (*Rows, error)"));
        assertTrue(candidates.contains("go:github.com/acme/pay/internal/service#UserService.Query"));
        assertTrue(candidates.contains("github.com/acme/pay/internal/service#UserService.Query"));
    }

    @Test
    void fallbackCandidatesNormalizePointerReceiver() {
        List<String> candidates = GoMethodHintResolver.fallbackCandidates(
                "go:github.com/acme/pay/internal/service#(*UserService).Query");
        assertTrue(candidates.contains("go:github.com/acme/pay/internal/service#(*UserService).Query"));
        assertTrue(candidates.contains("go:github.com/acme/pay/internal/service#UserService.Query"));
    }

    @Test
    void malformedHintsReturnNull() {
        assertNull(GoMethodHintResolver.resolveFrame(null, defaultScope()));
        assertNull(GoMethodHintResolver.resolveFrame("  ", defaultScope()));
        assertNull(GoMethodHintResolver.resolveFrame("go:", defaultScope()));
        assertNull(GoMethodHintResolver.resolveFrame("go:nodash", defaultScope()));
        assertNull(GoMethodHintResolver.resolveFrame(USER_QUERY, null));
    }

    @Test
    void contextRoutesGoHintsToGoResolver() {
        // ctx.language=go 时,即使 hint 是退化格式也走 Go 解析
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .language("go")
                .chainFrames(defaultScope())
                .build();
        CallChainFrame frame = ctx.resolveFrameByMethodHint("UserService.Query");
        assertEquals(USER_QUERY, frame.getLogicalSignature());
        // 裸名歧义拒猜同样生效
        assertNull(ctx.resolveFrameByMethodHint("Query"));
        assertTrue(ctx.isGoContext());
    }

    @Test
    void contextRoutesGoHintEvenWithoutLanguageFlag() {
        // 防御:hint 自带 go: 前缀时即使 language 未判定也走 Go 解析
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .chainFrames(defaultScope())
                .build();
        CallChainFrame frame = ctx.resolveFrameByMethodHint(
                "go:github.com/acme/pay/internal/service#UserService.Query");
        assertEquals(USER_QUERY, frame.getLogicalSignature());
    }

    @Test
    void languageDetectionChain() {
        List<CallChainFrame> goFrames = defaultScope();
        assertEquals("go", AuditLanguageResolver.detect(goFrames, null, null));
        assertEquals("go", AuditLanguageResolver.detect(null, "{\"schemaVersion\":\"go-call-graph/v1\"}", null));
        assertEquals("go", AuditLanguageResolver.detect(null, null, "golang"));
        assertEquals("go", AuditLanguageResolver.detect(null, null, "GO"));
        assertEquals("go", AuditLanguageResolver.detect(null, null, "go语言"));
        assertEquals("java", AuditLanguageResolver.detect(null, null, "java源码"));
        // projectLanguage 为空按 LanguageCodes 既有默认归为 java(存量 Java 项目锚点)
        assertEquals("java", AuditLanguageResolver.detect(null, null, null));
        assertEquals("java", AuditLanguageResolver.detect(null, "{\"schemaVersion\":\"java-cpg/v9\"}", "  "));
        // 归一后仍未知的语言返回小写短码(阶段二走 default 段)
        assertEquals("python", AuditLanguageResolver.detect(null, null, "Python"));
        assertEquals("php", AuditLanguageResolver.detect(null, null, "PHP"));
        assertEquals("php", AuditLanguageResolver.detect(null, null, "php语言"));
        // 帧无 go: 时，project.language 兜底生效（修复前恒传 null → 误判 java）
        assertEquals("php", AuditLanguageResolver.detect(
                Collections.singletonList(CallChainFrame.builder()
                        .logicalSignature("App\\Controller\\UserController::index")
                        .methodName("index")
                        .build()),
                null,
                "php"));
    }
}
