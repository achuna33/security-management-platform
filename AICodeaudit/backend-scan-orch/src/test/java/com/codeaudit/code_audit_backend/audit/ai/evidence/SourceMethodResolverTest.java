package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class SourceMethodResolverTest {
    private static final String SOURCE = "class Orders {\n"
            + "  String load(int id) {\n"
            + "    String text = \"} not a boundary\";\n"
            + "    return text;\n"
            + "  }\n"
            + "  String load(String id) { return id; }\n"
            + "}\n";

    @Test
    void provesJavaMethodRangeWithoutTreatingBracesInStringsAsBoundaries() {
        SourceEvidenceBundle result = resolve(SOURCE, "load", 2, 24000);
        assertEquals("FOUND", result.getResolution());
        assertEquals("METHOD_COMPLETE", result.getExtent());
        assertFalse(result.isTruncated());
        assertEquals(2, result.getResolvedMethodRange().getStartLine());
        assertEquals(5, result.getResolvedMethodRange().getEndLine());
        assertTrue(result.getContent().contains("return text"));
        assertFalse(result.getContent().contains("return id"));
    }

    @Test
    void distinguishesAmbiguousMissingSignatureOnlyAndParserFailure() {
        assertEquals("AMBIGUOUS", resolve(SOURCE, "load", null, 24000).getResolution());
        assertEquals("NOT_FOUND", resolve(SOURCE, "absent", 2, 24000).getResolution());
        assertEquals("SIGNATURE_ONLY", resolve("interface Orders { String load(); }", "load", 1, 24000).getExtent());
        assertEquals("ERROR", resolve("class Orders { String load() {", "load", 1, 24000).getResolution());
        SourceEvidenceBundle unsupported = SourceMethodResolver.resolve("a.zip", "orders.py",
                "def load(): pass".getBytes(StandardCharsets.UTF_8), "load", 1, 24000);
        assertEquals("UNSUPPORTED", unsupported.getResolution());
    }

    @Test
    void deliveryClippingDoesNotEraseExtractionProofOrPretendFullDelivery() {
        SourceEvidenceBundle result = resolve(SOURCE, "load", 2, 20);
        assertEquals("METHOD_COMPLETE", result.getExtent());
        assertTrue(result.isTruncated());
        assertEquals(5, result.getExtractedRange().getEndLine());
        assertTrue(result.getDeliveredRange().getEndLine() < result.getExtractedRange().getEndLine());
        assertNotNull(result.getNextLine());
    }

    private SourceEvidenceBundle resolve(String source, String name, Integer line, int maxChars) {
        return SourceMethodResolver.resolve("a.zip", "Orders.java", source.getBytes(StandardCharsets.UTF_8),
                name, line, maxChars);
    }

    @Test
    void exactEndColumnExcludesNextMethodOnSameLineAndPreservesUnicode() {
        String source = "// 中文😀\r\nclass Orders {\r\n\tString load() { return \"订单😀\"; } String other() { return \"no\"; }\r\n}";
        SourceEvidenceBundle result = resolve(source, "load", 3, 24000);
        assertEquals("FOUND", result.getResolution());
        assertEquals("String load() { return \"订单😀\"; }", result.getContent());
        assertEquals(result.getResolvedMethodRange(), result.getDeliveredRange());
    }

    @Test
    void scriptFactsMatchByShortQualifiedOrNamespacedNameAndRejectChangedSource() {
        String text = "<?php\nclass CartService {\n    public function total($items) { return count($items); }\n}\n";
        byte[] source = text.getBytes(StandardCharsets.UTF_8);
        SourceMethodBoundary cart = new SourceMethodBoundary();
        cart.setContractVersion(2);
        cart.setFile("app/Orders.php");
        cart.setMethodName("total");
        cart.setQualifiedName("App\\Services\\CartService::total");
        cart.setSourceSha256(SourceEvidenceBundle.sha256(source));
        cart.setByteStart(text.indexOf("public function total"));
        cart.setByteEndExclusive(text.indexOf("count($items); }") + "count($items); }".length());
        cart.setParser("nikic/php-parser");
        cart.setParserVersion("v5.8.0");
        cart.setParseStatus("PARSED");
        cart.setBodyState("BODY_PRESENT");
        List<SourceMethodBoundary> facts = Collections.singletonList(cart);
        String file = "app/Orders.php";

        SourceEvidenceBundle shortName = SourceMethodResolver.resolve("a.zip", file, source, "total", null, 24000, facts);
        assertEquals("FOUND", shortName.getResolution());
        assertEquals("METHOD_COMPLETE", shortName.getExtent());
        assertEquals("public function total($items) { return count($items); }", shortName.getContent());
        assertEquals("nikic/php-parser/v5.8.0/boundary-v2", shortName.getExtractorVersion());

        // 调用链帧从 logicalId 取到的限定段只有短类名，worker 的 qualifiedName 带命名空间
        assertEquals("FOUND", SourceMethodResolver.resolve("a.zip", file, source,
                "CartService::total", null, 24000, facts).getResolution());
        assertEquals("FOUND", SourceMethodResolver.resolve("a.zip", file, source,
                "App\\Services\\CartService::total", null, 24000, facts).getResolution());
        // 别的类、只给类名都不算命中；不带 :: 的请求不做命名空间放宽
        assertEquals("UNSUPPORTED", SourceMethodResolver.resolve("a.zip", file, source,
                "OrderService::total", null, 24000, facts).getResolution());
        assertEquals("UNSUPPORTED", SourceMethodResolver.resolve("a.zip", file, source,
                "CartService", null, 24000, facts).getResolution());
        assertEquals("UNSUPPORTED", SourceMethodResolver.resolve("a.zip", file, source,
                "Services\\CartService", null, 24000, facts).getResolution());

        // 源码在扫描后变过：事实作废，不交付
        SourceEvidenceBundle stale = SourceMethodResolver.resolve("a.zip", file,
                (text + "// patched\n").getBytes(StandardCharsets.UTF_8), "total", null, 24000, facts);
        assertEquals("UNSUPPORTED", stale.getResolution());
        assertEquals("METHOD_BOUNDARY_SOURCE_MISMATCH", stale.getReasonCode());

        // 契约版本 / 解析器不对的事实不参与匹配
        SourceMethodBoundary wrongContract = new SourceMethodBoundary();
        wrongContract.setContractVersion(1);
        wrongContract.setFile(file);
        wrongContract.setMethodName("total");
        wrongContract.setParser("nikic/php-parser");
        SourceEvidenceBundle invalid = SourceMethodResolver.resolve("a.zip", file, source, "total", null, 24000,
                Collections.singletonList(wrongContract));
        assertEquals("UNSUPPORTED", invalid.getResolution());
        assertEquals("METHOD_BOUNDARY_FACTS_INVALID", invalid.getReasonCode());
    }

    @Test
    void exactPathFactsWinOverTailMatchesAndValidTailFactsRescueStaleExactOnes() {
        byte[] source = "def run():\n    return 1\n".getBytes(StandardCharsets.UTF_8);
        String sha = SourceEvidenceBundle.sha256(source);
        String nothing = String.join("", Collections.nCopies(64, "0"));
        // 条目 a/b/c.py；事实里既有 a/b/c.py、又有只差目录前缀的 b/c.py（两份内容相同）
        SourceEvidenceBundle exact = SourceMethodResolver.resolve("a.zip", "a/b/c.py", source, "run", null, 24000,
                Arrays.asList(pythonFact("a/b/c.py", "run", source, sha), pythonFact("b/c.py", "run", source, sha)));
        assertEquals("FOUND", exact.getResolution(), "精确命中不被尾段事实搅成歧义");

        // 精确事实陈旧（扫描后文件变过又改回……这里只模拟 sha 对不上）：按 sha 被拒，尾段的有效事实顶上
        SourceEvidenceBundle rescued = SourceMethodResolver.resolve("a.zip", "a/b/c.py", source, "run", null, 24000,
                Arrays.asList(pythonFact("a/b/c.py", "run", source, nothing), pythonFact("b/c.py", "run", source, sha)));
        assertEquals("FOUND", rescued.getResolution());

        // 都对不上就都不算
        SourceEvidenceBundle rejected = SourceMethodResolver.resolve("a.zip", "a/b/c.py", source, "run", null, 24000,
                Arrays.asList(pythonFact("a/b/c.py", "run", source, nothing), pythonFact("b/c.py", "run", source, nothing)));
        assertEquals("UNSUPPORTED", rejected.getResolution());
        assertEquals("METHOD_BOUNDARY_SOURCE_MISMATCH", rejected.getReasonCode());
    }

    private static SourceMethodBoundary pythonFact(String file, String name, byte[] source, String sha) {
        SourceMethodBoundary fact = new SourceMethodBoundary();
        fact.setContractVersion(2);
        fact.setFile(file);
        fact.setMethodName(name);
        fact.setQualifiedName(name);
        fact.setSourceSha256(sha);
        fact.setByteStart(0);
        fact.setByteEndExclusive(source.length);
        fact.setParser("python/ast");
        fact.setParserVersion("3.14.0");
        fact.setParseStatus("PARSED");
        fact.setBodyState("BODY_PRESENT");
        return fact;
    }
}
