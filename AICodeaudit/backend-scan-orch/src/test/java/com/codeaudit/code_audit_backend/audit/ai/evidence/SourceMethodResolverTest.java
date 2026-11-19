package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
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
}
