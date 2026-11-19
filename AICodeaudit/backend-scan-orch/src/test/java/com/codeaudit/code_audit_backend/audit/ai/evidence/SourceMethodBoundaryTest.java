package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class SourceMethodBoundaryTest {
    @Test
    void byteRangesPreserveUnicodeCrLfAndExcludeSameLineSuffix() {
        String source = "// 中文😀\r\nfunction load() { return '订单😀'; } const other = 2;\r\n";
        byte[] bytes = source.getBytes(StandardCharsets.UTF_8);
        int start = source.indexOf("function");
        int end = source.indexOf(" const other");
        SourceEvidenceBundle result = SourceEvidenceBundle.fromByteRange("snapshot.zip", "orders.ts", bytes,
                source.substring(0, start).getBytes(StandardCharsets.UTF_8).length,
                source.substring(0, end).getBytes(StandardCharsets.UTF_8).length, 24000);
        assertEquals("FOUND", result.getResolution());
        assertEquals(source.substring(start, end), result.getContent());
        assertEquals(2, result.getExtractedRange().getStartLine());
        assertEquals(1, result.getExtractedRange().getStartColumn());
        assertEquals(end - start + 1, result.getExtractedRange().getEndColumnExclusive());
        assertNotNull(result.getDeliveryReceiptId());
        assertEquals("UNKNOWN", result.getExtent());
        byte[] unicode = "中😀".getBytes(StandardCharsets.UTF_8);
        assertEquals("ERROR", SourceEvidenceBundle.fromByteRange("a", "x.ts", unicode, 1, unicode.length, 20).getResolution());
        assertEquals("ERROR", SourceEvidenceBundle.fromByteRange("a", "x.ts", new byte[]{(byte) 0xff}, 0, 1, 20).getResolution());
    }

    @Test
    void requiresMatchingTrustedParserHashAndUnambiguousMethod() {
        for (String[] language : new String[][]{{"ts", "typescript-api"}, {"py", "python/ast"},
                {"go", "go/parser"}, {"php", "nikic/php-parser"}, {"cs", "roslyn"}}) {
            byte[] bytes = "before\nmethod body\nafter".getBytes(StandardCharsets.UTF_8);
            SourceMethodBoundary boundary = boundary("orders." + language[0], language[1], bytes);
            SourceEvidenceBundle result = resolve(boundary, bytes, Collections.singletonList(boundary), 24000);
            assertEquals("METHOD_COMPLETE", result.getExtent());
            assertEquals("method body", result.getContent());
            assertEquals(2, result.getResolvedMethodRange().getStartLine());
            assertTrue(resolve(boundary, bytes, Collections.singletonList(boundary), 5).isTruncated());
            assertEquals("AMBIGUOUS", resolve(boundary, bytes, Arrays.asList(boundary, boundary), 24000).getResolution());
            boundary.setBodyState("SIGNATURE_ONLY");
            assertEquals("SIGNATURE_ONLY", resolve(boundary, bytes, Collections.singletonList(boundary), 24000).getExtent());
            boundary.setSourceSha256("stale");
            assertEquals("METHOD_BOUNDARY_SOURCE_MISMATCH", resolve(boundary, bytes, Collections.singletonList(boundary), 24000).getReasonCode());
            boundary.setSourceSha256(SourceEvidenceBundle.sha256(bytes));
            boundary.setParser("regex-window");
            assertEquals("METHOD_BOUNDARY_FACTS_INVALID", resolve(boundary, bytes, Collections.singletonList(boundary), 24000).getReasonCode());
        }
    }

    @Test
    void oldOrUnboundFactsNeverAuthorizeMethodProof() {
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put("nodes", Collections.singletonList(Collections.singletonMap("sourceBoundary",
                Collections.singletonMap("methodName", "load"))));
        assertTrue(SourceMethodBoundary.fromSnapshotFacts(facts, "sha").isEmpty());
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", "sha", false));
        assertTrue(SourceMethodBoundary.fromSnapshotFacts(facts, "sha").isEmpty());
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", "other", true));
        assertTrue(SourceMethodBoundary.fromSnapshotFacts(facts, "sha").isEmpty());
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", "sha", true));
        assertEquals(1, SourceMethodBoundary.fromSnapshotFacts(facts, "sha").size());
    }

    private SourceMethodBoundary boundary(String file, String parser, byte[] bytes) {
        SourceMethodBoundary result = new SourceMethodBoundary();
        result.setContractVersion(2); result.setFile(file); result.setMethodName("load");
        result.setQualifiedName("Orders.load"); result.setSourceSha256(SourceEvidenceBundle.sha256(bytes));
        result.setByteStart(7); result.setByteEndExclusive(18); result.setParser(parser);
        result.setParserVersion("test-1"); result.setParseStatus("PARSED"); result.setBodyState("BODY_PRESENT");
        return result;
    }

    private SourceEvidenceBundle resolve(SourceMethodBoundary boundary, byte[] bytes, List<SourceMethodBoundary> boundaries, int limit) {
        return SourceMethodResolver.resolve("snapshot.zip", boundary.getFile(), bytes, "load", 2, limit, boundaries);
    }
}
