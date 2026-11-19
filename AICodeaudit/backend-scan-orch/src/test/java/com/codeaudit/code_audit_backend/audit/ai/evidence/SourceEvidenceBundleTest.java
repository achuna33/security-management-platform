package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class SourceEvidenceBundleTest {
    @Test
    void rangesAreResumableWithinLongLinesAndDoNotClaimMethodCompleteness() {
        byte[] source = "first\n0123456789\nlast".getBytes(StandardCharsets.UTF_8);
        SourceEvidenceBundle first = SourceEvidenceBundle.fromSource("artifact", "source.ts", source, 2, 1, 2, 4);
        assertEquals("0123", first.getContent());
        assertEquals("WINDOW", first.getExtent());
        assertTrue(first.isTruncated());
        assertEquals(2, first.getNextLine().intValue());
        assertEquals(5, first.getNextColumn().intValue());
        SourceEvidenceBundle second = SourceEvidenceBundle.fromSource("artifact", "source.ts", source,
                first.getNextLine(), first.getNextColumn(), 2, 20);
        assertEquals("456789\n", second.getContent());
        assertEquals(first.getSourceSha256(), second.getSourceSha256());
        assertNotEquals(first.getDeliveryReceiptId(), second.getDeliveryReceiptId());
        assertFalse(second.isTruncated());
    }

    @Test
    void extractedFileCompletenessDoesNotSurviveDeliveryClipping() {
        SourceEvidenceBundle bundle = SourceEvidenceBundle.fromSource("artifact", "source.py",
                "line1\nline2".getBytes(StandardCharsets.UTF_8), 1, 1, Integer.MAX_VALUE, 100);
        String originalReceipt = bundle.getDeliveryReceiptId();
        assertEquals("FILE_COMPLETE", bundle.getExtent());
        assertFalse(bundle.isTruncated());
        bundle.limitContent(3);
        assertEquals("FILE_COMPLETE", bundle.getExtent());
        assertTrue(bundle.isTruncated());
        assertEquals("lin", bundle.getContent());
        assertEquals(4, bundle.getDeliveredRange().getEndColumnExclusive());
        assertNotEquals(originalReceipt, bundle.getDeliveryReceiptId());
    }

    @Test
    void invalidRangeIsAnErrorNotEmptySuccess() {
        SourceEvidenceBundle bundle = SourceEvidenceBundle.fromSource("artifact", "source.php",
                "one".getBytes(StandardCharsets.UTF_8), 2, 1, 2, 100);
        assertEquals("ERROR", bundle.getResolution());
        assertEquals("INVALID_RANGE", bundle.getReasonCode());
        assertNull(bundle.getDeliveryReceiptId());
    }

    @Test
    void malformedUtf8AndSplitSurrogateCannotBecomeCompleteSourceEvidence() {
        SourceEvidenceBundle invalid = SourceEvidenceBundle.fromSource("artifact", "source.py", new byte[]{(byte) 0xff}, 1, 1, 1, 100);
        assertEquals("ERROR", invalid.getResolution());
        assertEquals("INVALID_UTF8_SOURCE", invalid.getReasonCode());
        SourceEvidenceBundle split = SourceEvidenceBundle.fromSource("artifact", "source.ts", "a😀b".getBytes(StandardCharsets.UTF_8), 1, 3, 1, 100);
        assertEquals("ERROR", split.getResolution());
        assertEquals("INVALID_CHARACTER_BOUNDARY", split.getReasonCode());
        assertNull(split.getDeliveryReceiptId());
    }
}
