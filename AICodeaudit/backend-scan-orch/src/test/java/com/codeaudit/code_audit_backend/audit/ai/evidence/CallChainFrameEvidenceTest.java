package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import static org.junit.jupiter.api.Assertions.*;

class CallChainFrameEvidenceTest {
    @Test
    void legacyNonemptyTextAndManuallyNamedExtentCannotProveFullMethod() {
        CallChainFrame legacy = CallChainFrame.builder().logicalSignature("Orders.load()")
                .file("Orders.java").methodBlock("return 1;").fullCode(true).codeExtent("METHOD_COMPLETE").build();
        assertFalse(legacy.isFullCode());
        legacy.setSourceEvidence(SourceEvidenceBundle.unverifiedContent("legacy.zip", "Orders.java", legacy.getMethodBlock()));
        assertEquals("WINDOW", legacy.getCodeExtent());
        assertFalse(legacy.isFullCode());
    }

    @Test
    void onlyExactFullyDeliveredParsedMethodHasFullCodeAndChangedDeliveryLosesReceipt() {
        SourceEvidenceBundle proof = SourceMethodResolver.resolve("source.zip", "Orders.java",
                "class Orders { int load() { return 1; } int other() { return 2; } }".getBytes(StandardCharsets.UTF_8),
                "load", 1, 24000);
        String block = proof.getContent();
        proof.setContent(null);
        CallChainFrame frame = CallChainFrame.builder().methodBlock(block).sourceEvidence(proof).fullCode(true).build();
        assertTrue(frame.isFullCode());
        frame.setMethodBlock(block.substring(0, 10));
        assertFalse(frame.isFullCode());
        assertEquals("WINDOW", frame.getCodeExtent());
        SourceEvidenceBundle cropped = proof.withoutDelivery();
        assertNotNull(cropped.getExtractedRange());
        assertNotNull(cropped.getResolvedMethodRange());
        assertNull(cropped.getDeliveredRange());
        assertNull(cropped.getDeliveryReceiptId());
        assertTrue(cropped.isTruncated());
    }
}
