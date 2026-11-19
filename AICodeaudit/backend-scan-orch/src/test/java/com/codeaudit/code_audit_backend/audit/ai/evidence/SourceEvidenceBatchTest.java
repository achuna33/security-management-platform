package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import static org.junit.jupiter.api.Assertions.*;

class SourceEvidenceBatchTest {
    @Test
    void structuredCapRecomputesUnicodeRangesHashesAndExplicitOmissions() {
        SourceEvidenceBatch batch = new SourceEvidenceBatch();
        StringBuilder content = new StringBuilder();
        for (int index = 0; index < 300; index++) content.append("权限😀\r\n");
        SourceEvidenceBundle source = SourceEvidenceBundle.fromSource("artifact", "policy.ts",
                content.toString().getBytes(StandardCharsets.UTF_8), 1, 1, Integer.MAX_VALUE, 20000);
        batch.getSources().add(source);
        batch.setUnverifiedText("unverified guidance");
        String output = batch.encodeWithin(1400);
        assertTrue(output.length() <= 1400);
        SourceEvidenceBatch delivered = JSON.parseObject(output, SourceEvidenceBatch.class);
        assertTrue(delivered.isTruncated());
        assertEquals("unverified guidance".length(), delivered.getOmittedUnverifiedChars());
        assertEquals(1, delivered.getSources().size());
        SourceEvidenceBundle retained = delivered.getSources().get(0);
        assertTrue(retained.isTruncated());
        assertNotEquals(source.getDeliveryReceiptId(), retained.getDeliveryReceiptId());
        assertEquals(SourceEvidenceBundle.sha256(retained.getContent().getBytes(StandardCharsets.UTF_8)), retained.getDeliveredSha256());
        assertFalse(retained.getContent().endsWith("\uD83D"));
        assertNotEquals(retained.getExtractedRange(), retained.getDeliveredRange());
        assertFalse(source.isTruncated());
    }

    @Test
    void everyPositiveBudgetReturnsValidJsonWithoutInventingSourceProof() {
        SourceEvidenceBatch batch = new SourceEvidenceBatch();
        batch.getSources().add(SourceEvidenceBundle.fromSource("artifact", "policy.py",
                "check(user)".getBytes(StandardCharsets.UTF_8), 1, 1, 1, 100));
        batch.getSources().add(null);
        batch.setUnverifiedText("extra");
        for (int cap = 1; cap <= 1600; cap += 19) {
            String output = batch.encodeWithin(cap);
            assertTrue(output.length() <= cap);
            assertNotNull(JSON.parse(output));
        }
        SourceEvidenceBatch omitted = JSON.parseObject(batch.encodeWithin(250), SourceEvidenceBatch.class);
        assertTrue(omitted.getSources().isEmpty());
        assertEquals(2, omitted.getOmittedSources());
        batch.setSources(null);
        String minimal = batch.encodeWithin(90);
        assertTrue(minimal.length() <= 90);
        assertNotNull(JSON.parse(minimal));
    }

    @Test
    void uncappedBatchPreservesGuidanceAndFullSourceWithoutMutation() {
        SourceEvidenceBatch batch = new SourceEvidenceBatch();
        batch.setUnverifiedText("not located: generated policies");
        batch.getSources().add(SourceEvidenceBundle.fromSource("artifact", "guard.go",
                "guard()".getBytes(StandardCharsets.UTF_8), 1, 1, 1, 100));
        JSONObject decoded = JSON.parseObject(batch.encodeWithin(Integer.MAX_VALUE));
        assertEquals(SourceEvidenceBatch.KIND, decoded.getString("kind"));
        assertEquals(batch.getUnverifiedText(), decoded.getString("unverifiedText"));
        assertFalse(decoded.getBooleanValue("truncated"));
    }
}
