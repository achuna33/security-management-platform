package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import static org.junit.jupiter.api.Assertions.*;

class EvidenceDeliveryLedgerTest {
    @Test
    void onlyActualToolOutputStillInFinalInputCountsAsRetained() {
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        SourceEvidenceBundle bundle = bundle();
        String output = JSON.toJSONString(bundle);
        ledger.record("call-1", output);
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("call-1", output)));
        assertTrue(ledger.getFinalInputReceiptIds().contains(bundle.getDeliveryReceiptId()));
        ledger.beforeSend(Arrays.asList(AuditLlmMessage.user(output), AuditLlmMessage.tool("call-1", "summary")));
        assertTrue(ledger.getFinalInputReceiptIds().isEmpty());
        assertEquals(1, ledger.getTrustedReceipts().size());
    }

    @Test
    void sourceMutationAndCrossArtifactOutputAreNotTrusted() {
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        AuditRunContext context = new AuditRunContext();
        context.setArtifactRef("artifact");
        context.setSnapshotId(9L);
        ledger.bind(context);
        SourceEvidenceBundle bundle = bundle();
        ledger.record("unbound", JSON.toJSONString(bundle));
        assertTrue(ledger.getTrustedReceipts().isEmpty());
        bundle.setSnapshotId(9L);
        String valid = JSON.toJSONString(bundle);
        ledger.record("valid", valid);
        assertEquals(9L, ledger.getTrustedReceipts().get(bundle.getDeliveryReceiptId()).getSnapshotId().longValue());
        bundle.setContent("different content");
        ledger.record("mutated", JSON.toJSONString(bundle));
        assertEquals(1, ledger.getTrustedReceipts().size());
        bundle = bundle();
        bundle.setSnapshotId(9L);
        bundle.setArtifactRef("other-project");
        ledger.record("foreign", JSON.toJSONString(bundle));
        assertEquals(1, ledger.getTrustedReceipts().size());
        assertThrows(IllegalStateException.class, () -> ledger.bind(context));
        ledger.reset();
        assertTrue(ledger.getTrustedReceipts().isEmpty());
        ledger.record("still-unbound", JSON.toJSONString(bundle()));
        assertTrue(ledger.getTrustedReceipts().isEmpty());
    }

    @Test
    void trustedInitialObjectsRequireExactFinalUserOrSystemContent() {
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        SourceEvidenceBundle source = bundle();
        String output = JSON.toJSONString(source);
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.user(output)));
        assertTrue(ledger.getTrustedReceipts().isEmpty());
        ledger.registerInitialSources(Collections.singletonList(source));
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.user("source:\n" + output)));
        assertTrue(ledger.report().retains(source));
        assertNull(ledger.report().getReceipts().get(source.getDeliveryReceiptId()).getContent());
        assertTrue(ledger.report().getLimitations().contains("SOURCE_SNAPSHOT_UNBOUND"));
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.assistant(output)));
        assertTrue(ledger.getFinalInputReceiptIds().isEmpty());
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.user(output.substring(0, output.length() - 1))));
        assertFalse(ledger.report().retains(source));
    }

    @Test
    void batchKeepsEveryDeliveredSourceAndNotJustLastReceipt() {
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        SourceEvidenceBatch batch = new SourceEvidenceBatch();
        batch.getSources().add(bundle());
        batch.getSources().add(SourceEvidenceBundle.fromSource("artifact", "check.ts",
                "allow(user);".getBytes(StandardCharsets.UTF_8), 1, 1, 1, 100));
        String output = batch.encodeWithin(10000);
        ledger.record("batch", "supplement_methods", output);
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("batch", output)));
        assertEquals(2, ledger.getFinalInputReceiptIds().size());
        for (SourceEvidenceBundle source : batch.getSources()) assertTrue(ledger.report().retains(source));
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("batch", "compressed")));
        assertTrue(ledger.getFinalInputReceiptIds().isEmpty());
    }

    @Test
    void clippedRenderedOutputAndReusedOperationIdsCannotRegainProof() {
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        SourceEvidenceBundle source = bundle();
        ledger.recordRendered("read", "header\nsource", "header", Collections.singletonList(source));
        ledger.recordRendered("read", "header\nsource", "header\nsource", Collections.singletonList(source));
        assertTrue(ledger.getTrustedReceipts().isEmpty());
        ledger.recordRendered("second", "source", "source", Collections.singletonList(source));
        ledger.recordRendered("second", "other", "other", Collections.singletonList(source));
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("second", "source")));
        assertTrue(ledger.getFinalInputReceiptIds().isEmpty());
        assertTrue(ledger.report().getLimitations().contains("TOOL_CALL_ID_REUSED"));
    }

    @Test
    void conflictingMetadataRevokesEarlierStrongerProof() {
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        SourceEvidenceBundle source = bundle();
        String original = JSON.toJSONString(source);
        ledger.record("first", original);
        SourceEvidenceBundle conflicting = JSON.parseObject(original, SourceEvidenceBundle.class);
        conflicting.setExtent("METHOD_COMPLETE");
        ledger.record("second", JSON.toJSONString(conflicting));
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("first", original)));
        assertFalse(ledger.report().retains(source));
        assertTrue(ledger.getTrustedReceipts().isEmpty());
        ledger.record("third", original);
        assertTrue(ledger.getTrustedReceipts().isEmpty());
    }

    @Test
    void declaredRangesAndUnknownToolCannotForgeSourceAuthority() {
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        SourceEvidenceBundle source = bundle();
        ledger.record("read", "read", JSON.toJSONString(source));
        assertTrue(ledger.getTrustedReceipts().isEmpty());
        source.getDeliveredRange().setEndLine(99);
        ledger.record("bad-range", JSON.toJSONString(source));
        assertTrue(ledger.getTrustedReceipts().isEmpty());
    }

    private SourceEvidenceBundle bundle() {
        return SourceEvidenceBundle.fromSource("artifact", "orders.ts",
                "const order = load(id);".getBytes(StandardCharsets.UTF_8), 1, 1, Integer.MAX_VALUE, 1000);
    }

    @Test
    void continuationCopiesServerAuthorityButNeverPreviousDeliveryOrMutableState() {
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        SourceEvidenceBundle source = bundle();
        String rendered = "source:\n" + source.getContent();
        ledger.recordRendered("original-read", rendered, rendered, Collections.singletonList(source));
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("original-read", rendered)));
        EvidenceDeliveryLedger.Continuation handoff = ledger.continuation();
        assertTrue(handoff.report().getFinalInputReceiptIds().isEmpty());
        ledger.reset();
        handoff.beforeSend(Collections.singletonList(AuditLlmMessage.tool("original-read", rendered)));
        assertTrue(handoff.report().retains(source));
        assertTrue(ledger.report().getReceipts().isEmpty());
        EvidenceDeliveryReport exported = handoff.report();
        exported.getReceipts().clear();
        assertEquals(1, handoff.report().getReceipts().size());
        handoff.beforeSend(Collections.singletonList(AuditLlmMessage.user(rendered)));
        assertTrue(handoff.report().getFinalInputReceiptIds().isEmpty());
        handoff.beforeSend(Collections.singletonList(AuditLlmMessage.tool("forged-read", rendered)));
        assertTrue(handoff.report().getFinalInputReceiptIds().isEmpty());
    }
}
