package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class EvidenceDeliveryLedger {
    private final Map<String, SourceEvidenceBundle> receipts = new LinkedHashMap<String, SourceEvidenceBundle>();
    private final Map<String, String> outputByCall = new LinkedHashMap<String, String>();
    private final Map<String, Set<String>> receiptsByCall = new LinkedHashMap<String, Set<String>>();
    private final Map<String, String> initialSources = new LinkedHashMap<String, String>();
    private final Set<String> finalInputReceiptIds = new LinkedHashSet<String>();
    private final Set<String> limitations = new LinkedHashSet<String>();
    private final Set<String> rejectedReceiptIds = new LinkedHashSet<String>();
    private final Set<String> revokedCallIds = new LinkedHashSet<String>();
    private Long snapshotId;
    private String artifactRef;

    public void bind(AuditRunContext context) {
        if (context == null || context.getSnapshotId() == null || context.getArtifactRef() == null) {
            throw new IllegalArgumentException("INVALID_EVIDENCE_CONTEXT");
        }
        if (!receipts.isEmpty() || !outputByCall.isEmpty()) throw new IllegalStateException("EVIDENCE_CONTEXT_ALREADY_USED");
        snapshotId = context.getSnapshotId(); artifactRef = context.getArtifactRef();
    }

    public void reset() {
        receipts.clear(); outputByCall.clear(); receiptsByCall.clear(); initialSources.clear();
        finalInputReceiptIds.clear(); limitations.clear(); rejectedReceiptIds.clear(); revokedCallIds.clear();
    }

    public void registerInitialSources(Collection<SourceEvidenceBundle> sources) {
        if (sources == null) return;
        for (SourceEvidenceBundle source : sources) {
            if (accept(source)) initialSources.put(source.getDeliveryReceiptId(), JSON.toJSONString(source));
        }
    }

    public void record(String toolCallId, String output) {
        record(toolCallId, "read_source_file", output);
    }

    public void record(String toolCallId, String toolName, String output) {
        if (!("read_source_file".equals(toolName) || "supplement_methods".equals(toolName))) return;
        if (toolCallId == null || output == null || !output.trim().startsWith("{")) return;
        try {
            JSONObject root = JSON.parseObject(output);
            if (root.getIntValue("contractVersion") != 2) return;
            List<SourceEvidenceBundle> sources = new ArrayList<SourceEvidenceBundle>();
            if ("read_source_file".equals(toolName) && "source_evidence".equals(root.getString("kind"))) {
                sources.add(JSON.parseObject(output, SourceEvidenceBundle.class));
            } else if ("supplement_methods".equals(toolName) && SourceEvidenceBatch.KIND.equals(root.getString("kind"))) {
                SourceEvidenceBatch batch = JSON.parseObject(output, SourceEvidenceBatch.class);
                if (batch.getSources() == null || batch.getSources().size() > 100) return;
                sources.addAll(batch.getSources());
                if (batch.isTruncated() || batch.getOmittedSources() > 0 || batch.getOmittedUnverifiedChars() > 0) {
                    note("SUPPLEMENT_DELIVERY_LIMIT");
                }
            } else return;
            recordRendered(toolCallId, output, output, sources);
        } catch (RuntimeException exception) {
            note("SOURCE_OUTPUT_INVALID");
        }
    }

    public void recordRendered(String toolCallId, String originalOutput, String deliveredOutput,
            Collection<SourceEvidenceBundle> sources) {
        if (toolCallId == null || originalOutput == null || deliveredOutput == null || sources == null) return;
        if (revokedCallIds.contains(toolCallId)) return;
        if (outputByCall.containsKey(toolCallId) && !originalOutput.equals(outputByCall.get(toolCallId))) {
            revoke(toolCallId); note("TOOL_CALL_ID_REUSED"); return;
        }
        if (!originalOutput.equals(deliveredOutput)) {
            revoke(toolCallId); note("RENDERED_SOURCE_OUTPUT_TRUNCATED"); return;
        }
        Set<String> accepted = new LinkedHashSet<String>();
        for (SourceEvidenceBundle source : sources) if (accept(source)) accepted.add(source.getDeliveryReceiptId());
        if (!accepted.isEmpty()) {
            outputByCall.put(toolCallId, deliveredOutput); receiptsByCall.put(toolCallId, accepted);
        }
    }

    private boolean accept(SourceEvidenceBundle source) {
        if (source == null || receipts.size() >= 2000 || !"FOUND".equals(source.getResolution())
                || source.getDeliveryReceiptId() == null || source.getEvidenceId() == null || source.getContent() == null
                || source.getSourceSha256() == null || source.getArtifactRef() == null
                || source.getExtractedRange() == null || source.getDeliveredRange() == null) return false;
        if (rejectedReceiptIds.contains(source.getDeliveryReceiptId())) return false;
        if (snapshotId != null && (!snapshotId.equals(source.getSnapshotId()) || !artifactRef.equals(source.getArtifactRef()))) {
            note("SOURCE_SNAPSHOT_BINDING_MISMATCH"); return false;
        }
        try {
            StandardCharsets.UTF_8.newEncoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT).encode(java.nio.CharBuffer.wrap(source.getContent()));
        } catch (java.nio.charset.CharacterCodingException exception) { note("SOURCE_ENCODING_INVALID"); return false; }
        String contentHash = SourceEvidenceBundle.sha256(source.getContent().getBytes(StandardCharsets.UTF_8));
        String receiptHash = SourceEvidenceBundle.sha256((source.getEvidenceId() + "|" + contentHash).getBytes(StandardCharsets.UTF_8));
        if (!contentHash.equals(source.getDeliveredSha256()) || !receiptHash.equals(source.getDeliveryReceiptId())
                || !rangeMatches(source)) { note("SOURCE_RECEIPT_INTEGRITY_INVALID"); return false; }
        SourceEvidenceBundle previous = receipts.get(source.getDeliveryReceiptId());
        if (previous != null && !JSON.toJSONString(previous).equals(JSON.toJSONString(source))) {
            rejectedReceiptIds.add(source.getDeliveryReceiptId());
            receipts.remove(source.getDeliveryReceiptId()); initialSources.remove(source.getDeliveryReceiptId());
            finalInputReceiptIds.remove(source.getDeliveryReceiptId());
            note("SOURCE_RECEIPT_METADATA_CONFLICT"); return false;
        }
        receipts.put(source.getDeliveryReceiptId(), JSON.parseObject(JSON.toJSONString(source), SourceEvidenceBundle.class));
        return true;
    }

    private boolean rangeMatches(SourceEvidenceBundle source) {
        SourceEvidenceBundle.Range delivered = source.getDeliveredRange();
        if (delivered.getStartLine() < 1 || delivered.getStartColumn() < 1) return false;
        int line = delivered.getStartLine(); int column = delivered.getStartColumn();
        for (int index = 0; index < source.getContent().length(); index++) {
            if (source.getContent().charAt(index) == '\n') { line++; column = 1; }
            else column++;
        }
        return line == delivered.getEndLine() && column == delivered.getEndColumnExclusive();
    }

    private void revoke(String toolCallId) {
        revokedCallIds.add(toolCallId);
        outputByCall.remove(toolCallId); receiptsByCall.remove(toolCallId);
        Set<String> retained = new LinkedHashSet<String>(initialSources.keySet());
        for (Set<String> sourceIds : receiptsByCall.values()) retained.addAll(sourceIds);
        receipts.keySet().retainAll(retained); finalInputReceiptIds.retainAll(retained);
    }

    private void note(String reason) {
        if (limitations.size() < 100) limitations.add(reason);
    }

    public void beforeSend(List<AuditLlmMessage> messages) {
        finalInputReceiptIds.clear();
        if (messages == null) return;
        for (AuditLlmMessage message : messages) {
            if (message == null || message.getContent() == null) continue;
            if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole()) && message.getToolCallId() != null
                    && message.getContent().equals(outputByCall.get(message.getToolCallId()))) {
                Set<String> sourceIds = receiptsByCall.get(message.getToolCallId());
                if (sourceIds != null) finalInputReceiptIds.addAll(sourceIds);
            } else if (AuditLlmMessage.ROLE_SYSTEM.equals(message.getRole()) || AuditLlmMessage.ROLE_USER.equals(message.getRole())) {
                for (Map.Entry<String, String> initial : initialSources.entrySet()) {
                    SourceEvidenceBundle source = receipts.get(initial.getKey());
                    if (source == null) continue;
                    SourceEvidenceBundle metadata = JSON.parseObject(initial.getValue(), SourceEvidenceBundle.class);
                    metadata.setContent(null);
                    if (message.getContent().contains(initial.getValue())
                            || (message.getContent().contains(JSON.toJSONString(metadata))
                            && !source.getContent().isEmpty() && message.getContent().contains(source.getContent()))) {
                        finalInputReceiptIds.add(initial.getKey());
                    }
                }
            }
        }
        finalInputReceiptIds.retainAll(receipts.keySet());
    }

    public Map<String, SourceEvidenceBundle> getTrustedReceipts() {
        Map<String, SourceEvidenceBundle> result = new LinkedHashMap<String, SourceEvidenceBundle>();
        for (Map.Entry<String, SourceEvidenceBundle> receipt : receipts.entrySet()) {
            result.put(receipt.getKey(), JSON.parseObject(JSON.toJSONString(receipt.getValue()), SourceEvidenceBundle.class));
        }
        return Collections.unmodifiableMap(result);
    }

    public Set<String> getFinalInputReceiptIds() {
        return Collections.unmodifiableSet(new LinkedHashSet<String>(finalInputReceiptIds));
    }

    public EvidenceDeliveryReport report() {
        EvidenceDeliveryReport report = new EvidenceDeliveryReport();
        report.setSnapshotId(snapshotId); report.setArtifactRef(artifactRef); report.setSnapshotBound(snapshotId != null);
        report.setFinalInputReceiptIds(new ArrayList<String>(finalInputReceiptIds));
        report.setLimitations(new ArrayList<String>(limitations));
        for (Map.Entry<String, SourceEvidenceBundle> receipt : getTrustedReceipts().entrySet()) {
            receipt.getValue().setContent(null); report.getReceipts().put(receipt.getKey(), receipt.getValue());
        }
        if (snapshotId == null && !receipts.isEmpty()) report.getLimitations().add("SOURCE_SNAPSHOT_UNBOUND");
        return report;
    }

    public Continuation continuation() {
        EvidenceDeliveryLedger copied = new EvidenceDeliveryLedger();
        copied.snapshotId = snapshotId; copied.artifactRef = artifactRef;
        for (Map.Entry<String, SourceEvidenceBundle> receipt : receipts.entrySet()) {
            copied.receipts.put(receipt.getKey(), JSON.parseObject(JSON.toJSONString(receipt.getValue()), SourceEvidenceBundle.class));
        }
        copied.outputByCall.putAll(outputByCall);
        for (Map.Entry<String, Set<String>> operation : receiptsByCall.entrySet()) {
            copied.receiptsByCall.put(operation.getKey(), new LinkedHashSet<String>(operation.getValue()));
        }
        copied.initialSources.putAll(initialSources);
        copied.limitations.addAll(limitations);
        copied.rejectedReceiptIds.addAll(rejectedReceiptIds);
        copied.revokedCallIds.addAll(revokedCallIds);
        return new Continuation(copied);
    }

    public static final class Continuation {
        private final EvidenceDeliveryLedger ledger;

        private Continuation(EvidenceDeliveryLedger ledger) { this.ledger = ledger; }

        public void beforeSend(List<AuditLlmMessage> messages) { ledger.beforeSend(messages); }

        public EvidenceDeliveryReport report() { return ledger.report(); }
    }
}
