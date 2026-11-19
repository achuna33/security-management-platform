package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class AiMemShardDelivery {
    static final String VERSION = "aimem-source-shard-delivery/1";
    static final String KEY = "sourceShardDelivery";
    private static final int MAX_RECORDS = 64;
    private final List<Map<String, Object>> records = new ArrayList<Map<String, Object>>();
    private final int restoredShards;
    private int omittedRecords;

    AiMemShardDelivery(int restoredShards) {
        this.restoredShards = Math.max(0, restoredShards);
    }

    void record(int shard, int candidateOffset, String prompt, int sourceSnippets,
                int sourceCandidates, EvidenceDeliveryReport report) {
        if (records.size() >= MAX_RECORDS) {
            omittedRecords++;
            return;
        }
        Map<String, Object> record = new LinkedHashMap<String, Object>();
        record.put("shard", shard);
        record.put("candidateOffset", candidateOffset);
        record.put("requestedPromptSha256", SourceEvidenceBundle.sha256(prompt.getBytes(StandardCharsets.UTF_8)));
        record.put("sourceSnippets", sourceSnippets);
        record.put("sourceCandidates", sourceCandidates);
        record.put("unverifiedSourceSnippets", Math.max(0, sourceSnippets - sourceCandidates));
        record.put("dispatchEvidence", JSON.parseObject(JSON.toJSONString(report)));
        records.add(record);
    }

    Map<String, Object> attach(Map<String, Object> summary) {
        Map<String, Object> result = AuditSummaryValidator.copy(summary);
        if (result == null) result = AuditSummaryValidator.partialFallback("source shard omitted auditSummary");
        result.put("status", "PARTIAL");
        Map<String, Object> delivery = new LinkedHashMap<String, Object>();
        delivery.put("version", VERSION);
        delivery.put("scope", "CURRENT_INVOCATION_DISPATCH_ATTEMPTS_NOT_AGGREGATE_FINAL_INPUT");
        delivery.put("recordMode", "PER_SHARD_CALL_FINAL_SEND_STATE_NOT_PER_HTTP_RETRY");
        delivery.put("restoredShardsWithoutReplayedDelivery", restoredShards);
        delivery.put("records", JSON.parseArray(JSON.toJSONString(records)));
        delivery.put("omittedRecords", omittedRecords);
        List<String> limitations = new ArrayList<String>();
        limitations.add("DISPATCH_RECORD_NOT_PROVIDER_RECEIPT_OR_MODEL_UNDERSTANDING");
        limitations.add("SOURCE_SNAPSHOT_UNBOUND_AND_CROSS_SHARD_CONTROL_UNPROVEN");
        if (restoredShards > 0) limitations.add("HISTORICAL_DELIVERY_NOT_REPLAYED");
        if (omittedRecords > 0) limitations.add("SHARD_DELIVERY_RECORD_LIMIT");
        delivery.put("limitations", limitations);
        result.put(KEY, delivery);
        return result;
    }
}
