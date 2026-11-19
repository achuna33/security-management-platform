package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport;
import org.junit.jupiter.api.Test;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class AiMemShardDeliveryTest {
    @Test
    void recordsAreBoundedAndCallerMutationDoesNotAlterRecordedReport() {
        AiMemShardDelivery delivery = new AiMemShardDelivery(4);
        EvidenceDeliveryReport report = new EvidenceDeliveryReport();
        report.getLimitations().add("SOURCE_SNAPSHOT_UNBOUND");
        for (int shard = 1; shard <= 70; shard++) delivery.record(shard, shard - 1, "prompt", 1, 1, report);
        report.getLimitations().clear();
        Map<String, Object> summary = delivery.attach(AuditSummaryValidator.partialFallback("unknown"));
        JSONObject record = JSON.parseObject(JSON.toJSONString(summary)).getJSONObject(AiMemShardDelivery.KEY);
        assertEquals(64, record.getJSONArray("records").size());
        assertEquals(6, record.getIntValue("omittedRecords"));
        assertEquals(4, record.getIntValue("restoredShardsWithoutReplayedDelivery"));
        assertTrue(record.getJSONArray("records").getJSONObject(0).getJSONObject("dispatchEvidence")
                .getJSONArray("limitations").contains("SOURCE_SNAPSHOT_UNBOUND"));
        record.getJSONArray("records").clear();
        assertEquals(64, JSON.parseObject(JSON.toJSONString(delivery.attach(summary)))
                .getJSONObject(AiMemShardDelivery.KEY).getJSONArray("records").size());
        summary.put("status", "COMPLETE");
        assertEquals("PARTIAL", delivery.attach(summary).get("status"));
    }
}
