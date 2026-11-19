package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Data
public class EvidenceDeliveryReport {
    public static final String VERSION = "evidence-delivery/2.1";
    private int contractVersion = 2;
    private String ledgerVersion = VERSION;
    private Long snapshotId;
    private String artifactRef;
    private boolean snapshotBound;
    private Map<String, SourceEvidenceBundle> receipts = new LinkedHashMap<String, SourceEvidenceBundle>();
    private List<String> finalInputReceiptIds = new ArrayList<String>();
    private List<String> limitations = new ArrayList<String>();

    public boolean retains(SourceEvidenceBundle expected) {
        if (contractVersion != 2 || !VERSION.equals(ledgerVersion) || expected == null
                || expected.getDeliveryReceiptId() == null || receipts == null || finalInputReceiptIds == null
                || !finalInputReceiptIds.contains(expected.getDeliveryReceiptId())) return false;
        SourceEvidenceBundle delivered = receipts.get(expected.getDeliveryReceiptId());
        if (delivered == null) return false;
        SourceEvidenceBundle metadata = com.alibaba.fastjson2.JSON.parseObject(
                com.alibaba.fastjson2.JSON.toJSONString(expected), SourceEvidenceBundle.class);
        metadata.setContent(null);
        return com.alibaba.fastjson2.JSON.toJSONString(metadata).equals(com.alibaba.fastjson2.JSON.toJSONString(delivered));
    }
}
