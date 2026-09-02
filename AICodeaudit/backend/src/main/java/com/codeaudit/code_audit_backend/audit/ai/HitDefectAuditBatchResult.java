package com.codeaudit.code_audit_backend.audit.ai;

import lombok.Builder;
import lombok.Data;

import java.util.List;
import java.util.Map;

@Data
@Builder
public class HitDefectAuditBatchResult {
    private String sessionId;
    private int total;
    private int processed;
    private int skippedCount;
    private int failedCount;
    private int chainNodesProcessed;
    private List<Map<String, Object>> defects;
    private String status;
}
