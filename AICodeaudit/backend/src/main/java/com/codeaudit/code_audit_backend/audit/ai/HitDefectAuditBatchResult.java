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
    /** TODO-116：批末 429 限流补审实际执行轮数。 */
    private int reauditRounds;
    /** TODO-116：经补审轮救回（failed→processed）的目标数。 */
    private int rateLimitRecovered;
    /** TODO-126：经断流补审轮救回（failed→processed）的目标数。 */
    private int streamErrorRecovered;
    private List<Map<String, Object>> defects;
    private String status;
}
