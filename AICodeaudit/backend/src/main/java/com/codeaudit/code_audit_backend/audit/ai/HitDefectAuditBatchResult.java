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
    /** 2026-12 暂停续跑：熔断挂起的目标数（status=paused 时有效，不计入 skipped/failed）。 */
    private int pausedCount;
    /** 2026-12 暂停续跑：挂起缺陷清单（续跑批次的点名派发依据；SCA/无路径目标也在此）。 */
    private List<Long> pausedDefectIds;
    /** 2026-12 暂停续跑：本批预算上限（token；0=禁用）。 */
    private long budgetMaxTokens;
    /** 2026-12 暂停续跑：本批实际用量（token）。 */
    private long budgetUsedTokens;
    private List<Map<String, Object>> defects;
    private String status;
    /**
     * 批次以 failed 收尾的原因（INV-1 门禁未过等非异常收尾）；其它终态为 null。
     * 随终态事件一起下发：SSE 上报器发完 audit_done 就关流，随后的 error 事件到不了页面。
     */
    private String reason;
}
