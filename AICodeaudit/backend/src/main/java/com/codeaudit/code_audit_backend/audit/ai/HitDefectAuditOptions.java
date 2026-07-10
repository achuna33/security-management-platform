package com.codeaudit.code_audit_backend.audit.ai;

import lombok.Builder;
import lombok.Data;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

@Data
@Builder
public class HitDefectAuditOptions {
    private Long projectId;
    private Long systemId;
    /** 前端透传的用户标识，实际 Dify user 以 project-{id} 为准 */
    private String userId;
    /**
     * @deprecated 批量漏洞审计已改为按漏洞独立 session（{@code defect_audit:{vulnerabilityId}}），
     *             Dify conversation 由后端自动读写，不再接受外部透传。
     */
    @Deprecated
    private String conversationId;
    private String scene;
    private boolean skipAudited;
    private boolean force;
    private int concurrency;
    private boolean hitFailToAi;
    /**
     * 指定漏洞 ID 列表时仅审计这些条目（单条/子集审计）。
     * 显式指定时允许 hit=false（用户主动选择）。
     */
    @Builder.Default
    private List<Long> defectIds = Collections.emptyList();
    private HitDefectAuditModelSnapshot modelSnapshot;
    private AtomicBoolean cancelFlag;

    public boolean isCancelled() {
        return cancelFlag != null && cancelFlag.get();
    }

    public static HitDefectAuditOptions defaults(Long projectId) {
        return HitDefectAuditOptions.builder()
                .projectId(projectId)
                .scene("defect_audit")
                .skipAudited(true)
                .force(false)
                .concurrency(0)
                .hitFailToAi(false)
                .build();
    }
}
