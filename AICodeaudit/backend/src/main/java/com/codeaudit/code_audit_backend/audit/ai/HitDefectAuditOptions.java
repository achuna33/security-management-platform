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
    /**
     * 指定漏洞 ID 列表时仅审计这些条目（单条/子集审计）。
     * 显式指定时允许 hit=false（用户主动选择）。
     */
    @Builder.Default
    private List<Long> defectIds = Collections.emptyList();
    /**
     * 路径级审计范围：指定时对 defectIds 内的漏洞只审计匹配的调用链路径
     * （pathId 优先，否则按 pathKeyHash 匹配），其余路径保留既有结果。
     */
    private Long pathId;
    private String pathKeyHash;
    /**
     * G9（2026-11-04 复核批量排查）：按复核分桶码筛选批量重审目标——
     * 仅保留「结论=需要人工复核 且 resolveReviewReasonCode(aiAuditResult) ∈ 集合」的行，
     * 语义等同显式点名（绕过置信度阈值与 skipAudited）。支持 PATH_AUDIT_FAILED 等桶定向重跑。
     */
    @Builder.Default
    private java.util.Set<String> reviewReasonCodes = Collections.emptySet();
    /**
     * 2026-12 暂停续跑：预算熔断续跑模式（配合 defectIds=暂停清单）——只重派挂起
     * （paused）路径行并重置为 pending，同缺陷已审出的终态路径不重审；无路径目标
     * （SCA）整缺陷重派。普通批次恒 false（全路径口径不变）。
     */
    private boolean pausedPathsOnly;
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
                .build();
    }
}
