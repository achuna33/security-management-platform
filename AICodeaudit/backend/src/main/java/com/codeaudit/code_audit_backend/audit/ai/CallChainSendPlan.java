package com.codeaudit.code_audit_backend.audit.ai;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 单漏洞调用栈发送计划：自动选择 FULL_ONCE / SEGMENTED，并给出分段批次。
 */
@Data
@Builder
public class CallChainSendPlan {
    private CallChainSendMode mode;
    /** 选择原因（日志/落库用） */
    private String reason;
    private int frameCount;
    private int framesWithCode;
    private int totalCodeChars;
    private int promptCharsEstimate;
    /**
     * 分段批次：第 0 批为关键窗口（入口+Sink+邻近），后续为中间帧批次。
     * FULL_ONCE 时仅 1 批（预算裁剪后的全量展示帧）。
     */
    @Builder.Default
    private List<List<CallChainFrame>> batches = new ArrayList<List<CallChainFrame>>();

    public int batchCount() {
        return batches == null ? 0 : batches.size();
    }

    public List<CallChainFrame> batchAt(int index) {
        if (batches == null || index < 0 || index >= batches.size()) {
            return Collections.emptyList();
        }
        return batches.get(index);
    }
}
