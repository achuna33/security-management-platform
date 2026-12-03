package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.List;

/** 批量提交复测的请求体（POST …/findings/batch-retest，TODO-240）：最多 200 条；备注可选。 */
@Data
public class BatchRetestRequest {

    private List<Long> findingIds;
    /** 备注（可选，随每条 retest_request 流水记录） */
    private String remark;
}
