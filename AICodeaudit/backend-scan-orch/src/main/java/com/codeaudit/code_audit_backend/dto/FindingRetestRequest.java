package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/** 「提交复测」请求体（结果体验重做 §9.4）：只记流水，不改状态；备注可选。 */
@Data
public class FindingRetestRequest {
    /** 复测备注，可选 */
    private String remark;
}
