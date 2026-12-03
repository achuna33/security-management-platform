package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/** 「不认同 AI」请求体（结果体验重做 §9.4）：只记流水，不改状态；理由必填。 */
@Data
public class FindingAiDissentRequest {
    /** 不认同的理由，必填，≤500 字 */
    private String reason;
}
