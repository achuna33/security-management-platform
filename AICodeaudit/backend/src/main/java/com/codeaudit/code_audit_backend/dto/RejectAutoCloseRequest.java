package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/** 驳回「疑似已修复」的请求体（原因可选，TODO-235） */
@Data
public class RejectAutoCloseRequest {
    /** 驳回原因，可选；写入台账备注与活动日志 */
    private String reason;
}
