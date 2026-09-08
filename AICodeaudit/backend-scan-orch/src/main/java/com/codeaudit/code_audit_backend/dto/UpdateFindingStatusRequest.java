package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class UpdateFindingStatusRequest {
    private String status;
    private String remark;
}
