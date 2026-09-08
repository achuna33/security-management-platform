package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.List;

@Data
public class BatchUpdateFindingStatusRequest {
    private List<Long> findingIds;
    private String status;
    private String remark;
}
