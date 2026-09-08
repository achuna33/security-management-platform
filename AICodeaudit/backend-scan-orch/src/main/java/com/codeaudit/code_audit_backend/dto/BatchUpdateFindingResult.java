package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class BatchUpdateFindingResult {
    private int updated;
    private int failed;
}
