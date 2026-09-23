package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class RetireEngineFindingsRequest {
    /** 要处置的已下线引擎代码，如 INTERNAL */
    private String engine;
}
