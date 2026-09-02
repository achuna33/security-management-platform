package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class PatternGenerateRequest {
    /**
     * Generation mode: "code" or "ai"
     */
    private String mode;

    /**
     * Raw user input, e.g. function signature/source call.
     */
    private String functionInput;
}
