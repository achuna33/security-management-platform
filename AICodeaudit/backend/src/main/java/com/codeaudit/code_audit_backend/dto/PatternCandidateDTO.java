package com.codeaudit.code_audit_backend.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class PatternCandidateDTO {
    private String pattern;
    private String source;
    private int confidence;
    private String reason;
}
