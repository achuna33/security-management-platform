package com.codeaudit.code_audit_backend.finding;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class EngineRetireResult {
    private Long projectId;
    private String retiredEngine;
    private String nextEngine;
    private int retired;
}
