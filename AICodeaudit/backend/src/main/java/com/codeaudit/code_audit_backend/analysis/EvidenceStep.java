package com.codeaudit.code_audit_backend.analysis;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Map;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class EvidenceStep {
    private Integer sequence;
    private String kind;
    private String role;
    private String file;
    private Integer line;
    private String methodName;
    private String methodSignature;
    private String logicalId;
    private String variable;
    private String taintState;
    private String description;
    private Map<String, Object> attributes;
}
