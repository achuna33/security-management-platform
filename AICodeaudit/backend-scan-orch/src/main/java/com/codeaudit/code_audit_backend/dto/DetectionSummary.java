package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class DetectionSummary {
    private int total;
    private int high;
    private int medium;
    private int low;
}
