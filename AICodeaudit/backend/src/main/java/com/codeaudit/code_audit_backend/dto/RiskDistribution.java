package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class RiskDistribution {
    private int high;
    private int highTotal;
    private int medium;
    private int mediumTotal;
    private int low;
    private int lowTotal;
}
