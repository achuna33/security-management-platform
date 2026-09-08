package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class DefectType {
    private String value;
    private String label;
    private int count;
}
