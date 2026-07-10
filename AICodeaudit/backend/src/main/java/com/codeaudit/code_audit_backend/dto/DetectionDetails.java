package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class DetectionDetails {
    private String startTime;
    private String endTime;
    private String duration;
    private int executableLines;
    private int totalLines;
    private int openComponents;
    private int vulnerabilities;
}
