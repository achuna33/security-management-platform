package com.codeaudit.code_audit_backend.audit.report;

import lombok.Data;

@Data
public class FileSupplyItem {
    private String path;
    private String content;
    private boolean truncated;
}
