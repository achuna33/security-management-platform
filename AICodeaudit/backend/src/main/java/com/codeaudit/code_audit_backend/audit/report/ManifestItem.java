package com.codeaudit.code_audit_backend.audit.report;

import lombok.Data;

@Data
public class ManifestItem {
    private String path;
    private String kind;
    private String summary;
    private int score;
    private int size;
}
