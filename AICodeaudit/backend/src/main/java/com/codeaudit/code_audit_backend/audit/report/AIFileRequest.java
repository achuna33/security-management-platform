package com.codeaudit.code_audit_backend.audit.report;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class AIFileRequest {
    private String schemaVersion = "v1";
    private String intent = "request_more";
    private List<String> requestedPaths = new ArrayList<>();
    private String reason = "";
    private List<String> focusTopics = new ArrayList<>();
    private boolean enoughContext = false;
}
