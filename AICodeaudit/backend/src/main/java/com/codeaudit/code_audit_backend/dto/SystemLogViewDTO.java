package com.codeaudit.code_audit_backend.dto;

import java.util.Collections;
import java.util.List;

public class SystemLogViewDTO {

    private String content;
    private List<String> resolvedFiles;
    private String message;
    /** platform | scan-orch */
    private String source;

    public SystemLogViewDTO() {
        this.content = "";
        this.resolvedFiles = Collections.emptyList();
    }

    public static SystemLogViewDTO ok(String content, List<String> resolvedFiles) {
        SystemLogViewDTO dto = new SystemLogViewDTO();
        dto.setContent(content != null ? content : "");
        dto.setResolvedFiles(resolvedFiles != null ? resolvedFiles : Collections.emptyList());
        return dto;
    }

    public static SystemLogViewDTO error(String message) {
        SystemLogViewDTO dto = new SystemLogViewDTO();
        dto.setMessage(message);
        return dto;
    }

    public String getContent() {
        return content;
    }

    public void setContent(String content) {
        this.content = content;
    }

    public List<String> getResolvedFiles() {
        return resolvedFiles;
    }

    public void setResolvedFiles(List<String> resolvedFiles) {
        this.resolvedFiles = resolvedFiles;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }

    public String getSource() {
        return source;
    }

    public void setSource(String source) {
        this.source = source;
    }
}
