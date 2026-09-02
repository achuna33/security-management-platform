package com.codeaudit.code_audit_backend.scan.incremental;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Component
@RequiredArgsConstructor
public class ScanOptionsCodec {

    private final ObjectMapper objectMapper;

    public String encode(ScanOptions options) {
        if (options == null) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(options);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("序列化 scanOptions 失败", e);
        }
    }

    public ScanOptions decode(String json) {
        if (!StringUtils.hasText(json)) {
            return null;
        }
        try {
            return objectMapper.readValue(json, ScanOptions.class);
        } catch (Exception e) {
            return null;
        }
    }

    public static ScanOptions fromRequest(com.codeaudit.code_audit_backend.dto.ScanTaskCreateRequest request) {
        if (request == null) {
            return null;
        }
        ScanOptions options = new ScanOptions();
        options.setScanMode(request.getScanMode());
        options.setBaseTaskId(request.getBaseTaskId());
        options.setBaseRevision(request.getBaseRevision());
        options.setBranchName(request.getBranchName());
        options.setParentRevision(request.getParentRevision());
        options.setParentTaskId(request.getParentTaskId());
        options.setChangedFiles(request.getChangedFiles());
        if (!StringUtils.hasText(options.getScanMode())
                && options.getBaseTaskId() == null
                && !StringUtils.hasText(options.getBaseRevision())
                && !StringUtils.hasText(options.getBranchName())
                && !StringUtils.hasText(options.getParentRevision())
                && options.getParentTaskId() == null
                && (options.getChangedFiles() == null || options.getChangedFiles().isEmpty())) {
            return null;
        }
        if (!StringUtils.hasText(options.getScanMode())) {
            options.setScanMode(ScanOptions.MODE_AUTO);
        }
        return options;
    }
}
