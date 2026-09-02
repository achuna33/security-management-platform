package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.util.List;

public interface SecurityIssueDetector {
    default List<VulnerabilityDTO> detect(String code, String language) {
        return detect(code, language, null);
    }

    List<VulnerabilityDTO> detect(String code, String language, String filePath);
}
