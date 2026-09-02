package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class NexusConnectionTestResult {
    private boolean ok;
    private String detectedVersion;
    private String message;

    public static NexusConnectionTestResult success(String detectedVersion, String message) {
        NexusConnectionTestResult result = new NexusConnectionTestResult();
        result.setOk(true);
        result.setDetectedVersion(detectedVersion);
        result.setMessage(message);
        return result;
    }

    public static NexusConnectionTestResult failure(String message) {
        NexusConnectionTestResult result = new NexusConnectionTestResult();
        result.setOk(false);
        result.setMessage(message);
        return result;
    }
}
