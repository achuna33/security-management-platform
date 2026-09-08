package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.dto.CallGraphSettingsDTO;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * SAST 调用图运行时配置（系统设置页可热更新）。
 */
@Component
public class CallGraphRuntimeConfig {

    private volatile int unpackMaxDepth;
    private volatile String defaultScanMode;

    public CallGraphRuntimeConfig(
            @Value("${scan.callgraph.unpack-max-depth:" + CallGraphSettingsDefaults.UNPACK_MAX_DEPTH + "}")
            int unpackMaxDepth,
            @Value("${scan.incremental.default-scan-mode:" + CallGraphSettingsDefaults.DEFAULT_SCAN_MODE + "}")
            String defaultScanMode) {
        this.unpackMaxDepth = CallGraphSettingsDefaults.normalizeUnpackMaxDepth(unpackMaxDepth);
        this.defaultScanMode = CallGraphSettingsDefaults.normalizeScanMode(defaultScanMode);
    }

    public int getUnpackMaxDepth() {
        return unpackMaxDepth;
    }

    public int resolvedUnpackMaxDepth() {
        return CallGraphSettingsDefaults.normalizeUnpackMaxDepth(unpackMaxDepth);
    }

    public void setUnpackMaxDepth(int unpackMaxDepth) {
        this.unpackMaxDepth = CallGraphSettingsDefaults.normalizeUnpackMaxDepth(unpackMaxDepth);
    }

    public String getDefaultScanMode() {
        return defaultScanMode;
    }

    public String resolvedDefaultScanMode() {
        return CallGraphSettingsDefaults.normalizeScanMode(defaultScanMode);
    }

    public void setDefaultScanMode(String defaultScanMode) {
        this.defaultScanMode = CallGraphSettingsDefaults.normalizeScanMode(defaultScanMode);
    }

    public CallGraphSettingsDTO toDto() {
        CallGraphSettingsDTO dto = new CallGraphSettingsDTO();
        dto.setUnpackMaxDepth(resolvedUnpackMaxDepth());
        dto.setDefaultScanMode(resolvedDefaultScanMode());
        return dto;
    }
}
