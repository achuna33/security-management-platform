package com.audit.integration.sast;

import com.audit.util.VulnerabilityStatus;
import org.springframework.util.StringUtils;

/**
 * Maps AICodeaudit project_findings status to vuln-ops lifecycle status.
 */
public final class SastFindingStatusMapper {

    public static final String SOURCE_SCANNER = "AICodeaudit-SAST";
    public static final String SOURCE_SCANNER_SCA = "AICodeaudit-SCA";

    private SastFindingStatusMapper() {
    }

    public static String toVulnOpsStatus(String sastStatus, String resolutionType) {
        if (!StringUtils.hasText(sastStatus)) {
            return VulnerabilityStatus.OPEN;
        }
        switch (sastStatus.trim().toLowerCase()) {
            case "open":
                return VulnerabilityStatus.OPEN;
            case "confirmed":
                return VulnerabilityStatus.IN_PROGRESS;
            case "fixed":
                if ("manual_closed".equalsIgnoreCase(resolutionType)) {
                    return VulnerabilityStatus.PENDING_VERIFY;
                }
                return VulnerabilityStatus.CLOSED;
            case "false_positive":
            case "ignored":
                return VulnerabilityStatus.IGNORED;
            case "risk_accepted":
                return VulnerabilityStatus.CLOSED;
            default:
                return VulnerabilityStatus.OPEN;
        }
    }

    public static String buildIgnoreReason(String sastStatus, String resolutionType) {
        return buildIgnoreReason(sastStatus, resolutionType, SOURCE_SCANNER);
    }

    public static String buildIgnoreReason(String sastStatus, String resolutionType, String sourceScanner) {
        String label = SOURCE_SCANNER_SCA.equalsIgnoreCase(sourceScanner) ? "SCA" : "SAST";
        if ("false_positive".equalsIgnoreCase(sastStatus)) {
            return label + " 标记误报";
        }
        if ("risk_accepted".equalsIgnoreCase(sastStatus)) {
            return label + " 风险接受";
        }
        if ("ignored".equalsIgnoreCase(sastStatus)) {
            return label + " 暂时忽略";
        }
        if ("fixed".equalsIgnoreCase(sastStatus) && "manual_closed".equalsIgnoreCase(resolutionType)) {
            return null;
        }
        return null;
    }
}
