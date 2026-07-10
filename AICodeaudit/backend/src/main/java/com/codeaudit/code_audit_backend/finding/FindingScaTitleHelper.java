package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import org.springframework.util.StringUtils;

/**
 * SCA 台账标题：组件名称 + 漏洞编号，不使用漏洞描述。
 */
public final class FindingScaTitleHelper {

    private static final String SEPARATOR = " · ";

    private FindingScaTitleHelper() {
    }

    public static String buildTitle(ComponentVulnerability row) {
        if (row == null) {
            return "SCA";
        }
        String vulnId = row.getVulnId() != null ? row.getVulnId().trim() : "";
        String packageName = "";
        ProjectComponent component = row.getComponent();
        if (component != null && StringUtils.hasText(component.getPackageName())) {
            packageName = component.getPackageName().trim();
        }
        if (StringUtils.hasText(packageName) && StringUtils.hasText(vulnId)) {
            return packageName + SEPARATOR + vulnId;
        }
        if (StringUtils.hasText(vulnId)) {
            return vulnId;
        }
        if (StringUtils.hasText(packageName)) {
            return packageName;
        }
        return "SCA";
    }

    public static String packageNameFromFingerprint(String fingerprint) {
        String[] parts = splitFingerprint(fingerprint);
        return parts != null ? parts[0] : "";
    }

    public static String vulnIdFromFingerprint(String fingerprint) {
        String[] parts = splitFingerprint(fingerprint);
        return parts != null ? parts[1] : "";
    }

    private static String[] splitFingerprint(String fingerprint) {
        if (!StringUtils.hasText(fingerprint) || !fingerprint.startsWith("sca|")) {
            return null;
        }
        String[] segments = fingerprint.split("\\|", -1);
        if (segments.length < 5) {
            return null;
        }
        return new String[] { segments[3], segments[4] };
    }
}
