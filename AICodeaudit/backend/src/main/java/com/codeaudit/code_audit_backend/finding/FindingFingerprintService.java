package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Locale;

@Service
public class FindingFingerprintService {

    public String sastFingerprint(Long projectId, VulnerabilityDTO dto) {
        return sastFingerprint(projectId,
                dto.getFile(),
                dto.getLine(),
                dto.getType(),
                dto.getSlink());
    }

    public String sastFingerprint(Long projectId, Vulnerability row) {
        return sastFingerprint(projectId,
                row.getFile(),
                row.getLine(),
                row.getType(),
                row.getSlink());
    }

    public String sastFingerprint(Long projectId, String file, String line, String type, String slink) {
        String normalizedFile = normalizePath(file);
        String normalizedLine = line == null ? "" : line.trim();
        String normalizedType = type == null ? "" : type.trim().toUpperCase(Locale.ROOT);
        String ruleKey = normalizeRuleKey(slink);
        return normalize(String.format("sast|%d|%s|%s|%s|%s",
                projectId, normalizedFile, normalizedLine, normalizedType, ruleKey));
    }

    public String scaFingerprint(Long projectId, ComponentVulnerability row) {
        ProjectComponent component = row.getComponent();
        String ecosystem = component != null && StringUtils.hasText(component.getEcosystem())
                ? component.getEcosystem().trim().toLowerCase(Locale.ROOT) : "";
        String packageName = component != null && StringUtils.hasText(component.getPackageName())
                ? component.getPackageName().trim() : "";
        String vulnId = row.getVulnId() == null ? "" : row.getVulnId().trim();
        return normalize(String.format("sca|%d|%s|%s|%s", projectId, ecosystem, packageName, vulnId));
    }

    public String normalize(String fingerprint) {
        return fingerprint == null ? "" : fingerprint.trim();
    }

    private String normalizePath(String file) {
        if (!StringUtils.hasText(file)) {
            return "";
        }
        String path = file.trim().replace('\\', '/');
        if (path.startsWith("BOOT-INF/classes/")) {
            path = path.substring("BOOT-INF/classes/".length());
        }
        if (path.startsWith("WEB-INF/classes/")) {
            path = path.substring("WEB-INF/classes/".length());
        }
        return path;
    }

    private String normalizeRuleKey(String slink) {
        if (!StringUtils.hasText(slink)) {
            return "";
        }
        return slink.trim();
    }
}
