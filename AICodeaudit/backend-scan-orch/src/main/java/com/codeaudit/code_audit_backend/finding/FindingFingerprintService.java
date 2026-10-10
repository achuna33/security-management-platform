package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.analysis.UnifiedFindingFingerprint;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

@Service
public class FindingFingerprintService {

    public String sastFingerprint(Long projectId, VulnerabilityDTO dto) {
        return sastFingerprint(projectId,
                dto.getFile(),
                dto.getLine(),
                dto.getMethodName(),
                dto.getType(),
                dto.getSlink());
    }

    public String sastFingerprint(Long projectId, Vulnerability row) {
        return sastFingerprint(projectId,
                row.getFile(),
                row.getLine(),
                row.getMethodName(),
                row.getType(),
                row.getSlink());
    }

    public String sastFingerprint(Long projectId, String file, String line, String type, String slink) {
        return sastFingerprint(projectId, file, line, null, type, slink);
    }

    public String sastFingerprint(Long projectId,
                                  String file,
                                  String line,
                                  String methodName,
                                  String type,
                                  String slink) {
        String normalizedFile = normalizePath(file);
        String locationAnchor = StringUtils.hasText(methodName)
                ? "method:" + methodName.trim()
                : "line:" + normalizeLine(line);
        String normalizedType = type == null ? "" : type.trim().toUpperCase(Locale.ROOT);
        String ruleKey = normalizeRuleKey(slink);
        return normalize(String.format("sast|v2|%d|%s|%s|%s|%s",
                projectId, normalizedFile, locationAnchor, normalizedType, ruleKey));
    }

    /**
     * v3 指纹（TODO-089）：规则键从 pattern 正则换为稳定 ruleCode——规则中心升级 pattern
     * 不再导致全量指纹洗牌（旧行集体"消失"、同行集体"新增"，台账已修复/复发统计失真）。
     * 锚点口径与 v2 一致（方法名优先、行号兜底，行号变动不改指纹）。
     */
    public String sastFingerprintV3(Long projectId,
                                    String file,
                                    String line,
                                    String methodName,
                                    String type,
                                    String ruleCode) {
        String normalizedFile = normalizePath(file);
        String locationAnchor = StringUtils.hasText(methodName)
                ? "method:" + methodName.trim()
                : "line:" + normalizeLine(line);
        String normalizedType = type == null ? "" : type.trim().toUpperCase(Locale.ROOT);
        String normalizedRule = normalizeRuleKey(ruleCode);
        // Location fields come from model output and are unbounded; the
        // finding_fingerprint columns cap at 512 chars, so fold oversized
        // composites to a stable digest instead of failing persistence.
        String composite = String.format("sast|v3|%d|%s|%s|%s|%s",
                projectId, normalizedFile, locationAnchor, normalizedType, normalizedRule);
        return composite.length() > 511
                ? UnifiedFindingFingerprint.foldToStorageLimit(composite)
                : normalize(composite);
    }

    public String sastFingerprintV3(Long projectId, Vulnerability row) {
        return sastFingerprintV3(projectId,
                row.getFile(),
                row.getLine(),
                row.getMethodName(),
                row.getType(),
                row.getSlink());
    }

    public String sastFingerprintV3(Long projectId, VulnerabilityDTO dto) {
        return sastFingerprintV3(projectId,
                dto.getFile(),
                dto.getLine(),
                dto.getMethodName(),
                dto.getType(),
                dto.getSlink());
    }

    public String legacySastFingerprint(Long projectId, Vulnerability row) {
        return legacySastFingerprint(
                projectId, row.getFile(), row.getLine(), row.getType(), row.getSlink());
    }

    public String legacySastFingerprint(Long projectId,
                                        String file,
                                        String line,
                                        String type,
                                        String slink) {
        String normalizedFile = normalizePath(file);
        String normalizedType = type == null ? "" : type.trim().toUpperCase(Locale.ROOT);
        String ruleKey = normalizeRuleKey(slink);
        return normalize(String.format("sast|%d|%s|%s|%s|%s",
                projectId, normalizedFile, normalizeLine(line), normalizedType, ruleKey));
    }

    public List<String> sastFingerprintCandidates(Long projectId, Vulnerability row) {
        List<String> candidates = new ArrayList<String>();
        String current = sastFingerprintV3(projectId, row);
        String v2 = sastFingerprint(projectId, row);
        String legacy = legacySastFingerprint(projectId, row);
        candidates.add(current);
        if (!current.equals(v2)) {
            candidates.add(v2);
        }
        if (!current.equals(legacy) && !v2.equals(legacy)) {
            candidates.add(legacy);
        }
        return candidates;
    }

    /**
     * 位置签名（TODO-089）：proj|file|anchor|TYPE——跨 v3/v2 与规则键口径（ruleCode↔pattern）
     * 不变的"同一漏洞位置"标识。规则段口径切换或规则升级后，精确指纹对不上时按它兜底匹配。
     */
    public String sastLocationSignature(Long projectId,
                                        String file,
                                        String line,
                                        String methodName,
                                        String type) {
        String normalizedFile = normalizePath(file);
        String locationAnchor = StringUtils.hasText(methodName)
                ? "method:" + methodName.trim()
                : "line:" + normalizeLine(line);
        String normalizedType = type == null ? "" : type.trim().toUpperCase(Locale.ROOT);
        return normalize(String.format("loc|%d|%s|%s|%s",
                projectId, normalizedFile, locationAnchor, normalizedType));
    }

    public String sastLocationSignature(Long projectId, Vulnerability row) {
        return sastLocationSignature(projectId,
                row.getFile(), row.getLine(), row.getMethodName(), row.getType());
    }

    public String sastLocationSignature(Long projectId, VulnerabilityDTO dto) {
        return sastLocationSignature(projectId,
                dto.getFile(), dto.getLine(), dto.getMethodName(), dto.getType());
    }

    /** 解析台账/备份存量指纹（v2/v3/legacy）为位置签名；解析失败返回 null。 */
    public String locationSignatureOfFingerprint(String fingerprint) {
        if (!StringUtils.hasText(fingerprint)) {
            return null;
        }
        String[] parts = fingerprint.trim().split("\\|", -1);
        // v2/v3: sast|vN|proj|file|anchor|TYPE|rule（7 段）；legacy: sast|proj|file|line|TYPE|rule（6 段）
        if (parts.length == 7 && (parts[1].equals("v2") || parts[1].equals("v3"))) {
            return normalize(String.format("loc|%s|%s|%s|%s", parts[2], parts[3], parts[4], parts[5]));
        }
        if (parts.length == 6 && parts[0].equals("sast")) {
            return normalize(String.format("loc|%s|%s|%s|%s", parts[1], parts[2], parts[3], parts[4]));
        }
        return null;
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

    private String normalizeLine(String line) {
        return line == null ? "" : line.trim();
    }
}
