package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * High-confidence Go detector for TLS certificate verification bypass.
 */
public class GoInsecureTlsDetector implements SecurityIssueDetector {

    private static final String TYPE = "INSECURE_TLS_CONFIG";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的Go不安全TLS配置：禁用了服务端证书校验。";
    private static final String RECOMMENDATION = "不要将 tls.Config.InsecureSkipVerify 设置为 true；使用可信 CA、证书固定或显式主机名校验。";
    private static final String SLINK = "go-insecure-tls";

    private static final Pattern INSECURE_SKIP_VERIFY_TRUE = Pattern.compile(
            "\\bInsecureSkipVerify\\b\\s*(?::|=)\\s*true\\b"
    );

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (!GoDetectorSupport.isGo(language, filePath) || code == null || code.trim().isEmpty()) {
            return vulnerabilities;
        }

        String[] lines = code.split("\\r?\\n", -1);
        Set<String> fingerprints = new HashSet<String>();
        String currentMethod = "";
        for (int i = 0; i < lines.length; i++) {
            String line = GoDetectorSupport.stripLineComment(lines[i]);
            String functionName = GoDetectorSupport.functionName(line);
            if (functionName != null) {
                currentMethod = functionName;
            }
            String withoutLiterals = GoDetectorSupport.removeStringLiterals(line);
            if (INSECURE_SKIP_VERIFY_TRUE.matcher(withoutLiterals).find()) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod);
            }
        }
        return vulnerabilities;
    }

    private void addFinding(List<VulnerabilityDTO> vulnerabilities,
                            Set<String> fingerprints,
                            String filePath,
                            int lineNumber,
                            String methodName) {
        String fingerprint = (filePath != null ? filePath : "") + "|" + lineNumber + "|" + SLINK;
        if (fingerprints.add(fingerprint)) {
            vulnerabilities.add(GoDetectorSupport.finding(
                    TYPE,
                    SEVERITY,
                    DESCRIPTION,
                    RECOMMENDATION,
                    SLINK,
                    filePath,
                    lineNumber,
                    methodName));
        }
    }
}
