package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * High-confidence Go detector for middleware that continues after an auth failure response.
 */
public class GoAuthMiddlewareBypassDetector implements SecurityIssueDetector {

    private static final String TYPE = "AUTH_BYPASS";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的Go鉴权中间件绕过：认证失败后写入401/403响应，但仍继续调用后续处理器。";
    private static final String RECOMMENDATION = "认证失败后应立即 return；Gin 场景使用 Abort/AbortWithStatus 后返回，Echo/net/http 场景不要继续调用 next。";
    private static final String SLINK = "go-auth-middleware-bypass";

    private static final Pattern FAILURE_RESPONSE_PATTERN = Pattern.compile(
            "\\bhttp\\.Error\\s*\\(|\\.WriteHeader\\s*\\(|\\.(?:JSON|String|NoContent|HTML|Blob|Data)\\s*\\("
    );
    private static final Pattern FAILURE_STATUS_PATTERN = Pattern.compile(
            "\\b(?:401|403|http\\.StatusUnauthorized|http\\.StatusForbidden)\\b"
    );
    private static final Pattern NEXT_HANDLER_PATTERN = Pattern.compile(
            "\\bnext\\s*\\.\\s*ServeHTTP\\s*\\(|\\bnext\\s*\\(|\\.Next\\s*\\("
    );
    private static final Pattern STOP_PATTERN = Pattern.compile(
            "\\breturn\\b|\\bpanic\\s*\\(|\\.Abort\\s*\\(|\\.AbortWith(?:Status|StatusJSON)?\\s*\\("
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
            String line = codeOnly(lines[i]);
            String functionName = GoDetectorSupport.functionName(line);
            if (functionName != null) {
                currentMethod = functionName;
            }
            if (!isAuthFailureResponse(line) || hasStop(line)) {
                continue;
            }
            if (continuesToNext(lines, i + 1)) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod);
            }
        }
        return vulnerabilities;
    }

    private boolean continuesToNext(String[] lines, int start) {
        int end = Math.min(lines.length, start + 8);
        for (int i = start; i < end; i++) {
            String line = codeOnly(lines[i]);
            if (line.contains("else")) {
                return false;
            }
            if (hasStop(line)) {
                return false;
            }
            if (NEXT_HANDLER_PATTERN.matcher(line).find()) {
                return true;
            }
        }
        return false;
    }

    private boolean isAuthFailureResponse(String line) {
        return FAILURE_RESPONSE_PATTERN.matcher(line != null ? line : "").find()
                && FAILURE_STATUS_PATTERN.matcher(line != null ? line : "").find();
    }

    private boolean hasStop(String line) {
        return STOP_PATTERN.matcher(line != null ? line : "").find();
    }

    private String codeOnly(String line) {
        return GoDetectorSupport.removeStringLiterals(GoDetectorSupport.stripLineComment(line));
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
