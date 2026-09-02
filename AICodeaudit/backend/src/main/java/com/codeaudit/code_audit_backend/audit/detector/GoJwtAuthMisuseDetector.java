package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * High-confidence Go detector for JWT verification bypass patterns.
 */
public class GoJwtAuthMisuseDetector implements SecurityIssueDetector {

    private static final String TYPE = "JWT_AUTH_BYPASS";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的Go JWT鉴权绕过：JWT解析未限制签名算法或显式接受none算法。";
    private static final String RECOMMENDATION = "使用明确的签名算法白名单，例如 jwt.WithValidMethods 或在 Keyfunc 中校验 token.Method；禁止 SigningMethodNone。";
    private static final String SLINK = "go-jwt-auth-bypass";

    private static final Pattern JWT_IMPORT_PATTERN = Pattern.compile(
            "^\\s*(?:import\\s+)?(?:([A-Za-z_][A-Za-z0-9_]*)\\s+)?\"github\\.com/(?:golang-jwt/jwt(?:/v\\d+)?|dgrijalva/jwt-go)\"\\s*$"
    );
    private static final Pattern FUNCTION_PATTERN = Pattern.compile(
            "^\\s*func\\s+(?:\\([^)]*\\)\\s*)?([A-Za-z_][A-Za-z0-9_]*)\\s*\\("
    );

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (!GoDetectorSupport.isGo(language, filePath) || code == null || code.trim().isEmpty()) {
            return vulnerabilities;
        }

        String[] lines = code.split("\\r?\\n", -1);
        Set<String> jwtAliases = collectJwtAliases(lines);
        if (jwtAliases.isEmpty()) {
            return vulnerabilities;
        }

        Set<String> fingerprints = new HashSet<String>();
        String currentMethod = "";
        for (int i = 0; i < lines.length; i++) {
            String line = GoDetectorSupport.stripLineComment(lines[i]);
            String functionName = functionName(line);
            if (functionName != null) {
                currentMethod = functionName;
            }
            String codeOnly = GoDetectorSupport.removeStringLiterals(line);

            if (containsSigningMethodNone(codeOnly, jwtAliases)) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod,
                        "显式使用 JWT none 签名算法");
                continue;
            }

            String parseAlias = jwtParseAlias(codeOnly, jwtAliases);
            if (parseAlias != null) {
                String window = parseWindow(lines, i, 14);
                if (!hasAlgorithmValidation(window, parseAlias)) {
                    addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod,
                            "JWT解析缺少签名算法白名单或 token.Method 校验");
                }
            }
        }
        return vulnerabilities;
    }

    private Set<String> collectJwtAliases(String[] lines) {
        Set<String> aliases = new HashSet<String>();
        if (lines == null) {
            return aliases;
        }
        for (String rawLine : lines) {
            String line = GoDetectorSupport.stripLineComment(rawLine).trim();
            Matcher matcher = JWT_IMPORT_PATTERN.matcher(line);
            if (!matcher.find()) {
                continue;
            }
            String alias = matcher.group(1);
            if (alias == null || alias.trim().isEmpty()) {
                aliases.add("jwt");
            } else {
                aliases.add(alias.trim());
            }
        }
        return aliases;
    }

    private String jwtParseAlias(String line, Set<String> aliases) {
        if (line == null) {
            return null;
        }
        for (String alias : aliases) {
            if (Pattern.compile("\\b" + Pattern.quote(alias) + "\\s*\\.\\s*Parse(?:WithClaims)?\\s*\\(")
                    .matcher(line)
                    .find()) {
                return alias;
            }
        }
        return null;
    }

    private boolean containsSigningMethodNone(String line, Set<String> aliases) {
        if (line == null) {
            return false;
        }
        for (String alias : aliases) {
            if (Pattern.compile("\\b" + Pattern.quote(alias) + "\\s*\\.\\s*SigningMethodNone\\b")
                    .matcher(line)
                    .find()) {
                return true;
            }
        }
        return false;
    }

    private String parseWindow(String[] lines, int start, int maxLines) {
        StringBuilder builder = new StringBuilder();
        int end = Math.min(lines.length, start + maxLines);
        for (int i = start; i < end; i++) {
            builder.append(GoDetectorSupport.stripLineComment(lines[i])).append('\n');
        }
        return GoDetectorSupport.removeStringLiterals(builder.toString());
    }

    private boolean hasAlgorithmValidation(String window, String alias) {
        String lower = window != null ? window.toLowerCase(Locale.ROOT) : "";
        if (lower.contains(".withvalidmethods(") || lower.contains("validmethods")) {
            return true;
        }
        if (!lower.contains("token.method")) {
            return false;
        }
        String normalizedAlias = alias != null ? alias.toLowerCase(Locale.ROOT) : "jwt";
        return lower.contains("signingmethod")
                || lower.contains(normalizedAlias + ".signingmethod")
                || lower.contains(".alg()");
    }

    private String functionName(String line) {
        Matcher matcher = FUNCTION_PATTERN.matcher(line != null ? line : "");
        return matcher.find() ? matcher.group(1) : null;
    }

    private void addFinding(List<VulnerabilityDTO> vulnerabilities,
                            Set<String> fingerprints,
                            String filePath,
                            int lineNumber,
                            String methodName,
                            String reason) {
        String fingerprint = (filePath != null ? filePath : "") + "|" + lineNumber + "|" + SLINK;
        if (fingerprints.add(fingerprint)) {
            vulnerabilities.add(GoDetectorSupport.finding(
                    TYPE,
                    SEVERITY,
                    DESCRIPTION + " " + reason,
                    RECOMMENDATION,
                    SLINK,
                    filePath,
                    lineNumber,
                    methodName));
        }
    }
}
