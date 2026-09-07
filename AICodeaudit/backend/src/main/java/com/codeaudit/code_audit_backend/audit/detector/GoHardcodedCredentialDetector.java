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
 * High-confidence Go detector for hardcoded secrets in assignments and config literals.
 */
public class GoHardcodedCredentialDetector implements SecurityIssueDetector {

    private static final String TYPE = "HARDCODED_CREDENTIALS";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的Go硬编码凭证：敏感变量或配置字段包含固定密钥/口令。";
    private static final String RECOMMENDATION = "不要在源码中硬编码凭证；改用环境变量、密钥管理服务或运行时注入，并立即轮换已提交的密钥。";
    private static final String SLINK = "go-hardcoded-credential";

    private static final Pattern STRING_LITERAL_PATTERN = Pattern.compile("\"((?:\\\\.|[^\\\\\"])*)\"|`([^`]*)`");
    private static final Pattern ASSIGNMENT_PATTERN = Pattern.compile(
            "(?:^|[;{])\\s*(?:const\\s+|var\\s+)?([A-Za-z_][A-Za-z0-9_]*)\\s*(?::=|=)\\s*(\"(?:\\\\.|[^\\\\\"])*\"|`[^`]*`)"
    );
    private static final Pattern FIELD_PATTERN = Pattern.compile(
            "\\b([A-Za-z_][A-Za-z0-9_]*)\\s*:\\s*(\"(?:\\\\.|[^\\\\\"])*\"|`[^`]*`)"
    );
    private static final Pattern AWS_ACCESS_KEY_PATTERN = Pattern.compile("\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b");
    private static final Pattern GENERIC_PRIVATE_KEY_PATTERN = Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----");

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
            if (isGeneratedOrMetadataLine(line)) {
                continue;
            }
            String reason = hardcodedSecretReason(line);
            if (reason != null) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod, reason);
            }
        }
        return vulnerabilities;
    }

    private String hardcodedSecretReason(String line) {
        Matcher assignment = ASSIGNMENT_PATTERN.matcher(line != null ? line : "");
        while (assignment.find()) {
            String identifier = assignment.group(1);
            String literal = literalValue(assignment.group(2));
            if (isCredentialIdentifier(identifier) && isSensitiveLiteral(literal)) {
                return "敏感变量 " + identifier + " 使用硬编码字符串";
            }
        }

        Matcher field = FIELD_PATTERN.matcher(line != null ? line : "");
        while (field.find()) {
            String identifier = field.group(1);
            String literal = literalValue(field.group(2));
            if (isCredentialIdentifier(identifier) && isSensitiveLiteral(literal)) {
                return "敏感配置字段 " + identifier + " 使用硬编码字符串";
            }
        }

        Matcher literalMatcher = STRING_LITERAL_PATTERN.matcher(line != null ? line : "");
        while (literalMatcher.find()) {
            String literal = literalMatcher.group(1) != null ? literalMatcher.group(1) : literalMatcher.group(2);
            if (isKnownSecretValue(literal)) {
                return "代码中包含典型密钥格式";
            }
        }
        return null;
    }

    private boolean isCredentialIdentifier(String identifier) {
        String value = identifier != null ? identifier.toLowerCase(Locale.ROOT) : "";
        return value.contains("password")
                || value.contains("passwd")
                || value.contains("pwd")
                || value.contains("secret")
                || value.contains("token")
                || value.contains("apikey")
                || value.contains("api_key")
                || value.contains("accesskey")
                || value.contains("access_key")
                || value.contains("privatekey")
                || value.contains("private_key")
                || value.contains("credential");
    }

    private static final Pattern ALL_CAPS_LABEL_PATTERN = Pattern.compile("^[A-Z][A-Z0-9_]*_[A-Z0-9_]*$");
    private static final Pattern WINDOWS_PATH_PATTERN = Pattern.compile("^[A-Za-z]:[\\\\/]");

    private boolean isSensitiveLiteral(String literal) {
        if (literal == null) {
            return false;
        }
        String trimmed = literal.trim();
        if (trimmed.length() < 8) {
            return false;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.contains("example") || lower.contains("placeholder")
                || lower.contains("change_me") || lower.contains("changeme")
                || lower.contains("your_") || lower.contains("dummy")) {
            return false;
        }
        // 排除文件路径形态：/abs/path、./rel、../rel、~/home、C:\win。
        // 真实凭证不会以路径形态出现，路径即便含 secret 字样也只是演示/配置文件位置。
        if (trimmed.startsWith("/") || trimmed.startsWith("./") || trimmed.startsWith("../")
                || trimmed.startsWith("~/") || WINDOWS_PATH_PATTERN.matcher(trimmed).find()) {
            return false;
        }
        // 排除全大写标签/枚举形态（TOP_SECRET_PATH_TRAVERSAL 等）：全为大写字母、
        // 数字与下划线且至少含一个下划线。典型密钥（AKIA…、十六进制串、Base64）
        // 不含下划线或混入小写，不受影响；AKIA/私钥头仍由 isKnownSecretValue 兜底。
        if (ALL_CAPS_LABEL_PATTERN.matcher(trimmed).matches()) {
            return false;
        }
        return true;
    }

    private boolean isKnownSecretValue(String literal) {
        if (literal == null) {
            return false;
        }
        return AWS_ACCESS_KEY_PATTERN.matcher(literal).find()
                || GENERIC_PRIVATE_KEY_PATTERN.matcher(literal).find();
    }

    private String literalValue(String expression) {
        return GoDetectorSupport.literalValue(expression);
    }

    private boolean isGeneratedOrMetadataLine(String line) {
        String trimmed = line != null ? line.trim() : "";
        return trimmed.startsWith("package ")
                || trimmed.startsWith("import ")
                || trimmed.startsWith("//go:");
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
