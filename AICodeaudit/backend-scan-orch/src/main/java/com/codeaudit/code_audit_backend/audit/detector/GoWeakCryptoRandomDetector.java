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
 * High-confidence Go detector for weak crypto primitives and math/rand in security-sensitive values.
 */
public class GoWeakCryptoRandomDetector implements SecurityIssueDetector {

    private static final String CRYPTO_TYPE = "INSECURE_ENCRYPTION";
    private static final String RANDOM_TYPE = "WEAK_RANDOMNESS";
    private static final String CRYPTO_SEVERITY = "medium";
    private static final String RANDOM_SEVERITY = "high";
    private static final String CRYPTO_DESCRIPTION = "可能的Go不安全加密实现：使用弱哈希、弱对称算法或已废弃加密原语。";
    private static final String RANDOM_DESCRIPTION = "可能的Go弱随机数：使用 math/rand 生成安全敏感值。";
    private static final String CRYPTO_RECOMMENDATION = "避免使用 MD5、SHA-1、DES、3DES、RC4；优先使用 SHA-256/HMAC-SHA256、AES-GCM 或现代认证加密方案。";
    private static final String RANDOM_RECOMMENDATION = "生成 token、session、密钥、验证码等安全敏感值时使用 crypto/rand，并保证足够熵。";
    private static final String CRYPTO_SLINK = "go-weak-crypto";
    private static final String RANDOM_SLINK = "go-weak-random";

    private static final Pattern MATH_RAND_IMPORT_PATTERN = Pattern.compile(
            "^\\s*(?:import\\s+)?(?:([A-Za-z_][A-Za-z0-9_]*)\\s+)?\"math/rand\"\\s*$"
    );
    private static final Pattern WEAK_CRYPTO_PATTERN = Pattern.compile(
            "\\b(?:md5|sha1)\\s*\\.(?:New|Sum)\\s*\\(|\\b(?:des|rc4)\\s*\\.New(?:TripleDES)?Cipher\\s*\\("
    );
    private static final Pattern RAND_CALL_PATTERN = Pattern.compile(
            "\\b([A-Za-z_][A-Za-z0-9_]*)\\s*\\.(?:Int|Intn|Int31|Int31n|Int63|Int63n|Float32|Float64|Perm|Read|Shuffle)\\s*\\("
    );
    private static final Pattern SENSITIVE_ASSIGNMENT_PATTERN = Pattern.compile(
            "(?:^|[;{])\\s*(?:var\\s+)?([A-Za-z_][A-Za-z0-9_]*)\\s*(?::=|=)\\s*(.+)"
    );
    private static final Pattern SENSITIVE_VAR_PATTERN = Pattern.compile(
            "^\\s*var\\s+([A-Za-z_][A-Za-z0-9_]*)\\b"
    );

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (!GoDetectorSupport.isGo(language, filePath) || code == null || code.trim().isEmpty()) {
            return vulnerabilities;
        }

        String[] lines = code.split("\\r?\\n", -1);
        Set<String> fingerprints = new HashSet<String>();
        Set<String> mathRandAliases = new HashSet<String>();
        Set<String> sensitiveVariables = new HashSet<String>();
        String currentMethod = "";

        for (int i = 0; i < lines.length; i++) {
            String line = GoDetectorSupport.stripLineComment(lines[i]);
            String functionName = GoDetectorSupport.functionName(line);
            if (functionName != null) {
                currentMethod = functionName;
            }

            collectMathRandAlias(line, mathRandAliases);
            collectSensitiveVariable(line, sensitiveVariables);

            String codeOnly = GoDetectorSupport.removeStringLiterals(line);
            if (WEAK_CRYPTO_PATTERN.matcher(codeOnly).find()) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod,
                        CRYPTO_TYPE, CRYPTO_SEVERITY, CRYPTO_DESCRIPTION, CRYPTO_RECOMMENDATION, CRYPTO_SLINK);
            }
            if (usesWeakRandomForSensitiveValue(codeOnly, mathRandAliases, sensitiveVariables)) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod,
                        RANDOM_TYPE, RANDOM_SEVERITY, RANDOM_DESCRIPTION, RANDOM_RECOMMENDATION, RANDOM_SLINK);
            }
        }
        return vulnerabilities;
    }

    private void collectMathRandAlias(String line, Set<String> mathRandAliases) {
        Matcher matcher = MATH_RAND_IMPORT_PATTERN.matcher(line != null ? line.trim() : "");
        if (!matcher.find()) {
            return;
        }
        String alias = matcher.group(1);
        if (alias == null || alias.trim().isEmpty()) {
            mathRandAliases.add("rand");
            return;
        }
        String normalized = alias.trim();
        if (!"_".equals(normalized) && !".".equals(normalized)) {
            mathRandAliases.add(normalized);
        }
    }

    private void collectSensitiveVariable(String line, Set<String> sensitiveVariables) {
        Matcher assignment = SENSITIVE_ASSIGNMENT_PATTERN.matcher(line != null ? line : "");
        if (assignment.find() && isSensitiveIdentifier(assignment.group(1))) {
            sensitiveVariables.add(assignment.group(1));
            return;
        }
        Matcher declaration = SENSITIVE_VAR_PATTERN.matcher(line != null ? line : "");
        if (declaration.find() && isSensitiveIdentifier(declaration.group(1))) {
            sensitiveVariables.add(declaration.group(1));
        }
    }

    private boolean usesWeakRandomForSensitiveValue(String line,
                                                   Set<String> mathRandAliases,
                                                   Set<String> sensitiveVariables) {
        if (line == null || mathRandAliases.isEmpty()) {
            return false;
        }
        Matcher matcher = RAND_CALL_PATTERN.matcher(line);
        while (matcher.find()) {
            if (!mathRandAliases.contains(matcher.group(1))) {
                continue;
            }
            if (lineContainsSensitiveIdentifier(line) || GoDetectorSupport.containsAnyIdentifier(line, sensitiveVariables)) {
                return true;
            }
        }
        return false;
    }

    private boolean lineContainsSensitiveIdentifier(String line) {
        Matcher assignment = SENSITIVE_ASSIGNMENT_PATTERN.matcher(line != null ? line : "");
        if (assignment.find() && isSensitiveIdentifier(assignment.group(1))) {
            return true;
        }
        String lower = line != null ? line.toLowerCase(Locale.ROOT) : "";
        return lower.contains("token")
                || lower.contains("session")
                || lower.contains("secret")
                || lower.contains("nonce")
                || lower.contains("otp")
                || lower.contains("csrf")
                || lower.contains("password")
                || lower.contains("apikey")
                || lower.contains("api_key");
    }

    private boolean isSensitiveIdentifier(String identifier) {
        String lower = identifier != null ? identifier.toLowerCase(Locale.ROOT) : "";
        return lower.contains("token")
                || lower.contains("session")
                || lower.contains("secret")
                || lower.contains("nonce")
                || lower.contains("otp")
                || lower.contains("csrf")
                || lower.contains("password")
                || lower.contains("apikey")
                || lower.contains("api_key")
                || lower.contains("key");
    }

    private void addFinding(List<VulnerabilityDTO> vulnerabilities,
                            Set<String> fingerprints,
                            String filePath,
                            int lineNumber,
                            String methodName,
                            String type,
                            String severity,
                            String description,
                            String recommendation,
                            String slink) {
        String fingerprint = (filePath != null ? filePath : "") + "|" + lineNumber + "|" + slink;
        if (fingerprints.add(fingerprint)) {
            vulnerabilities.add(GoDetectorSupport.finding(
                    type,
                    severity,
                    description,
                    recommendation,
                    slink,
                    filePath,
                    lineNumber,
                    methodName));
        }
    }
}
