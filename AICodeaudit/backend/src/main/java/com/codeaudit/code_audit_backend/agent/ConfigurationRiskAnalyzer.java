package com.codeaudit.code_audit_backend.agent;

import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Component
public class ConfigurationRiskAnalyzer implements SecurityAgentAnalyzer {

    private static final Set<String> WEAK_VALUES = new HashSet<String>(Arrays.asList(
            "123456", "12345678", "password", "passwd", "admin", "root", "changeme",
            "default", "secret", "test", "qwerty", "letmein"));
    private static final Set<String> PRODUCTION_PROFILES = new HashSet<String>(Arrays.asList(
            "prod", "production", "prd", "online", "release"));

    private final EffectiveConfigResolver resolver = new EffectiveConfigResolver();

    @Override
    public String module() {
        return SecurityAgentModules.CONFIG;
    }

    @Override
    public List<SecurityAgentCandidate> analyze(SecurityAgentAnalysisContext context) throws Exception {
        if (context == null || context.getArtifactPath() == null || !Files.exists(context.getArtifactPath())) {
            throw new IllegalArgumentException("Agent 扫描制品不存在");
        }
        EffectiveConfigSnapshot snapshot = resolver.resolve(context.getArtifactPath());
        LinkedHashMap<String, SecurityAgentCandidate> findings =
                new LinkedHashMap<String, SecurityAgentCandidate>();
        boolean credentialsEnabled = containsCredentialsEnabled(snapshot.getEntries());
        for (EffectiveConfigEntry entry : snapshot.getEntries()) {
            analyzeEntry(context, snapshot, entry, credentialsEnabled, findings);
        }
        return new ArrayList<SecurityAgentCandidate>(findings.values());
    }

    private void analyzeEntry(SecurityAgentAnalysisContext context,
                              EffectiveConfigSnapshot snapshot,
                              EffectiveConfigEntry entry,
                              boolean credentialsEnabled,
                              Map<String, SecurityAgentCandidate> findings) {
        if (entry == null || !StringUtils.hasText(entry.getKeyPath())) {
            return;
        }
        String lowerKey = entry.getKeyPath().toLowerCase(Locale.ROOT);
        String normalizedValue = normalizeValue(entry.getEffectiveValue());
        int lineNumber = entry.getLineNumber() == null ? 1 : Math.max(1, entry.getLineNumber());

        if (isSecretKey(lowerKey) && isLiteralSecret(normalizedValue)) {
            String ruleKey = WEAK_VALUES.contains(normalizedValue.toLowerCase(Locale.ROOT))
                    || normalizedValue.length() < 8
                    ? "CONFIG_WEAK_LITERAL_SECRET"
                    : "CONFIG_PLAINTEXT_SECRET";
            addFinding(findings, candidate(
                    context, entry.getSourcePath(), lineNumber, entry.getKeyPath(), ruleKey,
                    "配置中存在明文敏感凭据",
                    "HIGH",
                    0.96D,
                    "配置项 " + entry.getKeyPath() + " 的最终制品内值为可直接读取的字面量敏感值。",
                    "改用环境变量、密钥管理服务或受控 Secret，并完成密钥轮换。",
                    evidence(snapshot, entry, lineNumber, "literal-secret",
                            WEAK_VALUES.contains(normalizedValue.toLowerCase(Locale.ROOT))
                                    || normalizedValue.length() < 8
                                    ? "WEAK_LITERAL_SECRET" : "PLAINTEXT_LITERAL_SECRET")));
        }

        if (isCorsOriginKey(lowerKey) && containsWildcard(normalizedValue)) {
            boolean severe = credentialsEnabled;
            String ruleKey = severe
                    ? "CONFIG_CORS_WILDCARD_WITH_CREDENTIALS"
                    : "CONFIG_CORS_WILDCARD_ORIGIN";
            addFinding(findings, candidate(
                    context, entry.getSourcePath(), lineNumber, entry.getKeyPath(), ruleKey,
                    severe ? "CORS 通配来源允许携带凭据" : "CORS 来源配置过宽",
                    severe ? "HIGH" : "MEDIUM",
                    severe ? 0.98D : 0.90D,
                    severe
                            ? "配置归并结果同时启用了通配来源和凭据传递，可能导致跨站读取敏感响应。"
                            : "配置归并结果允许任意来源访问，暴露范围超出最小权限原则。",
                    "使用明确的可信来源白名单，并避免对通配来源启用凭据。",
                    evidence(snapshot, entry, lineNumber, severe
                            ? "wildcard-origin-with-credentials" : "wildcard-origin",
                            severe ? "WILDCARD_WITH_CREDENTIALS" : "WILDCARD_ORIGIN")));
        }

        if (isTlsVerificationDisabled(lowerKey, normalizedValue)) {
            addFinding(findings, candidate(
                    context, entry.getSourcePath(), lineNumber, entry.getKeyPath(),
                    "CONFIG_TLS_VERIFICATION_DISABLED",
                    "TLS 证书或主机名校验被关闭",
                    "HIGH",
                    0.97D,
                    "配置归并结果关闭了 TLS 证书、主机名或对端身份校验。",
                    "启用证书链和主机名校验，并使用受信任的证书与协议版本。",
                    evidence(snapshot, entry, lineNumber, "tls-verification-disabled",
                            "TLS_VERIFICATION_DISABLED")));
        }

        if (isEndpointKey(lowerKey) && containsInsecureProtocol(normalizedValue)) {
            addFinding(findings, candidate(
                    context, entry.getSourcePath(), lineNumber, entry.getKeyPath(),
                    "CONFIG_INSECURE_PROTOCOL",
                    "外部连接使用不安全协议",
                    "MEDIUM",
                    0.88D,
                    "配置归并结果中的服务连接地址使用了明文或不安全传输协议。",
                    "改用 HTTPS、SFTP、SSH 或具备双向认证的安全传输协议。",
                    evidence(snapshot, entry, lineNumber, "insecure-protocol",
                            "INSECURE_PROTOCOL")));
        }

        SwaggerExposureSignal swaggerSignal = swaggerExposureSignal(lowerKey, normalizedValue);
        if (swaggerSignal != null) {
            boolean production = isProductionContext(snapshot, entry);
            addFinding(findings, candidate(
                    context, entry.getSourcePath(), lineNumber, entry.getKeyPath(),
                    "CONFIG_SWAGGER_DOCUMENTATION_EXPOSED",
                    production ? "生产环境 Swagger/OpenAPI 文档暴露" : "Swagger/OpenAPI 文档功能已启用",
                    production ? "HIGH" : "MEDIUM",
                    production ? 0.92D : 0.82D,
                    production
                            ? "配置归并结果显示生产 Profile 下启用了 Swagger/OpenAPI/Knife4j 文档或关闭了生产保护，"
                            + "可能泄露内部接口、参数模型和调试入口。"
                            : "配置归并结果显示 Swagger/OpenAPI/Knife4j 文档能力处于开启状态；若部署到生产环境，"
                            + "可能扩大接口暴露面。",
                    "生产环境关闭 Swagger/OpenAPI/Knife4j 文档入口；如确需保留，必须通过网关、认证和 IP 白名单限制访问。",
                    swaggerEvidence(snapshot, entry, lineNumber, swaggerSignal, production)));
        }
    }

    private boolean containsCredentialsEnabled(List<EffectiveConfigEntry> entries) {
        if (entries == null) {
            return false;
        }
        for (EffectiveConfigEntry entry : entries) {
            String compact = compactKey(entry.getKeyPath());
            String value = normalizeValue(entry.getEffectiveValue());
            if ((compact.contains("allowcredentials") || compact.contains("credentials"))
                    && "true".equalsIgnoreCase(value)) {
                return true;
            }
        }
        return false;
    }

    private boolean isSecretKey(String key) {
        String compact = compactKey(key);
        return compact.contains("password")
                || compact.contains("passwd")
                || compact.endsWith("pwd")
                || compact.contains("secret")
                || compact.contains("apikey")
                || compact.contains("accesskey")
                || compact.contains("privatekey")
                || compact.endsWith("token");
    }

    private boolean isLiteralSecret(String value) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        String lower = value.toLowerCase(Locale.ROOT);
        return !value.startsWith("${")
                && !value.startsWith("#{")
                && !"null".equals(lower)
                && !"none".equals(lower)
                && !"false".equals(lower)
                && !lower.contains("getenv")
                && !lower.startsWith("env(")
                && !lower.startsWith("vault:")
                && !lower.startsWith("secret:")
                && !lower.matches("[*xX]{4,}");
    }

    private boolean isCorsOriginKey(String key) {
        String compact = compactKey(key);
        return compact.contains("allowedorigin")
                || compact.contains("corsorigin")
                || compact.contains("alloworigin");
    }

    private boolean containsWildcard(String value) {
        return "*".equals(value)
                || value.startsWith("[*")
                || value.contains("\"*\"")
                || value.contains("'*'");
    }

    private boolean isTlsVerificationDisabled(String key, String value) {
        String compact = compactKey(key);
        boolean falseValue = "false".equalsIgnoreCase(value) || "disable".equalsIgnoreCase(value)
                || "disabled".equalsIgnoreCase(value) || "none".equalsIgnoreCase(value);
        boolean trueValue = "true".equalsIgnoreCase(value);
        return (falseValue && (compact.contains("verifyssl")
                || compact.contains("verifycertificate")
                || compact.contains("hostnameverification")
                || compact.contains("rejectunauthorized")
                || compact.contains("sslverify")))
                || (trueValue && (compact.contains("trustall")
                || compact.contains("allowinsecure")))
                || (compact.contains("sslmode") && falseValue);
    }

    private boolean isEndpointKey(String key) {
        String compact = compactKey(key);
        return compact.contains("url")
                || compact.contains("uri")
                || compact.contains("endpoint")
                || compact.contains("address")
                || compact.endsWith("host");
    }

    private boolean containsInsecureProtocol(String value) {
        String lower = value.toLowerCase(Locale.ROOT);
        if (lower.contains("localhost") || lower.contains("127.0.0.1")
                || lower.contains("example.com") || lower.contains("schemas.")) {
            return false;
        }
        return lower.startsWith("http://")
                || lower.startsWith("ftp://")
                || lower.startsWith("telnet://");
    }

    private SwaggerExposureSignal swaggerExposureSignal(String key, String value) {
        String compact = compactKey(key);
        if (!isTrueValue(value) && !isFalseValue(value)) {
            return null;
        }
        if (isTrueValue(value)
                && ((compact.contains("springdoc") && compact.contains("swaggerui") && compact.endsWith("enabled"))
                || (compact.contains("springdoc") && compact.contains("apidocs") && compact.endsWith("enabled"))
                || (compact.contains("springfox") && compact.contains("swagger") && compact.endsWith("enabled"))
                || (compact.contains("swagger") && compact.endsWith("enabled"))
                || (compact.contains("swagger2") && compact.endsWith("enabled"))
                || (compact.contains("knife4j") && (compact.endsWith("enable") || compact.endsWith("enabled"))))) {
            return new SwaggerExposureSignal("swagger-documentation-enabled", "SWAGGER_DOCS_ENABLED");
        }
        if (isFalseValue(value)
                && compact.contains("knife4j") && compact.endsWith("production")) {
            return new SwaggerExposureSignal("swagger-production-protection-disabled",
                    "SWAGGER_PRODUCTION_PROTECTION_DISABLED");
        }
        return null;
    }

    private boolean isProductionContext(EffectiveConfigSnapshot snapshot, EffectiveConfigEntry entry) {
        if (entry != null && isProductionProfile(entry.getProfile())) {
            return true;
        }
        if (snapshot != null && snapshot.getActiveProfiles() != null) {
            for (String profile : snapshot.getActiveProfiles()) {
                if (isProductionProfile(profile)) {
                    return true;
                }
            }
        }
        String sourcePath = entry != null ? entry.getSourcePath() : null;
        String lowerPath = sourcePath == null ? "" : sourcePath.toLowerCase(Locale.ROOT);
        return lowerPath.contains("application-prod.")
                || lowerPath.contains("application-production.")
                || lowerPath.contains("application-prd.");
    }

    private boolean isProductionProfile(String profile) {
        return StringUtils.hasText(profile)
                && PRODUCTION_PROFILES.contains(profile.trim().toLowerCase(Locale.ROOT));
    }

    private boolean isTrueValue(String value) {
        return "true".equalsIgnoreCase(value)
                || "1".equals(value)
                || "yes".equalsIgnoreCase(value)
                || "on".equalsIgnoreCase(value)
                || "enabled".equalsIgnoreCase(value);
    }

    private boolean isFalseValue(String value) {
        return "false".equalsIgnoreCase(value)
                || "0".equals(value)
                || "no".equalsIgnoreCase(value)
                || "off".equalsIgnoreCase(value)
                || "disabled".equalsIgnoreCase(value);
    }

    private Map<String, Object> swaggerEvidence(EffectiveConfigSnapshot snapshot,
                                                EffectiveConfigEntry entry,
                                                int lineNumber,
                                                SwaggerExposureSignal signal,
                                                boolean production) {
        Map<String, Object> evidence = evidence(snapshot, entry, lineNumber,
                signal.signal, signal.effectiveValueSignal);
        evidence.put("productionContext", production);
        evidence.put("documentationFamily", swaggerFamily(entry.getKeyPath()));
        return evidence;
    }

    private String swaggerFamily(String key) {
        String compact = compactKey(key);
        if (compact.contains("knife4j")) {
            return "knife4j";
        }
        if (compact.contains("springdoc")) {
            return "springdoc-openapi";
        }
        if (compact.contains("springfox")) {
            return "springfox";
        }
        if (compact.contains("swagger")) {
            return "swagger";
        }
        return "openapi";
    }

    private SecurityAgentCandidate candidate(SecurityAgentAnalysisContext context,
                                             String filePath,
                                             int lineNumber,
                                             String anchor,
                                             String ruleKey,
                                             String title,
                                             String severity,
                                             double confidence,
                                             String description,
                                             String recommendation,
                                             Map<String, Object> evidence) {
        return SecurityAgentCandidateSupport.candidate(
                context, module(), ruleKey, filePath, lineNumber, anchor, title, severity,
                confidence, description, recommendation, evidence);
    }

    private void addFinding(Map<String, SecurityAgentCandidate> findings, SecurityAgentCandidate candidate) {
        if (!findings.containsKey(candidate.getFingerprint())) {
            findings.put(candidate.getFingerprint(), candidate);
        }
    }

    private Map<String, Object> evidence(EffectiveConfigSnapshot snapshot,
                                         EffectiveConfigEntry entry,
                                         int lineNumber,
                                         String signal,
                                         String effectiveValueSignal) {
        Map<String, Object> evidence = new LinkedHashMap<String, Object>();
        evidence.put("configKey", entry.getKeyPath());
        evidence.put("line", lineNumber);
        evidence.put("signal", signal);
        evidence.put("value", "[REDACTED]");
        evidence.put("effectiveValueSignal", effectiveValueSignal);
        evidence.put("evidenceLevel", snapshot.getActiveProfiles().isEmpty()
                ? SecurityAgentEvidenceLevel.E1.value()
                : SecurityAgentEvidenceLevel.E2.value());
        evidence.put("resolverVersion", snapshot.getResolverVersion());
        evidence.put("sourceType", entry.getSourceType());
        evidence.put("profile", entry.getProfile());
        evidence.put("profileMatched", entry.getProfileMatched());
        evidence.put("activeProfiles", snapshot.getActiveProfiles());
        evidence.put("effectiveValueClass", entry.getEffectiveValueClass());
        evidence.put("effectiveValueDigest", entry.getEffectiveValueDigest());
        evidence.put("provenance", provenanceEvidence(entry.getProvenance()));
        evidence.put("unresolvedReferences", entry.getUnresolvedReferences());
        List<String> limitations = new ArrayList<String>(snapshot.getLimitations());
        if (entry.getUnresolvedReferences() != null && !entry.getUnresolvedReferences().isEmpty()) {
            limitations.add("最终值仍包含未解析引用，不能据此宣称运行时配置已确认");
        }
        if (StringUtils.hasText(entry.getProfile()) && !Boolean.TRUE.equals(entry.getProfileMatched())) {
            limitations.add("Profile " + entry.getProfile() + " 未在制品内被明确激活");
        }
        evidence.put("limitations", limitations);
        return evidence;
    }

    private List<Map<String, Object>> provenanceEvidence(List<ConfigProvenanceStep> provenance) {
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        if (provenance == null) {
            return result;
        }
        for (ConfigProvenanceStep step : provenance) {
            Map<String, Object> item = new LinkedHashMap<String, Object>();
            item.put("sourcePath", step.getSourcePath());
            item.put("sourceType", step.getSourceType());
            item.put("profile", step.getProfile());
            item.put("lineNumber", step.getLineNumber());
            item.put("valueDigest", step.getValueDigest());
            item.put("winning", step.getWinning());
            item.put("overridden", step.getOverridden());
            result.add(item);
        }
        return result;
    }

    private String normalizeValue(String value) {
        String normalized = value == null ? "" : value.trim();
        int comment = normalized.indexOf(" #");
        if (comment > 0) {
            normalized = normalized.substring(0, comment).trim();
        }
        while (normalized.endsWith(",") || normalized.endsWith(";")) {
            normalized = normalized.substring(0, normalized.length() - 1).trim();
        }
        return stripQuotes(normalized);
    }

    private String stripQuotes(String value) {
        if (value == null || value.length() < 2) {
            return value;
        }
        char first = value.charAt(0);
        char last = value.charAt(value.length() - 1);
        if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
            return value.substring(1, value.length() - 1).trim();
        }
        return value;
    }

    private String compactKey(String key) {
        return key == null ? "" : key.toLowerCase(Locale.ROOT)
                .replace("-", "")
                .replace("_", "")
                .replace(".", "")
                .replace("[", "")
                .replace("]", "")
                .replace("@", "");
    }

    private static final class SwaggerExposureSignal {
        private final String signal;
        private final String effectiveValueSignal;

        private SwaggerExposureSignal(String signal, String effectiveValueSignal) {
            this.signal = signal;
            this.effectiveValueSignal = effectiveValueSignal;
        }
    }
}
