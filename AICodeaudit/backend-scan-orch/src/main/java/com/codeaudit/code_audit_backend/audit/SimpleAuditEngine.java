package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.audit.detector.SecurityIssueDetector;
import com.codeaudit.code_audit_backend.audit.detector.AuthzConsistencyDetector;
import com.codeaudit.code_audit_backend.audit.detector.ConfigHardcodedCredentialDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoAuthMiddlewareBypassDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoCommandInjectionDetector;
import com.codeaudit.code_audit_backend.audit.detector.MyBatisPlusQueryWrapperDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoHardcodedCredentialDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoInsecureTlsDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoJwtAuthMisuseDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoPathTraversalDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoSqlInjectionDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoSsrfDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoWeakCryptoRandomDetector;
import com.codeaudit.code_audit_backend.audit.detector.JavaDangerousApiDetector;
import com.codeaudit.code_audit_backend.audit.detector.JavaWebAccessControlDetector;
import com.codeaudit.code_audit_backend.audit.detector.MyBatisSqlInjectionDetector;
import com.codeaudit.code_audit_backend.audit.detector.JavaXssOutputSinkDetector;
import com.codeaudit.code_audit_backend.audit.detector.PhpTaintPatternDetector;
import com.codeaudit.code_audit_backend.audit.detector.SqlInjectionDetector;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.codeaudit.code_audit_backend.util.VulnerabilityTypeCatalog;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.time.LocalDateTime;

@Slf4j
@Component
public class SimpleAuditEngine implements AuditEngine {

    private final List<SecurityIssueDetector> detectors;
    private final SastRuleService sastRuleService;

    // 支持的语言
    private static final List<String> SUPPORTED_LANGUAGES = Arrays.asList(
            "java", "javascript", "typescript", "python", "xml", "go", "php", "properties", "yaml");



    public SimpleAuditEngine() {
        this(defaultDetectors(), null);
    }

    @Autowired
    public SimpleAuditEngine(SastRuleService sastRuleService) {
        this(defaultDetectors(), sastRuleService);
    }

    private static List<SecurityIssueDetector> defaultDetectors() {
        return Arrays.<SecurityIssueDetector>asList(
                new SqlInjectionDetector(),
                new MyBatisSqlInjectionDetector(),
                new MyBatisPlusQueryWrapperDetector(),
                new JavaDangerousApiDetector(),
                new JavaWebAccessControlDetector(),
                // TODO-212/PR-D（TODO-216）：同控制器鉴权一致性（默认关——AuthzConsistencyDetectorSwitch）
                new AuthzConsistencyDetector(),
                new ConfigHardcodedCredentialDetector(),
                new GoSqlInjectionDetector(),
                new GoCommandInjectionDetector(),
                new GoPathTraversalDetector(),
                new GoSsrfDetector(),
                new GoInsecureTlsDetector(),
                new GoHardcodedCredentialDetector(),
                new GoWeakCryptoRandomDetector(),
                new GoJwtAuthMisuseDetector(),
                new GoAuthMiddlewareBypassDetector(),
                new PhpTaintPatternDetector(),
                new JavaXssOutputSinkDetector()
        );
    }

    SimpleAuditEngine(List<SecurityIssueDetector> detectors) {
        this(detectors, null);
    }

    SimpleAuditEngine(List<SecurityIssueDetector> detectors, SastRuleService sastRuleService) {
        this.detectors = detectors == null ? Collections.<SecurityIssueDetector>emptyList() : detectors;
        this.sastRuleService = sastRuleService;
    }

    @Override
    public List<VulnerabilityDTO> auditCode(String code, String language) {
        return auditCodeInternal(code, language, null);
    }

    public List<VulnerabilityDTO> auditCode(String code, String language, String filePath) {
        return auditCodeInternal(code, language, filePath);
    }

    /** 运行制品附加安全检测器，供制品扫描使用（跳过 XSS/凭证等逐行规则）。 */
    public List<VulnerabilityDTO> auditArtifactSecurityRules(String code, String language, String filePath) {
        return auditArtifactSecurityRules(code, language, filePath, java.util.Collections.<String>emptySet());
    }

    /**
     * L4 深化（2026-11 链横评）：带跨文件污点摘要的制品检测——externallyTaintedMethods
     * 为第一遍条目流聚合的"污点实参调用名"，透传给支持摘要的检测器
     * （JavaDangerousApiDetector：分文件 Service 实现的同名方法形参获得污点）。
     */
    public List<VulnerabilityDTO> auditArtifactSecurityRules(String code, String language, String filePath,
                                                             java.util.Set<String> externallyTaintedMethods) {
        if (!supportsArtifactSecurityRules(language, filePath)) {
            return Collections.emptyList();
        }
        if (code == null || code.trim().isEmpty()) {
            return Collections.emptyList();
        }
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<>();
        for (SecurityIssueDetector detector : detectors) {
            vulnerabilities.addAll(detector.detect(code, language, filePath, externallyTaintedMethods));
        }
        return applyLanguageRuleStatus(vulnerabilities, language);
    }

    /** 摘要收集透传（第一遍条目流聚合用）。 */
    public java.util.Set<String> collectTaintedMethodNames(String code, String language, String filePath) {
        if (!supportsArtifactSecurityRules(language, filePath) || code == null || code.trim().isEmpty()) {
            return java.util.Collections.emptySet();
        }
        java.util.Set<String> merged = new java.util.HashSet<String>();
        for (SecurityIssueDetector detector : detectors) {
            merged.addAll(detector.collectTaintedMethodNames(code, language, filePath));
        }
        return merged;
    }

    /**
     * Language-level capability used by the artifact scanner before decoding or
     * decompiling an entry. Individual detectors retain their own finer-grained
     * rule checks.
     */
    public boolean supportsArtifactSecurityRules(String language, String filePath) {
        if (detectors.isEmpty()) {
            return false;
        }
        String normalized = language == null ? "" : language.trim().toLowerCase(Locale.ROOT);
        if ("js".equals(normalized) || "jsx".equals(normalized) || "node".equals(normalized)) {
            normalized = "javascript";
        } else if ("ts".equals(normalized) || "tsx".equals(normalized)) {
            normalized = "typescript";
        } else if ("py".equals(normalized)) {
            normalized = "python";
        } else if ("jsp".equals(normalized)) {
            // TODO-178：JSP 脚本段按 Java 语义路由行级检测器
            normalized = "java";
        }
        return SUPPORTED_LANGUAGES.contains(normalized);
    }

    /** 仅运行 SecurityIssueDetector 集合，保留旧方法名以兼容既有调用。 */
    public List<VulnerabilityDTO> auditSqlInjectionOnly(String code, String language, String filePath) {
        if (code == null || code.trim().isEmpty()) {
            return Collections.emptyList();
        }
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<>();
        for (SecurityIssueDetector detector : detectors) {
            vulnerabilities.addAll(detector.detect(code, language, filePath));
        }
        return applyLanguageRuleStatus(vulnerabilities, language);
    }

    private List<VulnerabilityDTO> auditCodeInternal(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<>();
        for (SecurityIssueDetector detector : detectors) {
            vulnerabilities.addAll(detector.detect(code, language, filePath));
        }
        vulnerabilities = applyLanguageRuleStatus(vulnerabilities, language);
        String[] lines = code.split("\\n");

        for (int lineNumber = 0; lineNumber < lines.length; lineNumber++) {
            String line = lines[lineNumber];
            int column = 0;

            // 检测XSS
            if (detectXss(line)) {
                vulnerabilities.add(createVulnerabilityDTO(
                        "XSS",
                        "high",
                        "可能的跨站脚本漏洞",
                        "对用户输入进行适当的转义和验证",
                        lineNumber + 1,
                        column
                ));
            }

            // 检测硬编码凭证
            if (detectHardcodedCredentials(line)) {
                vulnerabilities.add(createVulnerabilityDTO(
                        "HARDCODED_CREDENTIALS",
                        "high",
                        "硬编码凭证",
                        "将凭证存储在配置文件或环境变量中",
                        lineNumber + 1,
                        column
                ));
            }

            // 检测不安全的认证
            if (detectInsecureAuthentication(line)) {
                vulnerabilities.add(createVulnerabilityDTO(
                        "INSECURE_AUTHENTICATION",
                        "medium",
                        "不安全的认证机制",
                        "使用安全的认证协议和加密算法",
                        lineNumber + 1,
                        column
                ));
            }

            // 检测不安全的加密
            if (detectInsecureEncryption(line)) {
                vulnerabilities.add(createVulnerabilityDTO(
                        "INSECURE_ENCRYPTION",
                        "high",
                        "不安全的加密实现",
                        "使用强加密算法（如AES-256）和安全的密钥管理",
                        lineNumber + 1,
                        column
                ));
            }
        }

        return vulnerabilities;
    }

    private List<VulnerabilityDTO> applyLanguageRuleStatus(List<VulnerabilityDTO> vulnerabilities, String language) {
        if (vulnerabilities == null || vulnerabilities.isEmpty()
                || sastRuleService == null || !isGoLanguage(language)) {
            return vulnerabilities;
        }
        try {
            List<SastRule> goRules = sastRuleService.getRulesByLanguage("go");
            if (goRules == null || goRules.isEmpty()) {
                return vulnerabilities;
            }
            Map<String, Boolean> statusByPattern = new HashMap<String, Boolean>();
            for (SastRule rule : goRules) {
                if (rule == null || !StringUtils.hasText(rule.getPattern())) {
                    continue;
                }
                statusByPattern.put(rule.getPattern().trim(), rule.isEnabled());
            }
            if (statusByPattern.isEmpty()) {
                return vulnerabilities;
            }
            List<VulnerabilityDTO> filtered = new ArrayList<VulnerabilityDTO>();
            for (VulnerabilityDTO vulnerability : vulnerabilities) {
                String slink = vulnerability != null ? vulnerability.getSlink() : null;
                Boolean enabled = StringUtils.hasText(slink) ? statusByPattern.get(slink.trim()) : null;
                if (enabled == null || enabled.booleanValue()) {
                    filtered.add(vulnerability);
                }
            }
            return filtered;
        } catch (Exception e) {
            log.warn("Failed to apply Go SAST rule status, fallback to detector output: {}", e.getMessage());
            return vulnerabilities;
        }
    }

    private boolean isGoLanguage(String language) {
        if (!StringUtils.hasText(language)) {
            return false;
        }
        String normalized = language.trim().toLowerCase(Locale.ROOT);
        return "go".equals(normalized) || "golang".equals(normalized);
    }

    @Override
    public List<VulnerabilityDTO> auditFile(String filePath, String language) {
        try {
            byte[] bytes = Files.readAllBytes(Paths.get(filePath));
            String code = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
            return auditCodeInternal(code, language, filePath);
        } catch (IOException e) {
            log.error("Failed to read file: {}", filePath, e);
            return Collections.emptyList();
        }
    }

    @Override
    public List<String> getSupportedLanguages() {
        return SUPPORTED_LANGUAGES;
    }

    @Override
    public Map<String, String> getSupportedVulnerabilityTypes() {
        return VulnerabilityTypeCatalog.displayNames();
    }

    // 检测XSS
    private boolean detectXss(String line) {
        line = line.toLowerCase();
        return (line.contains("document.write") || line.contains("innerhtml") || 
                line.contains("outerhtml") || line.contains("eval")) && 
               (line.contains("request.") || line.contains("req.") || 
                line.contains("$_get") || line.contains("$_post") || 
                line.contains("params[") || line.contains("input"));
    }

    // 检测硬编码凭证
    private boolean detectHardcodedCredentials(String line) {
        line = line.toLowerCase();
        Pattern passwordPattern = Pattern.compile(
                "(password|pwd|secret|key|token|api_key|access_key).*['\"].*['\"]",
                Pattern.CASE_INSENSITIVE
        );
        Matcher matcher = passwordPattern.matcher(line);
        return matcher.find() || 
               line.contains("= \"admin\"") || line.contains("= 'admin'") ||
               line.contains(": \"admin\"") || line.contains(": 'admin'");
    }

    // 检测不安全的认证
    private boolean detectInsecureAuthentication(String line) {
        line = line.toLowerCase();
        return line.contains("md5(") || line.contains("sha1(") ||
               line.contains("authenticate(") && line.contains("password") ||
               line.contains("login") && line.contains("password") && !line.contains("hash");
    }

    // 检测不安全的加密
    private boolean detectInsecureEncryption(String line) {
        line = line.toLowerCase();
        return line.contains("des") && !line.contains("3des") ||
               line.contains("rc4") || line.contains("ecb") ||
               line.contains("md5") || line.contains("sha1");
    }

    // 创建漏洞DTO
    private VulnerabilityDTO createVulnerabilityDTO(String type, String severity, String description, String recommendation, int line, int column) {
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setType(type);
        vulnerability.setSeverity(severity);
        vulnerability.setDescription(description);
        vulnerability.setRecommendation(recommendation);
        vulnerability.setStatus("open");
        vulnerability.setDetectedTime(LocalDateTime.now());
        return vulnerability;
    }
}
