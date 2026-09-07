package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.audit.detector.SecurityIssueDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoAuthMiddlewareBypassDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoCommandInjectionDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoHardcodedCredentialDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoInsecureTlsDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoJwtAuthMisuseDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoPathTraversalDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoSqlInjectionDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoSsrfDetector;
import com.codeaudit.code_audit_backend.audit.detector.GoWeakCryptoRandomDetector;
import com.codeaudit.code_audit_backend.audit.detector.JavaDangerousApiDetector;
import com.codeaudit.code_audit_backend.audit.detector.MyBatisSqlInjectionDetector;
import com.codeaudit.code_audit_backend.audit.detector.PhpTaintPatternDetector;
import com.codeaudit.code_audit_backend.audit.detector.SqlInjectionDetector;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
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
    private static final List<String> SUPPORTED_LANGUAGES = Arrays.asList("java", "javascript", "typescript", "python", "xml", "go", "php");

    // 支持的漏洞类型
    private static final Map<String, String> VULNERABILITY_TYPES = new HashMap<>();

    static {
        VULNERABILITY_TYPES.put("SQL_INJECTION", "SQL注入漏洞");
        VULNERABILITY_TYPES.put("XSS", "跨站脚本漏洞");
        VULNERABILITY_TYPES.put("HARDCODED_CREDENTIALS", "硬编码凭证");
        VULNERABILITY_TYPES.put("INSECURE_AUTHENTICATION", "不安全的认证机制");
        VULNERABILITY_TYPES.put("INSECURE_ENCRYPTION", "不安全的加密实现");
        VULNERABILITY_TYPES.put("NULL_POINTER", "空指针引用");
        VULNERABILITY_TYPES.put("BUFFER_OVERFLOW", "缓冲区溢出");
        VULNERABILITY_TYPES.put("UNVALIDATED_INPUT", "未验证的输入");
        VULNERABILITY_TYPES.put("ARBITRARY_FILE_UPLOAD", "任意文件上传漏洞");
        VULNERABILITY_TYPES.put("ARBITRARY_FILE_WRITE", "任意文件写入漏洞");
        VULNERABILITY_TYPES.put("COMMAND_INJECTION", "命令注入漏洞");
        VULNERABILITY_TYPES.put("PATH_TRAVERSAL", "路径遍历漏洞");
        VULNERABILITY_TYPES.put("UNSAFE_DESERIALIZATION", "不安全反序列化漏洞");
        VULNERABILITY_TYPES.put("SSRF", "服务端请求伪造漏洞");
        VULNERABILITY_TYPES.put("OPEN_REDIRECT", "开放重定向漏洞");
        VULNERABILITY_TYPES.put("UNSAFE_USAGE", "unsafe内存安全风险");
        VULNERABILITY_TYPES.put("RACE_CONDITION", "竞态条件漏洞");
        VULNERABILITY_TYPES.put("RESOURCE_LEAK", "资源泄漏漏洞");
        VULNERABILITY_TYPES.put("INSECURE_TLS_CONFIG", "不安全TLS配置");
        VULNERABILITY_TYPES.put("WEAK_RANDOMNESS", "弱随机数");
        VULNERABILITY_TYPES.put("JWT_AUTH_BYPASS", "JWT鉴权绕过风险");
        VULNERABILITY_TYPES.put("AUTH_BYPASS", "鉴权绕过风险");
    }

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
                new JavaDangerousApiDetector(),
                new GoSqlInjectionDetector(),
                new GoCommandInjectionDetector(),
                new GoPathTraversalDetector(),
                new GoSsrfDetector(),
                new GoInsecureTlsDetector(),
                new GoHardcodedCredentialDetector(),
                new GoWeakCryptoRandomDetector(),
                new GoJwtAuthMisuseDetector(),
                new GoAuthMiddlewareBypassDetector(),
                new PhpTaintPatternDetector()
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
        if (!supportsArtifactSecurityRules(language, filePath)) {
            return Collections.emptyList();
        }
        return auditSqlInjectionOnly(code, language, filePath);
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
        return VULNERABILITY_TYPES;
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
