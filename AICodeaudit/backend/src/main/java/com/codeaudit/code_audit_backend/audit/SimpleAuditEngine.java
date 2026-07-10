package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.audit.detector.SecurityIssueDetector;
import com.codeaudit.code_audit_backend.audit.detector.MyBatisSqlInjectionDetector;
import com.codeaudit.code_audit_backend.audit.detector.SqlInjectionDetector;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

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

    // 支持的语言
    private static final List<String> SUPPORTED_LANGUAGES = Arrays.asList("java", "javascript", "typescript", "python", "xml");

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
    }

    public SimpleAuditEngine() {
        this(Arrays.<SecurityIssueDetector>asList(
                new SqlInjectionDetector(),
                new MyBatisSqlInjectionDetector()
        ));
    }

    SimpleAuditEngine(List<SecurityIssueDetector> detectors) {
        this.detectors = detectors == null ? Collections.<SecurityIssueDetector>emptyList() : detectors;
    }

    @Override
    public List<VulnerabilityDTO> auditCode(String code, String language) {
        return auditCodeInternal(code, language, null);
    }

    public List<VulnerabilityDTO> auditCode(String code, String language, String filePath) {
        return auditCodeInternal(code, language, filePath);
    }

    /** 仅运行 SQL 注入检测器，供制品附加扫描使用（跳过 XSS/凭证等逐行规则）。 */
    public List<VulnerabilityDTO> auditSqlInjectionOnly(String code, String language, String filePath) {
        if (code == null || code.trim().isEmpty()) {
            return Collections.emptyList();
        }
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<>();
        for (SecurityIssueDetector detector : detectors) {
            vulnerabilities.addAll(detector.detect(code, language, filePath));
        }
        return vulnerabilities;
    }

    private List<VulnerabilityDTO> auditCodeInternal(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<>();
        for (SecurityIssueDetector detector : detectors) {
            vulnerabilities.addAll(detector.detect(code, language, filePath));
        }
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
