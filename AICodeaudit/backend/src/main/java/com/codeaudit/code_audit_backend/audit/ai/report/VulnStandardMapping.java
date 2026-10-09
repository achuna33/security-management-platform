package com.codeaudit.code_audit_backend.audit.ai.report;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 漏洞类型 → CWE / OWASP Top 10 (2021) 标准映射（批次报告合规标注）。
 * 词表对齐前端 vulnerabilityTypeDisplay.ts 的引擎码与历史中文别名；
 * 未收录类型返回 null（报告不标注，不猜测）。OWASP 仅在映射明确时给出。
 */
public final class VulnStandardMapping {

    private VulnStandardMapping() {
    }

    private static final Map<String, String[]> MAPPING = buildMapping();

    /** [CWE, OWASP Top 10 2021]；未收录返回 null。 */
    public static String[] of(String type) {
        if (type == null || type.trim().isEmpty()) {
            return null;
        }
        String key = type.trim().toUpperCase(Locale.ROOT);
        String[] hit = MAPPING.get(key);
        if (hit == null) {
            // 中文别名键不经 uppercase 改写，二次原样查
            hit = MAPPING.get(type.trim());
        }
        return hit;
    }

    /** 行内展示文本：`CWE-89 · A03:2021-Injection`；无映射返回 null。 */
    public static String label(String type) {
        String[] hit = of(type);
        if (hit == null) {
            return null;
        }
        if (hit[1] == null) {
            return hit[0];
        }
        return hit[0] + " · " + hit[1];
    }

    private static Map<String, String[]> buildMapping() {
        Map<String, String[]> m = new LinkedHashMap<String, String[]>();
        // ---- 注入家族（A03:2021-Injection）----
        put(m, "SQL_INJECTION", "CWE-89", "A03:2021-Injection");
        put(m, "SQL注入", "CWE-89", "A03:2021-Injection");
        put(m, "COMMAND_INJECTION", "CWE-78", "A03:2021-Injection");
        put(m, "命令注入", "CWE-78", "A03:2021-Injection");
        put(m, "LDAP_INJECTION", "CWE-90", "A03:2021-Injection");
        put(m, "NOSQL_INJECTION", "CWE-943", "A03:2021-Injection");
        put(m, "XPATH_INJECTION", "CWE-643", "A03:2021-Injection");
        put(m, "JNDI_INJECTION", "CWE-74", "A03:2021-Injection");
        put(m, "CRLF_INJECTION", "CWE-93", "A03:2021-Injection");
        put(m, "EXPRESSION_INJECTION", "CWE-917", "A03:2021-Injection");
        put(m, "表达式注入", "CWE-917", "A03:2021-Injection");
        put(m, "TEMPLATE_INJECTION", "CWE-1336", "A03:2021-Injection");
        put(m, "PROTOTYPE_POLLUTION", "CWE-1321", "A03:2021-Injection");
        put(m, "RCE", "CWE-78", "A03:2021-Injection");
        put(m, "OS_COMMAND_EXECUTION", "CWE-78", "A03:2021-Injection");
        put(m, "CODE_EXECUTION", "CWE-94", "A03:2021-Injection");
        put(m, "命令执行", "CWE-78", "A03:2021-Injection");
        put(m, "命令执行漏洞", "CWE-78", "A03:2021-Injection");
        put(m, "FILE_INCLUSION", "CWE-98", "A03:2021-Injection");
        put(m, "XSS", "CWE-79", "A03:2021-Injection");
        put(m, "跨站脚本", "CWE-79", "A03:2021-Injection");
        put(m, "跨站脚本攻击", "CWE-79", "A03:2021-Injection");
        put(m, "injection", "CWE-74", "A03:2021-Injection");
        put(m, "注入漏洞", "CWE-74", "A03:2021-Injection");
        put(m, "注入攻击", "CWE-74", "A03:2021-Injection");
        // ---- 访问控制 / 文件路径（A01:2021-Broken Access Control）----
        put(m, "PATH_TRAVERSAL", "CWE-22", "A01:2021-Broken Access Control");
        put(m, "PATH_TRAVERSAL_READ", "CWE-22", "A01:2021-Broken Access Control");
        put(m, "PATH_TRAVERSAL_WRITE", "CWE-73", "A01:2021-Broken Access Control");
        put(m, "ARBITRARY_FILE_WRITE", "CWE-73", "A01:2021-Broken Access Control");
        put(m, "FILE_READ", "CWE-22", "A01:2021-Broken Access Control");
        put(m, "ARBITRARY_FILE_READ", "CWE-22", "A01:2021-Broken Access Control");
        put(m, "任意文件写入", "CWE-73", "A01:2021-Broken Access Control");
        put(m, "任意文件写入漏洞", "CWE-73", "A01:2021-Broken Access Control");
        put(m, "文件写入", "CWE-73", "A01:2021-Broken Access Control");
        put(m, "任意文件读取", "CWE-22", "A01:2021-Broken Access Control");
        put(m, "文件读取", "CWE-22", "A01:2021-Broken Access Control");
        put(m, "OPEN_REDIRECT", "CWE-601", "A01:2021-Broken Access Control");
        put(m, "ACCESS_CONTROL", "CWE-862", "A01:2021-Broken Access Control");
        put(m, "IDOR", "CWE-639", "A01:2021-Broken Access Control");
        put(m, "CSRF", "CWE-352", "A01:2021-Broken Access Control");
        put(m, "跨站请求伪造", "CWE-352", "A01:2021-Broken Access Control");
        // ---- 加密失败（A02:2021-Cryptographic Failures）----
        put(m, "INSECURE_ENCRYPTION", "CWE-327", "A02:2021-Cryptographic Failures");
        put(m, "WEAK_CRYPTO", "CWE-327", "A02:2021-Cryptographic Failures");
        put(m, "INSECURE_TLS_CONFIG", "CWE-326", "A02:2021-Cryptographic Failures");
        put(m, "WEAK_RANDOMNESS", "CWE-330", "A02:2021-Cryptographic Failures");
        put(m, "SENSITIVE_DATA_EXPOSURE", "CWE-200", "A02:2021-Cryptographic Failures");
        // ---- 设计（A04:2021-Insecure Design）----
        put(m, "FILE_UPLOAD", "CWE-434", "A04:2021-Insecure Design");
        put(m, "ARBITRARY_FILE_UPLOAD", "CWE-434", "A04:2021-Insecure Design");
        put(m, "任意文件上传漏洞", "CWE-434", "A04:2021-Insecure Design");
        put(m, "任意文件上传", "CWE-434", "A04:2021-Insecure Design");
        put(m, "file_upload", "CWE-434", "A04:2021-Insecure Design");
        // ---- 配置错误（A05:2021-Security Misconfiguration）----
        put(m, "XXE", "CWE-611", "A05:2021-Security Misconfiguration");
        put(m, "XXE漏洞", "CWE-611", "A05:2021-Security Misconfiguration");
        put(m, "XML外部实体", "CWE-611", "A05:2021-Security Misconfiguration");
        put(m, "外部实体攻击-XXE漏洞", "CWE-611", "A05:2021-Security Misconfiguration");
        put(m, "DEBUG_ENABLED", "CWE-489", "A05:2021-Security Misconfiguration");
        // ---- 认证失败（A07:2021-Identification and Authentication Failures）----
        put(m, "INSECURE_AUTHENTICATION", "CWE-287", "A07:2021-Identification and Authentication Failures");
        put(m, "AUTH_BYPASS", "CWE-287", "A07:2021-Identification and Authentication Failures");
        put(m, "auth", "CWE-287", "A07:2021-Identification and Authentication Failures");
        put(m, "JWT_AUTH_BYPASS", "CWE-347", "A07:2021-Identification and Authentication Failures");
        put(m, "SESSION_FIXATION", "CWE-384", "A07:2021-Identification and Authentication Failures");
        put(m, "WEAK_PASSWORD", "CWE-521", "A07:2021-Identification and Authentication Failures");
        // ---- 易受攻击与过时组件（A06）----
        // （SCA 类型不在此表——批次报告明细已排除 SCA）
        // ---- 数据完整性（A08:2021-Software and Data Integrity Failures）----
        put(m, "DESERIALIZATION", "CWE-502", "A08:2021-Software and Data Integrity Failures");
        put(m, "INSECURE_DESERIALIZATION", "CWE-502", "A08:2021-Software and Data Integrity Failures");
        put(m, "UNSAFE_DESERIALIZATION", "CWE-502", "A08:2021-Software and Data Integrity Failures");
        put(m, "反序列化", "CWE-502", "A08:2021-Software and Data Integrity Failures");
        put(m, "不安全的反序列化", "CWE-502", "A08:2021-Software and Data Integrity Failures");
        // ---- 日志（A09:2021-Security Logging and Monitoring Failures）----
        put(m, "LOG_INJECTION", "CWE-117", "A09:2021-Security Logging and Monitoring Failures");
        // ---- SSRF（A10:2021-SSRF）----
        put(m, "SSRF", "CWE-918", "A10:2021-SSRF");
        put(m, "ssrf", "CWE-918", "A10:2021-SSRF");
        put(m, "服务器请求伪造", "CWE-918", "A10:2021-SSRF");
        // ---- 敏感信息（CWE-798 硬编码 → A07 身份认证失败家族）----
        put(m, "HARDCODED_CREDENTIALS", "CWE-798", "A07:2021-Identification and Authentication Failures");
        put(m, "HARDCODED_SECRET", "CWE-798", "A07:2021-Identification and Authentication Failures");
        put(m, "INFORMATION_LEAK", "CWE-200", null);
        // ---- 内存安全 / 并发 / 质量（无直接 OWASP Top 10 对应，仅标 CWE）----
        put(m, "UNSAFE_USAGE", "CWE-119", null);
        put(m, "BUFFER_OVERFLOW", "CWE-120", null);
        put(m, "RACE_CONDITION", "CWE-362", null);
        put(m, "RESOURCE_LEAK", "CWE-404", null);
        put(m, "NULL_POINTER", "CWE-476", null);
        put(m, "UNVALIDATED_INPUT", "CWE-20", null);
        put(m, "REFLECTION_INJECTION", "CWE-470", null);
        put(m, "DYNAMIC_CLASSLOAD", "CWE-470", null);
        return m;
    }

    /** 键统一 uppercase 存放（中文键 uppercase 原样，兼容二次原样查）。 */
    private static void put(Map<String, String[]> m, String type, String cwe, String owasp) {
        m.put(type.toUpperCase(Locale.ROOT), new String[]{cwe, owasp});
    }
}
