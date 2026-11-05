package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 配置文件（.properties / .yml / .yaml）硬编码凭证与敏感开关检测器。
 *
 * <p>背景：内置 SAST 主路径基于调用图，资源目录下的配置文件（如
 * {@code src/main/resources/application.properties}）从不进入扫描面，
 * 数据库口令硬编码在配置文件里时完全漏报。本检测器在制品附加检测器
 * （LIGHTWEIGHT_TEXT）阶段按行做文本匹配补上该盲区。</p>
 *
 * <p>误报控制：
 * <ul>
 *   <li>键名限定在凭证类词汇，且排除 encoder/policy/pattern/length 等
 *       描述密码策略而非密码本值的键；</li>
 *   <li>值排除占位符（${...}、ENC(...)、example/changeme 等演示值）、
 *       布尔/纯数字/过短值；</li>
 *   <li>同一文件同一行按 指纹 去重。</li>
 * </ul>
 */
public class ConfigHardcodedCredentialDetector implements SecurityIssueDetector {

    private static final String TYPE = "HARDCODED_CREDENTIALS";
    private static final String SEVERITY = "high";
    private static final String RECOMMENDATION =
            "不要在配置文件中硬编码口令/密钥；改用环境变量、外部密钥管理或部署时注入，并轮换已提交的凭证。";

    private static final Pattern PROPERTIES_ASSIGNMENT = Pattern.compile(
            "^\\s*([A-Za-z0-9_.\\-]+)\\s*=\\s*(\\S.*)$"
    );
    private static final Pattern YAML_ASSIGNMENT = Pattern.compile(
            "^\\s*-?\\s*([A-Za-z0-9_.\\-]+)\\s*:\\s*(\\S.*)$"
    );
    /** 键名中的凭证词汇（子串匹配，大小写不敏感）。 */
    private static final Pattern CREDENTIAL_KEY = Pattern.compile(
            "(?i)(?:password|passwd|pwd|secret|token|api[-_.]?key|access[-_.]?key|"
                    + "access[-_.]?secret|private[-_.]?key|credential|client[-_.]?secret|"
                    + "signing[-_.]?key|encryption[-_.]?key|auth[-_.]?key|master[-_.]?key)"
    );
    /** 密码策略/元信息键：包含这些词的键描述的是规则而非凭证本值。 */
    private static final Pattern NON_SECRET_KEY = Pattern.compile(
            "(?i)(?:encoder|policy|pattern|length|regex|strength|complexity|field|column|"
                    + "param|hint|label|message|prompt|type|algorithm|size|min|max|"
                    + "check|valid|requir|expir|salt|iteration|format|driver|url|"
                    + "enabled|disable|verify|confirm|reset|question|answer)"
    );
    /** 值为环境占位符/加密引用形态时不算明文硬编码。 */
    private static final Pattern PLACEHOLDER_VALUE = Pattern.compile(
            "^\\$\\{.*\\}$|^ENC\\(.*\\)$|^@?[A-Za-z0-9_.\\-]*\\$\\{.*"
    );
    private static final Pattern BOOLEAN_OR_NUMERIC = Pattern.compile(
            "^(?:true|false|yes|no|on|off|none|null|~|\\d+|0x[0-9a-fA-F]+)$",
            Pattern.CASE_INSENSITIVE
    );
    /**
     * G7（2026-11-04 复核批量排查）：i18n 文案值形态——含 CJK 字符或 MessageFormat 占位符
     * （{0}/{1}）的值是自然语言提示语而非凭据（若依 messages.properties
     * 「user.password.not.match=用户不存在/密码错误」误报 4 条复核的根因）。
     * 真实凭据不会包含 CJK。
     */
    private static final Pattern NATURAL_LANGUAGE_VALUE = Pattern.compile(
            "[\\u4e00-\\u9fff]|\\{\\d}"
    );
    /** SQL 日志泄露：spring.jpa.show-sql=true 会把含参数的 SQL 打进日志。 */
    private static final Pattern SHOW_SQL_ENABLED = Pattern.compile(
            "(?i)^\\s*(?:spring\\.)?jpa\\.show[-_.]?sql\\s*[=:]\\s*true\\s*$"
    );
    private static final Pattern DEBUG_ENABLED = Pattern.compile(
            "(?i)^\\s*(?:spring\\.)?(?:debug|devtools\\.restart\\.enabled)\\s*[=:]\\s*true\\s*$"
    );

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (!isConfigFile(language, filePath) || code == null || code.trim().isEmpty()) {
            return vulnerabilities;
        }
        boolean yaml = isYaml(filePath, language);
        Set<String> fingerprints = new HashSet<String>();
        String[] lines = code.split("\\r?\\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (line == null) {
                continue;
            }
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("//")
                    || trimmed.startsWith("!") || trimmed.startsWith("/*")) {
                continue;
            }
            if (SHOW_SQL_ENABLED.matcher(trimmed).matches()) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, key0(line), "show-sql",
                        "INFORMATION_LEAK", "开启 JPA show-sql 会将含参数的 SQL 语句写入日志，可能造成敏感数据泄露", "informational");
                continue;
            }
            if (DEBUG_ENABLED.matcher(trimmed).matches()) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, key0(line), "debug",
                        "DEBUG_ENABLED", "生产配置开启 debug 调试开关，可能暴露内部实现细节与敏感日志", "low");
                continue;
            }
            Matcher assignment = yaml
                    ? YAML_ASSIGNMENT.matcher(line)
                    : PROPERTIES_ASSIGNMENT.matcher(line);
            if (!assignment.find()) {
                continue;
            }
            String key = assignment.group(1);
            String value = assignment.group(2).trim();
            if (isHardcodedSecret(key, value)) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, key, key,
                        TYPE, "配置项 " + key + " 疑似硬编码明文凭证", SEVERITY);
            }
        }
        return vulnerabilities;
    }

    private boolean isHardcodedSecret(String key, String value) {
        if (key == null || value == null) {
            return false;
        }
        if (!CREDENTIAL_KEY.matcher(key).find() || NON_SECRET_KEY.matcher(key).find()) {
            return false;
        }
        String trimmed = value.trim();
        if (trimmed.length() < 6) {
            return false;
        }
        if (PLACEHOLDER_VALUE.matcher(trimmed).matches() || BOOLEAN_OR_NUMERIC.matcher(trimmed).matches()) {
            return false;
        }
        // G7：i18n 提示语文案（含 CJK / {0} 占位符）不是凭据
        if (NATURAL_LANGUAGE_VALUE.matcher(trimmed).find()) {
            return false;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        return !lower.contains("example") && !lower.contains("placeholder")
                && !lower.contains("change_me") && !lower.contains("changeme")
                && !lower.contains("your_") && !lower.contains("dummy")
                && !trimmed.contains("*");
    }

    private void addFinding(List<VulnerabilityDTO> vulnerabilities,
                            Set<String> fingerprints,
                            String filePath,
                            int lineNumber,
                            String key,
                            String fingerprintTag,
                            String type,
                            String reason,
                            String severity) {
        String fingerprint = (filePath != null ? filePath : "") + "|" + lineNumber + "|" + fingerprintTag;
        if (!fingerprints.add(fingerprint)) {
            return;
        }
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setType(type);
        vulnerability.setSeverity(severity);
        vulnerability.setDescription("配置文件安全检查：" + reason + "（" + key + "）");
        vulnerability.setRecommendation(RECOMMENDATION);
        vulnerability.setStatus("open");
        vulnerability.setDetectedTime(LocalDateTime.now());
        vulnerability.setFile(filePath);
        vulnerability.setLine(String.valueOf(lineNumber));
        vulnerability.setMethodName("");
        vulnerability.setHit(Boolean.TRUE);
        vulnerability.setSlink("config-hardcoded-credential");
        vulnerabilities.add(vulnerability);
    }

    /** 行内首个标识符，用作 show-sql/debug 告警的展示键。 */
    private static String key0(String line) {
        Matcher word = Pattern.compile("[A-Za-z0-9_.\\-]+").matcher(line != null ? line : "");
        return word.find() ? word.group() : "";
    }

    static boolean isConfigFile(String language, String filePath) {
        return isYaml(filePath, language) || isProperties(filePath, language);
    }

    private static boolean isYaml(String filePath, String language) {
        String normalizedPath = filePath != null ? filePath.trim().toLowerCase(Locale.ROOT) : "";
        String normalizedLanguage = language != null ? language.trim().toLowerCase(Locale.ROOT) : "";
        return "yaml".equals(normalizedLanguage) || "yml".equals(normalizedLanguage)
                || normalizedPath.endsWith(".yml") || normalizedPath.endsWith(".yaml");
    }

    private static boolean isProperties(String filePath, String language) {
        String normalizedPath = filePath != null ? filePath.trim().toLowerCase(Locale.ROOT) : "";
        String normalizedLanguage = language != null ? language.trim().toLowerCase(Locale.ROOT) : "";
        return "properties".equals(normalizedLanguage)
                || normalizedPath.endsWith(".properties") || normalizedPath.endsWith(".props");
    }
}
