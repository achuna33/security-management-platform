package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.analysis.ScanSourceExemptionPolicy;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * TODO-222：秘密真实度事实——纯静态计算 + 渲染（无状态，可直测）。
 *
 * <p>秘密存在性范式（硬编码凭证族）的确定性事实供给：从命中行提取键名与值，
 * 按路径形态 / 键名语义 / 值形态三类机械可判事实渲染为注入段。
 * 词表与形态判定对齐既有检测器基线：
 * {@code ConfigHardcodedCredentialDetector}（占位词表/i18n 文案/布尔数字）、
 * {@code GoHardcodedCredentialDetector}（路径形态/全大写标签/AKIA/PEM）、
 * PHP PatternDetector（≥16 字符 + 香农熵 ≥3.5 判真实形态）。</p>
 *
 * <p>渲染纪律（对齐 AuthzCoverageFacts「事实不裁决」）：
 * 三态形态（PLACEHOLDER_OR_TEST / PUBLIC_OR_NON_SECRET / REAL_LOOKING）只约束
 * 论证起点，不裁决终局——REAL_LOOKING 仍须完成 credential_usage / exposure_context
 * 两问；PLACEHOLDER_OR_TEST 仍须与代码核对键名与用途；UNKNOWN 不构成任何方向结论。</p>
 */
public final class SecretRealnessFacts {

    private SecretRealnessFacts() {
    }

    /** 综合形态三态 + 未知（对齐 AuthzCoverageComputer.Verdict 的 COVERED/EXCLUDED/UNKNOWN 结构）。 */
    public enum Shape {
        PLACEHOLDER_OR_TEST,
        PUBLIC_OR_NON_SECRET,
        REAL_LOOKING,
        UNKNOWN
    }

    /** Go/Java 运算符赋值：identifier := v / identifier = v（行中任意位置，兜底形态）。 */
    private static final Pattern OPERATOR_ASSIGNMENT = Pattern.compile(
            "\\b([A-Za-z_][A-Za-z0-9_]*)\\s*(?::=|=)\\s*(.+)$"
    );
    /** 行首等号赋值：properties / Java 语句（键可含点分层次）。 */
    private static final Pattern EQUALS_LINE_ASSIGNMENT = Pattern.compile(
            "^\\s*([A-Za-z0-9_.\\-]+)\\s*=\\s*(.+?)\\s*$"
    );
    /** 行首冒号赋值：yaml / 结构体字段（负向环视排除 Go 的 :=）。 */
    private static final Pattern COLON_LINE_ASSIGNMENT = Pattern.compile(
            "^\\s*-?\\s*([A-Za-z0-9_.\\-]+)\\s*:\\s*(?!=)(.+?)\\s*$"
    );
    /** 兜底：行内首个带引号字面量。 */
    private static final Pattern QUOTED_LITERAL = Pattern.compile(
            "\"((?:\\\\.|[^\\\\\"])*)\"|'([^']*)'|`([^`]*)`"
    );

    /** 占位/演示值词表（对齐 Config/Go 检测器排除词表并适度扩充）。 */
    private static final String[] PLACEHOLDER_WORDS = {
            "example", "placeholder", "changeme", "change_me", "your_",
            "dummy", "sample", "xxxxx", "*****", "todo", "fixme"
    };
    /** 环境占位/加密引用/默认值形态（部署可覆盖，非明文硬编码）。 */
    private static final Pattern OVERRIDABLE_VALUE = Pattern.compile(
            "^\\$\\{.*\\}$|^\\$\\{.+:.+\\}$|^ENC\\(.*\\)$|^[A-Za-z0-9_.\\-]*\\$\\{.*"
    );
    private static final Pattern BOOLEAN_OR_NUMERIC = Pattern.compile(
            "^(?:true|false|yes|no|on|off|none|null|~|\\d+|0x[0-9a-fA-F]+)$",
            Pattern.CASE_INSENSITIVE
    );
    /** i18n 文案形态（对齐 ConfigHardcodedCredentialDetector.G7：真实凭据不含 CJK）。 */
    private static final Pattern NATURAL_LANGUAGE_VALUE = Pattern.compile(
            "[\\u4e00-\\u9fff]|\\{\\d}"
    );
    /** 全大写标签/枚举形态（对齐 GoHardcodedCredentialDetector：TOP_SECRET_PATH 等）。 */
    private static final Pattern ALL_CAPS_LABEL = Pattern.compile("^[A-Z][A-Z0-9_]*_[A-Z0-9_]*$");
    private static final Pattern WINDOWS_PATH_PREFIX = Pattern.compile("^[A-Za-z]:[\\\\/]");
    /** 已知密钥形态：AWS AccessKey / PEM 私钥头 / 长 hex / 长 base64。 */
    private static final Pattern AWS_ACCESS_KEY = Pattern.compile("\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b");
    private static final Pattern PEM_PRIVATE_KEY = Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----");
    private static final Pattern LONG_HEX = Pattern.compile("^[A-Fa-f0-9]{32,}$");
    private static final Pattern LONG_BASE64 = Pattern.compile("^[A-Za-z0-9+/]{20,}={0,2}$");

    /** 公开标识键名词表（值按设计即公开，非秘密）。 */
    private static final String[] PUBLIC_IDENTIFIER_WORDS = {
            "client_id", "clientid", "app_id", "appid", "issuer", "audience",
            "public_key", "publickey", "jwks", "algorithm", "key_id", "keyid"
    };
    /** 秘密键名词表（对齐检测器 CREDENTIAL_KEY 词干）。 */
    private static final String[] SECRET_NAMED_WORDS = {
            "password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
            "access_key", "accesskey", "private_key", "privatekey", "credential",
            "signing_key", "encryption_key", "master_key", "auth_key"
    };

    /** 真实凭据形态阈值（对齐 PHP PatternDetector：≥16 字符且香农熵 ≥3.5）。 */
    static final int REAL_LOOKING_MIN_LENGTH = 16;
    static final double REAL_LOOKING_MIN_ENTROPY = 3.5D;

    /**
     * 按命中行渲染事实段。
     *
     * @param filePath  缺陷文件路径（用于测试/模板路径形态）
     * @param fileName  缺陷文件名（可空；ScanSourceExemptionPolicy 用其识别生成模板形态）
     * @param lineNumber 命中行号（仅展示，不参与判定）
     * @param codeLine  命中行原文（可空——空则仅渲染路径事实，值形态 UNKNOWN）
     * @return 事实段；路径与行均为空时返回 null（调用方不注入）
     */
    public static String forFinding(String filePath, String fileName, int lineNumber, String codeLine) {
        boolean hasPath = filePath != null && !filePath.trim().isEmpty();
        boolean hasLine = codeLine != null && !codeLine.trim().isEmpty();
        if (!hasPath && !hasLine) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("【服务端确定性事实：秘密真实度（事实不裁决，三问仍须逐项完成）】\n");
        if (hasPath) {
            String exemption = ScanSourceExemptionPolicy.exemptionReason(filePath, fileName);
            if (exemption != null) {
                sb.append("- 路径形态: ").append(exemption)
                        .append("（测试源码/生成模板路径——不进生产制品）\n");
            }
        }
        String key = extractKey(codeLine);
        String value = extractValue(codeLine);
        if (key != null) {
            sb.append("- 键名: ").append(key).append("（语义: ").append(keySemantics(key)).append("）\n");
        }
        String morphology = valueMorphology(value);
        sb.append("- 值形态: ").append(morphology);
        if (value != null) {
            sb.append("（长度 ").append(value.length())
                    .append("，香农熵 ").append(String.format(Locale.ROOT, "%.2f", shannonEntropy(value)))
                    .append(" bits/char）");
        }
        sb.append('\n');
        sb.append("- 综合形态: ").append(compositeShape(filePath, key, value)).append('\n');
        sb.append("事实口径：REAL_LOOKING 只代表值形态像真实凭据，仍须完成 credential_usage 与 "
                + "exposure_context 两问；PLACEHOLDER_OR_TEST/PUBLIC_OR_NON_SECRET 仍须与代码核对键名与用途；"
                + "UNKNOWN 不构成任何方向结论。\n");
        return sb.toString();
    }

    /** 综合形态：负向事实优先（测试路径 > 占位/可覆盖 > 公开标识/非秘密形态 > 真实形态 > 未知）。 */
    static Shape compositeShape(String filePath, String key, String value) {
        if (filePath != null
                && ScanSourceExemptionPolicy.exemptionReason(filePath, null) != null) {
            return Shape.PLACEHOLDER_OR_TEST;
        }
        String morphology = valueMorphology(value);
        if ("PLACEHOLDER".equals(morphology) || "OVERRIDABLE_DEFAULT".equals(morphology)) {
            return Shape.PLACEHOLDER_OR_TEST;
        }
        if ("PUBLIC_IDENTIFIER".equals(keySemantics(key))
                || "NON_SECRET_SHAPE".equals(morphology)) {
            return Shape.PUBLIC_OR_NON_SECRET;
        }
        if ("KNOWN_KEY_SHAPE".equals(morphology)) {
            return Shape.REAL_LOOKING;
        }
        if (value != null && value.length() >= REAL_LOOKING_MIN_LENGTH
                && shannonEntropy(value) >= REAL_LOOKING_MIN_ENTROPY) {
            return Shape.REAL_LOOKING;
        }
        return Shape.UNKNOWN;
    }

    /** 值形态判定（机械可判，返回形态码字符串供渲染与综合）。 */
    static String valueMorphology(String value) {
        if (value == null || value.trim().isEmpty()) {
            return "UNKNOWN";
        }
        String trimmed = value.trim();
        String lower = trimmed.toLowerCase(Locale.ROOT);
        for (String word : PLACEHOLDER_WORDS) {
            if (lower.contains(word)) {
                return "PLACEHOLDER";
            }
        }
        if (OVERRIDABLE_VALUE.matcher(trimmed).find()) {
            return "OVERRIDABLE_DEFAULT";
        }
        if (BOOLEAN_OR_NUMERIC.matcher(trimmed).find()) {
            return "NON_SECRET_SHAPE";
        }
        if (NATURAL_LANGUAGE_VALUE.matcher(trimmed).find()) {
            return "NON_SECRET_SHAPE";
        }
        if (trimmed.length() < 8) {
            return "NON_SECRET_SHAPE";
        }
        if (trimmed.startsWith("/") || trimmed.startsWith("./") || trimmed.startsWith("../")
                || trimmed.startsWith("~/") || WINDOWS_PATH_PREFIX.matcher(trimmed).find()) {
            return "NON_SECRET_SHAPE";
        }
        if (ALL_CAPS_LABEL.matcher(trimmed).matches()) {
            return "NON_SECRET_SHAPE";
        }
        if (AWS_ACCESS_KEY.matcher(trimmed).find() || PEM_PRIVATE_KEY.matcher(trimmed).find()
                || LONG_HEX.matcher(trimmed).matches() || LONG_BASE64.matcher(trimmed).matches()) {
            return "KNOWN_KEY_SHAPE";
        }
        return "LITERAL";
    }

    /** 键名语义：公开标识 / 秘密命名 / 未知。 */
    static String keySemantics(String key) {
        if (key == null || key.trim().isEmpty()) {
            return "UNKNOWN";
        }
        String normalized = key.toLowerCase(Locale.ROOT).replace('-', '_');
        for (String word : PUBLIC_IDENTIFIER_WORDS) {
            if (normalized.contains(word)) {
                return "PUBLIC_IDENTIFIER";
            }
        }
        for (String word : SECRET_NAMED_WORDS) {
            if (normalized.contains(word)) {
                return "SECRET_NAMED";
            }
        }
        return "UNKNOWN";
    }

    /** 提取赋值键名：行首等号（properties/Java）→ 行首冒号（yaml/字段）→ 运算符赋值（Go/Java 行中）。 */
    static String extractKey(String codeLine) {
        if (codeLine == null || codeLine.trim().isEmpty()) {
            return null;
        }
        Matcher equals = EQUALS_LINE_ASSIGNMENT.matcher(codeLine);
        if (equals.matches()) {
            return equals.group(1);
        }
        Matcher colon = COLON_LINE_ASSIGNMENT.matcher(codeLine);
        if (colon.matches()) {
            return colon.group(1);
        }
        Matcher operator = OPERATOR_ASSIGNMENT.matcher(codeLine);
        if (operator.find()) {
            return operator.group(1);
        }
        return null;
    }

    /** 提取赋值值：与 {@link #extractKey} 同序；均未命中时兜底行内首个带引号字面量。 */
    static String extractValue(String codeLine) {
        if (codeLine == null || codeLine.trim().isEmpty()) {
            return null;
        }
        Matcher equals = EQUALS_LINE_ASSIGNMENT.matcher(codeLine);
        if (equals.matches()) {
            return unquote(equals.group(2).trim());
        }
        Matcher colon = COLON_LINE_ASSIGNMENT.matcher(codeLine);
        if (colon.matches()) {
            return unquote(colon.group(2).trim());
        }
        Matcher operator = OPERATOR_ASSIGNMENT.matcher(codeLine);
        if (operator.find()) {
            return unquote(operator.group(2).trim());
        }
        Matcher literal = QUOTED_LITERAL.matcher(codeLine);
        if (literal.find()) {
            for (int g = 1; g <= literal.groupCount(); g++) {
                if (literal.group(g) != null) {
                    return literal.group(g);
                }
            }
        }
        return null;
    }

    /** 去除成对引号/反引号与行尾语句分隔符（Java 的 ; / 结构体的 ,；不成对时原样返回）。 */
    private static String unquote(String value) {
        String v = value;
        while (v.endsWith(";") || v.endsWith(",")) {
            v = v.substring(0, v.length() - 1).trim();
        }
        if (v.length() >= 2) {
            char first = v.charAt(0);
            char last = v.charAt(v.length() - 1);
            if ((first == '"' && last == '"') || (first == '\'' && last == '\'')
                    || (first == '`' && last == '`')) {
                return v.substring(1, v.length() - 1);
            }
        }
        return v;
    }

    /** 香农熵（bits/char）：字符分布信息量，用于呈现值形态（不单独裁决）。 */
    static double shannonEntropy(String value) {
        if (value == null || value.isEmpty()) {
            return 0D;
        }
        int[] counts = new int[128];
        int total = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 128) {
                counts[c]++;
            }
            total++;
        }
        double entropy = 0D;
        for (int count : counts) {
            if (count == 0) {
                continue;
            }
            double p = (double) count / total;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }
}
