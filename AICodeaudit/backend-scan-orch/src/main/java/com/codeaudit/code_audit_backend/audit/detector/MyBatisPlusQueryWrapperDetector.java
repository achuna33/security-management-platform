package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * MyBatis-Plus QueryWrapper 动态 SQL 拼接检测（T3）：{@code last()/apply()/having()/orderByAsc/orderByDesc}
 * 的字符串拼接或变量直传会绕过参数化直接拼进 SQL 文本，是 MyBatis-Plus 项目最高频的真实注入模式
 * （原型案例：JeecgBoot SysAnnouncementSendController 的 {@code updateWrapper.last("where annt_id ='"+anntId+"'")}）。
 *
 * <p>判定口径（轻量文本分析，方法级定位）：
 * <ul>
 *   <li>命中：参数含字符串字面量与非字面量的拼接（{@code "..." + var}）、纯变量直传、
 *       方法调用结果（{@code String.format(...)} / 服务端拼接函数）</li>
 *   <li>白名单：纯字符串字面量（无拼接）、{@code apply} 的 {@code {n}} 占位符形式
 *       （{@code apply("col > {0}", param)} 为参数化安全形式）</li>
 * </ul>
 */
public class MyBatisPlusQueryWrapperDetector implements SecurityIssueDetector {

    private static final String TYPE = "SQL_INJECTION";
    private static final String SEVERITY = "high";
    private static final String RULE_CODE = "java-mybatis-plus-wrapper-injection";
    private static final String DESCRIPTION =
            "可能的MyBatis-Plus动态SQL注入：last()/apply()/having()/orderByXxx() 的拼接内容会绕过参数化直接进入SQL文本。";
    private static final String RECOMMENDATION =
            "last/apply 仅使用常量白名单列名；动态条件改用 eq/like 等 lambda API 或 {n} 占位符形式；外部输入必须先做白名单校验。";

    /** QueryWrapper 家族调用点（含链式）。 */
    private static final Pattern WRAPPER_CALL_PATTERN = Pattern.compile(
            "\\.(last|apply|having|orderByAsc|orderByDesc)\\s*\\(");
    /** 字符串字面量（含转义），用于剥离后分析残余动态成分。 */
    private static final Pattern STRING_LITERAL_PATTERN = Pattern.compile("\"(?:\\\\.|[^\"\\\\])*\"");
    /** apply 的 {n} 占位符（MyBatis-Plus 参数化安全形式）。 */
    private static final Pattern PLACEHOLDER_PATTERN = Pattern.compile("\\{\\d+}");
    /** 方法签名（向上回溯定位所在方法名）。 */
    private static final Pattern METHOD_SIGNATURE_PATTERN = Pattern.compile(
            "(?:public|protected|private)?\\s*(?:static\\s+)?(?:final\\s+)?(?:synchronized\\s+)?"
                    + "[\\w$\\[\\]<>., ?]+\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(([^)]*)\\)\\s*(?:throws[^{]+)?\\{");
    /** QueryWrapper 家族的 import/类型出现特征（降低纯 Java 文件的逐行成本与误报）。 */
    private static final Pattern WRAPPER_CONTEXT_PATTERN = Pattern.compile(
            "QueryWrapper|UpdateWrapper|LambdaQueryWrapper|LambdaUpdateWrapper|baomidou");

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (code == null || code.isEmpty()) {
            return vulnerabilities;
        }
        if (!isJavaSource(language, filePath) && !WRAPPER_CONTEXT_PATTERN.matcher(code).find()) {
            return vulnerabilities;
        }
        // 非 QueryWrapper 语境的 Java 文件（如 JDK StringBuilder.last…不存在）仍以调用点为准，
        // 但要求文件出现 QueryWrapper 家族特征才深入逐行，控制扫描成本
        if (!WRAPPER_CONTEXT_PATTERN.matcher(code).find()) {
            return vulnerabilities;
        }

        String[] lines = code.split("\\r?\\n", -1);
        Set<String> fingerprints = new HashSet<String>();
        for (int index = 0; index < lines.length; index++) {
            Matcher matcher = WRAPPER_CALL_PATTERN.matcher(lines[index]);
            while (matcher.find()) {
                String api = matcher.group(1);
                String arg = extractBalancedArg(lines, index, matcher.end());
                if (arg == null || arg.trim().isEmpty()) {
                    continue;
                }
                if (!hasDynamicComponent(arg, "apply".equals(api))) {
                    continue;
                }
                int lineNumber = index + 1;
                String method = resolveEnclosingMethod(lines, index);
                addFinding(vulnerabilities, fingerprints, lineNumber, filePath, method, api, arg.trim());
            }
        }
        return vulnerabilities;
    }

    /**
     * 参数是否含非字面量动态成分：剥离全部字符串字面量后，若残余仍含标识符字符
     * （变量/方法调用/拼接表达式）则视为动态。apply 的 {n} 占位符首参形式豁免。
     */
    static boolean hasDynamicComponent(String arg, boolean applyPlaceholderAllowed) {
        String stripped = STRING_LITERAL_PATTERN.matcher(arg).replaceAll("");
        String residual = stripped.replaceAll("[\\s,()0-9.+\\-*/]", "");
        if (residual.isEmpty()) {
            // 残余只有字面量与运算空白：纯常量参数（如 orderByAsc("create_time")、last("limit 1")）
            return false;
        }
        if (applyPlaceholderAllowed) {
            // apply("col > {0}", userId)：首参为占位符字面量、后续为占位实参 —— 参数化安全形式
            String firstArg = splitFirstArg(arg);
            String firstStripped = STRING_LITERAL_PATTERN.matcher(firstArg).replaceAll("");
            String firstResidual = firstStripped.replaceAll("[\\s,()0-9.+\\-*/]", "");
            if (firstResidual.isEmpty() && PLACEHOLDER_PATTERN.matcher(firstArg).find()) {
                return false;
            }
        }
        return true;
    }

    /** 提取调用点平衡括号内的参数文本（跨行链式调用时最多向下续 3 行）。 */
    private static String extractBalancedArg(String[] lines, int lineIndex, int argStartOffset) {
        StringBuilder buf = new StringBuilder();
        int depth = 1;
        int i = lineIndex;
        int pos = argStartOffset;
        int maxLine = Math.min(lines.length - 1, lineIndex + 3);
        while (i <= maxLine) {
            String line = lines[i];
            while (pos < line.length()) {
                char ch = line.charAt(pos);
                if (ch == '"') {
                    // 逐字符拷贝整个字符串字面量（含转义）：占位符 {n} 等内容需保留给残差分析
                    while (pos < line.length()) {
                        buf.append(line.charAt(pos));
                        if (line.charAt(pos) == '\\') {
                            if (pos + 1 < line.length()) {
                                buf.append(line.charAt(pos + 1));
                            }
                            pos += 2;
                            continue;
                        }
                        if (line.charAt(pos) == '"') {
                            pos++; // 跳过闭合引号，避免下一轮误入字面量吞噬
                            break;
                        }
                        pos++;
                    }
                    continue; // pos 已推进到闭合引号后，跳过公共 append/pos++
                } else if (ch == '(') {
                    depth++;
                } else if (ch == ')') {
                    depth--;
                    if (depth == 0) {
                        return buf.toString();
                    }
                }
                buf.append(ch);
                pos++;
            }
            buf.append(' ');
            i++;
            pos = 0;
        }
        return buf.length() == 0 ? null : buf.toString();
    }

    private static String splitFirstArg(String arg) {
        int depth = 0;
        boolean inString = false;
        for (int i = 0; i < arg.length(); i++) {
            char ch = arg.charAt(i);
            if (inString) {
                if (ch == '\\') {
                    i++;
                } else if (ch == '"') {
                    inString = false;
                }
                continue;
            }
            if (ch == '"') {
                inString = true;
            } else if (ch == '(') {
                depth++;
            } else if (ch == ')') {
                depth--;
            } else if (ch == ',' && depth == 0) {
                return arg.substring(0, i);
            }
        }
        return arg;
    }

    private static String resolveEnclosingMethod(String[] lines, int lineIndex) {
        for (int i = lineIndex; i >= 0 && i >= lineIndex - 40; i--) {
            Matcher m = METHOD_SIGNATURE_PATTERN.matcher(lines[i]);
            if (m.find() && !lines[i].trim().startsWith("//")) {
                return m.group(1) != null ? m.group(1).trim() : "";
            }
        }
        return "";
    }

    private static boolean isJavaSource(String language, String filePath) {
        String lang = language == null ? "" : language.trim().toLowerCase();
        String path = filePath == null ? "" : filePath.trim().toLowerCase();
        return "java".equals(lang) || path.endsWith(".java");
    }

    private void addFinding(List<VulnerabilityDTO> vulnerabilities, Set<String> fingerprints,
                            int lineNumber, String filePath, String methodName, String api, String argSnippet) {
        String file = filePath == null ? "" : filePath;
        String fingerprint = file + ":" + methodName + ":" + lineNumber + ":" + api;
        if (!fingerprints.add(fingerprint)) {
            return;
        }
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setType(TYPE);
        vulnerability.setSeverity(SEVERITY);
        vulnerability.setLine(String.valueOf(lineNumber));
        vulnerability.setFile(filePath);
        vulnerability.setMethodName(methodName);
        vulnerability.setSlink(RULE_CODE);
        vulnerability.setName("MyBatis-Plus 动态SQL拼接");
        vulnerability.setHit(Boolean.TRUE);
        vulnerability.setDescription(DESCRIPTION + "（" + api + "(" + abbreviate(argSnippet, 80) + ")）");
        vulnerability.setRecommendation(RECOMMENDATION);
        vulnerability.setStatus("open");
        vulnerability.setDetectedTime(LocalDateTime.now());
        vulnerabilities.add(vulnerability);
    }

    private static String abbreviate(String value, int max) {
        String v = value == null ? "" : value.replaceAll("\\s+", " ");
        return v.length() <= max ? v : v.substring(0, max) + "…";
    }
}
