package com.codeaudit.code_audit_backend.utils.archive;

import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

/**
 * CUSTOM 模式依赖白名单匹配器：每行一条规则，{@code *} 匹配任意字符序列（含路径分隔符与 ! 嵌套段），
 * 其余字符按字面量；多条规则 OR。匹配目标＝制品条目完整路径（如
 * {@code initial/target/dependency/my-demo-lib-1.0.jar!/com/x/Y.class}）。
 * 空规则列表＝依赖全排除（matches 恒 false）。
 */
public final class DependencyPatternMatcher {

    private final List<Pattern> patterns;
    private final List<String> rawLines;

    private DependencyPatternMatcher(List<Pattern> patterns, List<String> rawLines) {
        this.patterns = Collections.unmodifiableList(patterns);
        this.rawLines = Collections.unmodifiableList(rawLines);
    }

    public static DependencyPatternMatcher empty() {
        return new DependencyPatternMatcher(
                Collections.<Pattern>emptyList(), Collections.<String>emptyList());
    }

    /** 从多行规则文本编译（空行与 # 开头注释行忽略）。 */
    public static DependencyPatternMatcher fromLines(String rules) {
        if (!StringUtils.hasText(rules)) {
            return empty();
        }
        List<Pattern> compiled = new ArrayList<Pattern>();
        List<String> lines = new ArrayList<String>();
        for (String rawLine : rules.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            compiled.add(compile(line));
            lines.add(line);
        }
        return new DependencyPatternMatcher(compiled, lines);
    }

    /** {@code *} → {@code .*}，其余字符按字面量（Pattern.quote）。 */
    static Pattern compile(String rule) {
        String[] parts = rule.split("\\*", -1);
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                builder.append(".*");
            }
            if (!parts[i].isEmpty()) {
                builder.append(Pattern.quote(parts[i]));
            }
        }
        return Pattern.compile(builder.toString());
    }

    /** 任一规则命中（子串语义：规则不含锚定，等价于 * 包裹匹配）。 */
    public boolean matches(String path) {
        if (patterns.isEmpty() || !StringUtils.hasText(path)) {
            return false;
        }
        String normalized = path.replace('\\', '/');
        for (Pattern pattern : patterns) {
            if (pattern.matcher(normalized).find()) {
                return true;
            }
        }
        return false;
    }

    public boolean isEmpty() {
        return patterns.isEmpty();
    }

    /** 规则摘要（排序拼接，供扫描指纹收录——规则变化触发全量重扫）。 */
    public String digestSummary() {
        if (rawLines.isEmpty()) {
            return "none";
        }
        List<String> sorted = new ArrayList<String>(rawLines);
        Collections.sort(sorted);
        return String.join("|", sorted);
    }
}
