package com.codeaudit.code_audit_backend.analysis.rule;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * 规则模式列表字段的统一解析：JSON 数组，或按换行 / 逗号分隔的纯文本。
 *
 * <p>打包服务与字段校验器必须按同一口径切分：校验器逐段校验的，要正好是打包服务发给 worker 的那几段。</p>
 *
 * <p>纯文本里的逗号不都是分隔符——正则量词 {@code {m,n}} / {@code {m,}} 里的逗号属于同一段模式。
 * 「硬编码凭据检测」的 sourcePattern 曾因此被切成 4 段非法正则，worker 加载规则时整条规则的来源被丢弃。
 * 字符类等位置的字面逗号无法与分隔符区分，这类模式请用 JSON 数组书写。</p>
 */
final class RulePatternLists {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private RulePatternLists() {
    }

    static List<String> parse(String raw) {
        List<String> result = new ArrayList<String>();
        if (!StringUtils.hasText(raw)) {
            return result;
        }
        String trimmed = raw.trim();
        if (trimmed.startsWith("[")) {
            List<String> items = parseJsonArray(trimmed);
            if (items != null) {
                return items;
            }
        }
        int start = 0;
        for (int i = 0; i < trimmed.length(); i++) {
            char ch = trimmed.charAt(i);
            if (ch == '\r' || ch == '\n' || (ch == ',' && !isQuantifierComma(trimmed, i))) {
                addPattern(result, trimmed.substring(start, i));
                start = i + 1;
            }
        }
        addPattern(result, trimmed.substring(start));
        return result;
    }

    /** 是 JSON 数组则返回其文本项；不是（或解析失败）返回 null，交由纯文本切分处理。 */
    private static List<String> parseJsonArray(String trimmed) {
        JsonNode node;
        try {
            node = OBJECT_MAPPER.readTree(trimmed);
        } catch (Exception ignored) {
            return null;
        }
        if (node == null || !node.isArray()) {
            return null;
        }
        List<String> result = new ArrayList<String>();
        for (JsonNode item : node) {
            addPattern(result, item != null && !item.isNull() ? item.asText() : null);
        }
        return result;
    }

    /**
     * {@code {m,n}} / {@code {m,}} 量词内部的逗号：前面是未转义的 {@code \{digits}，后面是 {@code digits?\}}。
     */
    private static boolean isQuantifierComma(String text, int index) {
        int brace = index - 1;
        int digits = 0;
        while (brace >= 0 && isDigit(text.charAt(brace))) {
            brace--;
            digits++;
        }
        if (digits == 0 || brace < 0 || text.charAt(brace) != '{' || isEscaped(text, brace)) {
            return false;
        }
        int after = index + 1;
        while (after < text.length() && isDigit(text.charAt(after))) {
            after++;
        }
        return after < text.length() && text.charAt(after) == '}';
    }

    private static boolean isEscaped(String text, int index) {
        int backslashes = 0;
        for (int i = index - 1; i >= 0 && text.charAt(i) == '\\'; i--) {
            backslashes++;
        }
        return backslashes % 2 == 1;
    }

    private static boolean isDigit(char value) {
        return value >= '0' && value <= '9';
    }

    private static void addPattern(List<String> result, String value) {
        if (StringUtils.hasText(value)) {
            result.add(value.trim());
        }
    }
}
