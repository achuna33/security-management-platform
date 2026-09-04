package com.codeaudit.code_audit_backend.audit.cpg.taint;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * 跨跳污点传播的净化函数（Sanitizer）注册表 —— TT-01 修复。
 *
 * <p>多跳路径此前完全不做 sanitizer 判定：链上任一跳做过参数化/编码/强转，
 * 污点仍会一路传到 Sink 并给出权威 PROVEN。本注册表在 CPGFlowService 的污点传播
 * 两遍扫描中拦截"污点流入净化调用"的关系 —— 命中后：</p>
 * <ul>
 *   <li>该调用不进入 pollutionMethod（不再作为污点方法续链）；</li>
 *   <li>不触发容器传播（接收者对象不被整体标污）；</li>
 *   <li>后续 "[method]sanitizer() → 变量" 的赋值因 source 非污点而自然断链。</li>
 * </ul>
 *
 * <p>匹配口径 = 规则自带 sanitizerPattern（正则，find 语义）∪ 通用净化函数白名单
 * （按方法简单名精确匹配）。白名单刻意保守，避免把普通业务方法误判为净化造成漏报。</p>
 */
public final class TaintSanitizerRegistry {

    /**
     * 通用净化函数白名单（方法简单名，精确匹配）：
     * - PreparedStatement 参数绑定族（setXxx 即污点进入绑定参数，而非 SQL 文本）
     * - HTML/SQL 编码函数（Spring HtmlUtils / OWASP ESAPI）
     * - 数值强转（字符串→数值，注入载荷无法存活）
     *
     * <p>注意：prepareStatement 本身【不是】净化点 —— 它只保护占位符绑定参数，
     * SQL 文本（arg0）拼接污点仍是注入，且 TaintSinkArgumentPolicy 将其列为
     * 需要污染 SQL 文本的 Sink。若在此按方法名一刀切为 sanitizer，跨跳传播会在
     * prepareStatement 处断链，造成拼接 SQL 注入的系统性漏报。</p>
     */
    private static final Set<String> COMMON_SANITIZER_METHODS = new HashSet<String>(Arrays.asList(
            // SQL 参数绑定（prepareStatement 刻意不在此列，见上）
            "setString", "setInt", "setLong", "setDouble", "setFloat",
            "setObject", "setTimestamp", "setDate", "setBigDecimal", "setNString",
            // HTML/SQL 编码
            "htmlEscape", "escapeHtml", "escapeHtml4", "escapeHtml3",
            "encodeForHTML", "encodeForHTMLAttribute", "encodeForURL",
            "escapeSql", "encodeForSQL", "sanitizeHtml",
            // 数值/布尔强转
            "parseInt", "parseLong", "parseDouble", "parseFloat", "parseBoolean", "parseShort"
    ));

    /**
     * 规则层可配置化：taint/sanitizer-catalog.json 的 additional/excluded 对内置白名单
     * 做运行时修正（excluded 优先）。加载失败时静默回退为内置白名单。
     */
    private static final Set<String> EFFECTIVE_SANITIZER_METHODS = loadEffectiveWhitelist();

    private static Set<String> loadEffectiveWhitelist() {
        Set<String> effective = new HashSet<String>(COMMON_SANITIZER_METHODS);
        try (java.io.InputStream input =
                     TaintSanitizerRegistry.class.getClassLoader().getResourceAsStream("taint/sanitizer-catalog.json")) {
            if (input == null) {
                return Collections.unmodifiableSet(effective);
            }
            com.alibaba.fastjson2.JSONObject root = com.alibaba.fastjson2.JSON.parseObject(
                    input, java.nio.charset.StandardCharsets.UTF_8);
            for (String name : readNames(root.getJSONArray("excluded"))) {
                effective.remove(name);
            }
            for (String name : readNames(root.getJSONArray("additional"))) {
                effective.add(name);
            }
            return Collections.unmodifiableSet(effective);
        } catch (Exception loadFailure) {
            return Collections.unmodifiableSet(effective);
        }
    }

    private static List<String> readNames(com.alibaba.fastjson2.JSONArray array) {
        List<String> names = new ArrayList<String>();
        if (array == null) {
            return names;
        }
        for (int i = 0; i < array.size(); i++) {
            String name = array.getString(i);
            if (name != null && !name.trim().isEmpty()) {
                names.add(name.trim());
            }
        }
        return names;
    }

    private final Pattern rulePattern;

    private TaintSanitizerRegistry(Pattern rulePattern) {
        this.rulePattern = rulePattern;
    }

    /**
     * @param ruleSanitizerPattern 规则配置的净化函数正则（可空）
     * @return 注册表；规则正则非法时仅启用通用白名单
     */
    public static TaintSanitizerRegistry create(String ruleSanitizerPattern) {
        Pattern compiled = null;
        if (ruleSanitizerPattern != null && !ruleSanitizerPattern.trim().isEmpty()) {
            try {
                compiled = Pattern.compile(ruleSanitizerPattern);
            } catch (PatternSyntaxException e) {
                // 规则正则非法时降级为仅通用白名单，不让整条链失败
                compiled = null;
            }
        }
        return new TaintSanitizerRegistry(compiled);
    }

    /**
     * 判断污点方法键（如 "HtmlUtils.htmlEscape"、"stmt.setString"、"escapeHtml"）是否为净化调用。
     */
    public boolean isSanitizerCall(String methodKey) {
        if (methodKey == null || methodKey.trim().isEmpty()) {
            return false;
        }
        String cleaned = methodKey.trim();
        String simpleName = cleaned;
        int lastDot = cleaned.lastIndexOf('.');
        if (lastDot >= 0 && lastDot < cleaned.length() - 1) {
            simpleName = cleaned.substring(lastDot + 1);
        }
        int paren = simpleName.indexOf('(');
        if (paren >= 0) {
            simpleName = simpleName.substring(0, paren).trim();
        }
        if (!simpleName.isEmpty() && EFFECTIVE_SANITIZER_METHODS.contains(simpleName)) {
            return true;
        }
        return rulePattern != null && (rulePattern.matcher(cleaned).find()
                || (!simpleName.isEmpty() && rulePattern.matcher(simpleName).find()));
    }
}
