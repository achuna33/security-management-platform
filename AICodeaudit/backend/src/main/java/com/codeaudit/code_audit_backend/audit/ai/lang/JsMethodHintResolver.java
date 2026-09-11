package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * JavaScript/TypeScript 补码点名的 hint 解析器(语言 SPI 的 JS 实现,阶段五)。
 *
 * <p>把模型回填的 requested_methods(完整 {@code js:} 逻辑串或退化格式)解析为链上帧,
 * 匹配矩阵与拒猜纪律见 docs/multi-language-dify-audit-dsl-design.md §6.5:
 * exact 全串 → 文件+导出名 → 限定名.导出名 → 裸导出名(链上唯一);无法消歧时拒猜,
 * 由调用方返回引导(候选完整逻辑串),要求模型从「签名:」行原样复制。
 *
 * <p>JS 逻辑签名约定:{@code js:相对路径#导出名或Class.method#行号}(行号段可缺省);
 * 退化格式:{@code 文件路径#导出名}、{@code module.exports.导出名}、{@code Class.method}、
 * 裸导出函数名、脚本文件路径({@code .js/.ts/.jsx/.tsx/.mjs/.cjs};文件路径不参与帧解析,
 * 仅经归档回退回传全文)。
 *
 * <p>JS 标识符与文件路径均区分大小写(与 PHP 的不区分大小写语义相反,对齐 Go 纪律:
 * 不做大小写变体);文件路径支持尾部对齐(模型常给相对短路径)。
 */
public final class JsMethodHintResolver implements MethodHintResolver {

    public static final JsMethodHintResolver INSTANCE = new JsMethodHintResolver();

    private static final String JS_EXT_CANONICAL = ".js";
    private static final String MODULE_EXPORTS_PREFIX = "module.exports.";
    private static final String EXPORTS_PREFIX = "exports.";

    private JsMethodHintResolver() {
    }

    /** JS hint:完整 js: 逻辑串,或 module.exports./exports. 前缀的导出点名。 */
    public static boolean isJsHint(String hint) {
        if (hint == null) {
            return false;
        }
        String trimmed = hint.trim();
        return trimmed.startsWith(AuditLanguageResolver.JS_SIGNATURE_PREFIX)
                || trimmed.startsWith(MODULE_EXPORTS_PREFIX)
                || trimmed.startsWith(EXPORTS_PREFIX);
    }

    /** 脚本源文件扩展名(.js/.ts/.jsx/.tsx/.mjs/.cjs),供整文件回退识别。 */
    static boolean isScriptFilePath(String s) {
        if (s == null) {
            return false;
        }
        String lower = s.toLowerCase(Locale.ROOT);
        return lower.endsWith(".js") || lower.endsWith(".ts") || lower.endsWith(".jsx")
                || lower.endsWith(".tsx") || lower.endsWith(".mjs") || lower.endsWith(".cjs");
    }

    @Override
    public boolean supports(String language, String hint) {
        return isJsHint(hint)
                || AuditLanguageResolver.JAVASCRIPT.equals(language);
    }

    @Override
    public CallChainFrame resolveFrame(String methodHint, List<CallChainFrame> scope) {
        JsMethodRef hint = parse(methodHint);
        if (hint == null || scope == null || scope.isEmpty()) {
            return null;
        }
        List<CallChainFrame> exact = new ArrayList<>();
        List<CallChainFrame> fileName = new ArrayList<>();
        List<CallChainFrame> qualifierName = new ArrayList<>();
        List<CallChainFrame> nameOnly = new ArrayList<>();

        for (CallChainFrame frame : scope) {
            if (frame == null) {
                continue;
            }
            JsMethodRef ref = frameRef(frame);
            if (ref == null) {
                continue;
            }
            if (hint.base.equals(ref.base)) {
                exact.add(frame);
                continue;
            }
            if (!hint.name.equals(ref.name)) {
                continue;
            }
            if (hint.file != null && fileCompatible(hint.file, ref.file)) {
                fileName.add(frame);
            } else if (hint.qualifier != null && hint.qualifier.equals(ref.qualifier)) {
                qualifierName.add(frame);
            } else if (hint.file == null && hint.qualifier == null) {
                nameOnly.add(frame);
            }
        }
        // 同签名重复帧取最后一个(对齐 Go/PHP/Java exact 分支行为)
        if (!exact.isEmpty()) {
            return exact.get(exact.size() - 1);
        }
        CallChainFrame resolved = uniqueOrDisambiguateByLine(fileName, hint);
        if (resolved != null) {
            return resolved;
        }
        resolved = uniqueOrDisambiguateByLine(qualifierName, hint);
        if (resolved != null) {
            return resolved;
        }
        return uniqueOrDisambiguateByLine(nameOnly, hint);
    }

    @Override
    public List<String> fallbackCandidates(String hint, Iterable<String> chainClassFqns) {
        List<String> out = new ArrayList<>();
        if (hint == null || hint.trim().isEmpty()) {
            return out;
        }
        String s = hint.trim();
        addCandidate(out, s);
        String noPrefix = s.startsWith(AuditLanguageResolver.JS_SIGNATURE_PREFIX)
                ? s.substring(AuditLanguageResolver.JS_SIGNATURE_PREFIX.length()) : null;
        String noLine = stripLineSegment(s);
        String bare = noPrefix != null ? stripLineSegment(noPrefix) : null;
        addCandidate(out, noPrefix);
        addCandidate(out, noLine);
        addCandidate(out, bare);
        return out;
    }

    /** 解析帧侧 JS 引用:优先 js: 逻辑签名;js 上下文中无前缀帧退化为 导出名+文件。 */
    static JsMethodRef frameRef(CallChainFrame frame) {
        String sig = frame.getLogicalSignature();
        if (sig != null && sig.startsWith(AuditLanguageResolver.JS_SIGNATURE_PREFIX)) {
            return parse(sig);
        }
        String name = frame.getMethodName();
        if (name == null || name.isEmpty()) {
            return null;
        }
        String file = firstNonEmpty(frame.getFile(), frame.getClassName());
        return new JsMethodRef(file, null, name, null, null);
    }

    /**
     * 解析 JS 逻辑签名或退化格式 hint。
     * 返回 null 表示形态不完整;{@link JsMethodRef#name} 恒非空。
     */
    static JsMethodRef parse(String raw) {
        if (raw == null) {
            return null;
        }
        String s = raw.trim();
        if (s.isEmpty()) {
            return null;
        }
        Integer line = null;
        String base = s;
        if (s.startsWith(AuditLanguageResolver.JS_SIGNATURE_PREFIX)) {
            String[] parts = s.substring(AuditLanguageResolver.JS_SIGNATURE_PREFIX.length()).split("#");
            if (parts.length < 2 || isEmpty(parts[0]) || isEmpty(parts[1])) {
                return null;
            }
            String file = parts[0];
            String symbol = parts[1];
            if (parts.length >= 3) {
                line = parseLine(parts[2]);
            }
            return symbolRef(symbol, file, base, line);
        }
        // module.exports.foo / module.exports.Class.method / exports.foo
        if (s.startsWith(MODULE_EXPORTS_PREFIX)) {
            return symbolRef(s.substring(MODULE_EXPORTS_PREFIX.length()), null, base, null);
        }
        if (s.startsWith(EXPORTS_PREFIX)) {
            return symbolRef(s.substring(EXPORTS_PREFIX.length()), null, base, null);
        }
        // path#symbol[#line]:文件路径退化形态(需带路径分隔符或脚本扩展名)
        if (s.contains("#")) {
            String[] parts = s.split("#");
            if (parts.length >= 2 && !isEmpty(parts[0]) && !isEmpty(parts[1])
                    && (parts[0].indexOf('/') >= 0 || isScriptFilePath(parts[0]))) {
                return symbolRef(parts[1], parts[0], base,
                        parts.length >= 3 ? parseLine(parts[2]) : null);
            }
            return null;
        }
        // 纯脚本文件路径:无导出段,不参与帧解析(归档回退负责整文件回传)
        if (isScriptFilePath(s)) {
            return null;
        }
        // Class.method 限定名或裸导出名(不含空格/括号)
        if (s.contains(" ") || s.contains("(")) {
            return null;
        }
        return symbolRef(s, null, base, null);
    }

    /** 把导出符号拆为 限定名.导出名(取最后一个 '.' 之前为限定名)。 */
    private static JsMethodRef symbolRef(String symbol, String file, String base, Integer line) {
        String sym = symbol.trim();
        if (sym.isEmpty()) {
            return null;
        }
        int dot = sym.lastIndexOf('.');
        if (dot > 0 && dot < sym.length() - 1) {
            return new JsMethodRef(file, sym.substring(0, dot), sym.substring(dot + 1), base, line);
        }
        return new JsMethodRef(file, null, sym, base, line);
    }

    /** 候选完整逻辑串(去重保序),用于「拒绝猜测 + 引导复制」文案。 */
    static List<String> candidatesFor(String methodHint, List<CallChainFrame> scope) {
        List<String> candidates = new ArrayList<>();
        JsMethodRef hint = parse(methodHint);
        if (hint == null || scope == null) {
            return candidates;
        }
        for (CallChainFrame frame : scope) {
            JsMethodRef ref = frameRef(frame);
            if (ref != null && hint.name.equals(ref.name)
                    && (hint.qualifier == null || hint.qualifier.equals(ref.qualifier))) {
                String sig = frame.getLogicalSignature();
                if (sig != null && !sig.isEmpty()) {
                    candidates.add(sig);
                }
            }
        }
        return candidates;
    }

    private static CallChainFrame uniqueOrDisambiguateByLine(List<CallChainFrame> candidates,
                                                             JsMethodRef hint) {
        if (candidates.isEmpty()) {
            return null;
        }
        if (candidates.size() == 1) {
            return candidates.get(0);
        }
        if (hint.line == null) {
            return null;
        }
        CallChainFrame matched = null;
        for (CallChainFrame frame : candidates) {
            Integer frameLine = parseLineNumber(frame.getLine());
            if (hint.line.equals(frameLine)) {
                if (matched != null) {
                    return null;
                }
                matched = frame;
            }
        }
        return matched;
    }

    /** hint 的文件路径可能是完整路径或尾部若干段;按段边界尾部对齐帧的完整路径。 */
    private static boolean fileCompatible(String hintFile, String frameFile) {
        if (frameFile == null || frameFile.isEmpty()) {
            return false;
        }
        return frameFile.equals(hintFile) || frameFile.endsWith("/" + hintFile);
    }

    private static String stripLineSegment(String s) {
        if (s == null) {
            return null;
        }
        int hash = s.lastIndexOf('#');
        if (hash < 0) {
            return s;
        }
        String tail = s.substring(hash + 1);
        return isNumeric(tail) ? s.substring(0, hash) : s;
    }

    private static Integer parseLine(String raw) {
        return isNumeric(raw) ? Integer.valueOf(raw) : null;
    }

    private static boolean isNumeric(String s) {
        if (s == null || s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static Integer parseLineNumber(String line) {
        if (line == null) {
            return null;
        }
        try {
            return Integer.valueOf(line.trim());
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static String firstNonEmpty(String a, String b) {
        return a != null && !a.isEmpty() ? a : (b != null && !b.isEmpty() ? b : null);
    }

    private static boolean isEmpty(String s) {
        return s == null || s.isEmpty();
    }

    private static void addCandidate(List<String> out, String candidate) {
        if (candidate != null && !candidate.trim().isEmpty() && !out.contains(candidate)) {
            out.add(candidate);
        }
    }

    /** 解析后的 JS 导出标识(帧签名与 hint 共用)。 */
    static final class JsMethodRef {
        /** 相对文件路径(js: 逻辑串/路径退化格式才有)。 */
        final String file;
        /** 限定名(Class.method 形态的 Class 段),裸导出为 null。 */
        final String qualifier;
        /** 导出函数名或类方法名。 */
        final String name;
        /** 剥行号语义前的原文(exact 匹配用)。 */
        final String base;
        final Integer line;

        JsMethodRef(String file, String qualifier, String name, String base, Integer line) {
            this.file = file;
            this.qualifier = qualifier;
            this.name = name;
            this.base = base;
            this.line = line;
        }
    }
}
