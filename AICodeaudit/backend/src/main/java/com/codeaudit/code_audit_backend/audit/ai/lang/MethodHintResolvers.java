package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 补码 hint 解析 SPI 调度入口（双链路共享）。
 *
 * <p>{@link com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOrchestrator} 外循环与
 * {@link com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService} 内循环
 * 必须经此入口分流，禁止各写一套 if/else（设计文档 §15.1）。
 *
 * <p>注册序：Go → PHP → JavaScript → C# → Python → Java 兜底（hint 前缀或语言码优先匹配）。
 */
public final class MethodHintResolvers {

    private static final List<MethodHintResolver> RESOLVERS = Collections.unmodifiableList(Arrays.asList(
            new GoMethodHintResolverAdapter(),
            PhpMethodHintResolver.INSTANCE,
            JsMethodHintResolver.INSTANCE,
            CsharpMethodHintResolver.INSTANCE,
            PythonMethodHintResolver.INSTANCE,
            JavaMethodHintResolver.INSTANCE
    ));

    private MethodHintResolvers() {
    }

    public static CallChainFrame resolveFrame(String language, String methodHint,
                                              List<CallChainFrame> scope) {
        if (methodHint == null || methodHint.trim().isEmpty()) {
            return null;
        }
        String hint = methodHint.trim();
        MethodHintResolver resolver = select(language, hint);
        return resolver.resolveFrame(hint, scope);
    }

    /**
     * 归档回退候选；从 ctx 收集链上顶层类 FQN 后按语言分流。
     * Go / Java 变体生成与改造前双链路同序。
     */
    public static List<String> fallbackCandidates(String hint, CallChainAuditContext ctx) {
        if (hint == null || hint.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String language = ctx != null ? ctx.getLanguage() : null;
        MethodHintResolver resolver = select(language, hint.trim());
        return resolver.fallbackCandidates(hint.trim(), collectChainClassFqns(ctx));
    }

    // ── 链外按名查定义：hint → 定义引用（PHP / Python / Go，双链路共享） ─────────
    //
    // 帧解析（resolveFrame）只在链上找；模型点名的被调方不在链上时，要按名字去归档里找定义。
    // 这里把各种退化写法（带参数表、$this->、self::、裸 Go 签名）归一成「名字 + 文件 / 类 / 接收者提示」。

    /** 按名查定义用的解析结果；由 {@link #definitionRef} 产生。 */
    public static final class DefinitionRef {
        public enum Kind { METHOD, TYPE }

        public final String language;
        public final Kind kind;
        /** PHP：方法 / 函数名或类型简单名；Python：限定名（func / Class.method / Outer.Inner.method）；Go：函数名。 */
        public final String name;
        /** 文件路径提示，可空。 */
        public final String file;
        /** PHP：类简单名；Go：接收者类型名；其余为 null。 */
        public final String owner;
        /** Go：包路径提示，可空。 */
        public final String pkg;
        /** 行号提示，可空。 */
        public final Integer line;

        DefinitionRef(String language, Kind kind, String name, String file, String owner, String pkg, Integer line) {
            this.language = language;
            this.kind = kind;
            this.name = name;
            this.file = file;
            this.owner = owner;
            this.pkg = pkg;
            this.line = line;
        }

        /** 是否带了类名 / 接收者限定。 */
        public boolean isQualified() {
            return owner != null;
        }
    }

    private static final Set<String> SELF_LIKE = new LinkedHashSet<>(Arrays.asList("self", "static", "parent"));

    /**
     * 把模型回填的点名 hint 解析为定义引用，供按名查定义。
     *
     * <p>语言判定：hint 自带 {@code php:} / {@code python:} / {@code go:} 前缀时以该前缀为准（多语言制品里
     * 上下文语言与被点名项可以不同），否则按上下文语言分流。Java / JS / C# 不在按名查定义的范围（它们另有
     * 类源码整文件通道），返回 null。
     *
     * @return 形态不完整或不是脚本语言返回 null
     */
    public static DefinitionRef definitionRef(String language, String methodHint) {
        if (methodHint == null || methodHint.trim().isEmpty()) {
            return null;
        }
        String hint = methodHint.trim();
        if (hint.startsWith(AuditLanguageResolver.PYTHON_SIGNATURE_PREFIX)) {
            return pythonRef(hint);
        }
        if (hint.startsWith(AuditLanguageResolver.PHP_SIGNATURE_PREFIX)) {
            return phpRef(PhpMethodHintResolver.parse(hint), hint);
        }
        if (hint.startsWith("go:")) {
            return goRef(hint);
        }
        String normalized = normalizeDefinitionHint(hint);
        if (normalized == null) {
            return null;
        }
        MethodHintResolver resolver = select(language, normalized);
        if (resolver == PhpMethodHintResolver.INSTANCE) {
            return phpRef(PhpMethodHintResolver.parse(normalized), normalized);
        }
        if (resolver == PythonMethodHintResolver.INSTANCE) {
            return pythonRef(normalized);
        }
        if (resolver instanceof GoMethodHintResolverAdapter) {
            return goRef(normalized);
        }
        return null;
    }

    /**
     * 上下文语言或 hint 前缀是否属于脚本语言（Go / PHP / Python）——这些语言的类与函数不在
     * Java / C# 风格的类名 basename 索引里，涉及「是否存在」的结论只能以按名查定义的结果为准。
     */
    public static boolean isScriptLanguage(String language, String hint) {
        if (language != null) {
            String normalized = language.trim().toLowerCase(java.util.Locale.ROOT);
            if (AuditLanguageResolver.GO.equals(normalized) || AuditLanguageResolver.PHP.equals(normalized)
                    || AuditLanguageResolver.PYTHON.equals(normalized)) {
                return true;
            }
        }
        if (hint != null) {
            String trimmed = hint.trim();
            return trimmed.startsWith("go:") || trimmed.startsWith(AuditLanguageResolver.PHP_SIGNATURE_PREFIX)
                    || trimmed.startsWith(AuditLanguageResolver.PYTHON_SIGNATURE_PREFIX);
        }
        return false;
    }

    /** 退化写法归一：去参数表、去 {@code $this->} 调用形态、去 self / static / parent 限定、裸 Go 签名拆接收者。 */
    private static String normalizeDefinitionHint(String hint) {
        String s = hint;
        // 退化形态的完整签名：internal/service.Query func(string) string —— 参数表不属于名字
        int funcPart = s.indexOf(" func(");
        if (funcPart > 0) {
            s = s.substring(0, funcPart).trim();
        }
        // 裸 Go 签名：func (s *Store) Get(k string) string → (*Store).Get；func Query(sql string) → Query
        if (s.startsWith("func") && (s.length() == 4 || Character.isWhitespace(s.charAt(4)))) {
            String rest = s.substring(4).trim();
            if (rest.startsWith("(")) {
                int close = rest.indexOf(')');
                if (close > 0) {
                    String receiver = rest.substring(1, close).trim();
                    String[] parts = receiver.split("\\s+");
                    String type = parts[parts.length - 1];
                    if (type.startsWith("*")) {
                        type = type.substring(1);
                    }
                    int dot = type.lastIndexOf('.');
                    if (dot >= 0) {
                        type = type.substring(dot + 1);
                    }
                    return "(*" + type + ")." + leadingIdentifier(rest.substring(close + 1).trim());
                }
            } else {
                s = rest;
            }
        }
        int paren = s.indexOf('(');
        if (paren >= 0) {
            s = s.substring(0, paren).trim();
        }
        int arrow = s.lastIndexOf("->");
        if (arrow >= 0) {
            s = s.substring(arrow + 2).trim();
        }
        int separator = s.indexOf("::");
        if (separator >= 0 && SELF_LIKE.contains(s.substring(0, separator).trim().toLowerCase(java.util.Locale.ROOT))) {
            s = s.substring(separator + 2).trim();
        }
        if (s.startsWith("\\")) {
            // PHP 完全限定名
            s = s.substring(1);
        }
        if (s.startsWith("self.") || s.startsWith("cls.")) {
            s = s.substring(s.indexOf('.') + 1);
        }
        return s.isEmpty() ? null : s;
    }

    /** 串首标识符（到 {@code (} 或空白为止）。 */
    private static String leadingIdentifier(String s) {
        int end = 0;
        while (end < s.length() && (Character.isLetterOrDigit(s.charAt(end)) || s.charAt(end) == '_')) {
            end++;
        }
        return s.substring(0, end);
    }

    /** 具名定义才查得了：闭包（{closure:N}）、匿名类、带括号的残留都不是名字。 */
    private static boolean isNamedIdentifier(String name) {
        if (name.isEmpty()) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isLetterOrDigit(c) || c == '_' || c == '$' || c >= 0x80) {
                continue;
            }
            // 限定名分隔符：PHP 的 \ 与 ::、Python 的 .、Go 接收者的 .
            if (c == '\\' || c == ':' || c == '.') {
                continue;
            }
            return false;
        }
        return true;
    }

    private static DefinitionRef phpRef(PhpMethodHintResolver.PhpMethodRef ref, String hint) {
        if (ref == null || ref.method == null || !isNamedIdentifier(ref.method)) {
            return null;
        }
        boolean logical = hint.startsWith(AuditLanguageResolver.PHP_SIGNATURE_PREFIX);
        String method = ref.method;
        // 类提示只认 hint 里显式写出的类：php:file#Class::method（worker 的类限定 logicalId 形态）或退化格式
        // Class::method。解析器按文件名推的类（PSR-4 约定）不算——推错时会把真定义滤掉
        String clazz = null;
        int separator = method.indexOf("::");
        if (separator > 0 && separator < method.length() - 2) {
            clazz = method.substring(0, separator);
            method = method.substring(separator + 2);
        } else if (!logical && hint.contains("::")) {
            clazz = ref.clazz;
        }
        if (clazz != null && SELF_LIKE.contains(clazz.toLowerCase(java.util.Locale.ROOT))) {
            clazz = null;
        }
        DefinitionRef.Kind kind = DefinitionRef.Kind.METHOD;
        if (!logical && ref.file == null && !hint.contains("::")) {
            // 裸名：带命名空间分隔符的是类名；带点的是 Class.method 的误写
            int namespace = method.lastIndexOf('\\');
            if (namespace >= 0 && namespace < method.length() - 1) {
                kind = DefinitionRef.Kind.TYPE;
                method = method.substring(namespace + 1);
            } else {
                int dot = method.lastIndexOf('.');
                if (dot > 0 && dot < method.length() - 1) {
                    clazz = method.substring(0, dot);
                    method = method.substring(dot + 1);
                }
            }
        }
        return new DefinitionRef(AuditLanguageResolver.PHP, kind, method, ref.file, clazz, null, ref.line);
    }

    private static DefinitionRef pythonRef(String hint) {
        // 三种形态同一套拆法：python:file#Class.method、file#Class.method、Class.method
        String body = hint.startsWith(AuditLanguageResolver.PYTHON_SIGNATURE_PREFIX)
                ? hint.substring(AuditLanguageResolver.PYTHON_SIGNATURE_PREFIX.length()) : hint;
        int hash = body.indexOf('#');
        String file = hash >= 0 ? body.substring(0, hash) : null;
        String name = hash >= 0 ? body.substring(hash + 1) : body;
        if (name.isEmpty() || "file-scope".equals(name) || !isNamedIdentifier(name)) {
            // file-scope 是整文件逻辑 ID、lambda / 闭包没有名字：都不是可查的定义
            return null;
        }
        // 裸名字既可能是函数也可能是类：不在这里定类，由查定义一侧两种都查
        return new DefinitionRef(AuditLanguageResolver.PYTHON, DefinitionRef.Kind.METHOD, name, file, null, null, null);
    }

    private static DefinitionRef goRef(String hint) {
        String body = hint;
        if (!hint.startsWith("go:") && hint.contains(" func(")) {
            // 退化形态的完整签名：internal/service.Query func(string) string —— 逻辑串形态由解析器自己处理
            body = hint.substring(0, hint.indexOf(" func(")).trim();
        }
        GoMethodHintResolver.GoMethodRef ref = GoMethodHintResolver.parse(body);
        if (ref == null || ref.method == null || !isNamedIdentifier(ref.method)) {
            return null;
        }
        String receiver = ref.receiver == null ? null
                : ref.receiver.replace("(*", "").replace(")", "").trim();
        if (receiver != null && receiver.isEmpty()) {
            receiver = null;
        }
        return new DefinitionRef(AuditLanguageResolver.GO, DefinitionRef.Kind.METHOD, ref.method, null,
                receiver, ref.pkg, ref.line);
    }

    static MethodHintResolver select(String language, String hint) {
        for (MethodHintResolver resolver : RESOLVERS) {
            if (resolver.supports(language, hint)) {
                return resolver;
            }
        }
        return JavaMethodHintResolver.INSTANCE;
    }

    private static Set<String> collectChainClassFqns(CallChainAuditContext ctx) {
        Set<String> chainClassFqns = new LinkedHashSet<>();
        if (ctx == null) {
            return chainClassFqns;
        }
        List<CallChainFrame> allFrames = new ArrayList<>();
        if (ctx.getChainFrames() != null) {
            allFrames.addAll(ctx.getChainFrames());
        }
        if (ctx.getRelatedFrames() != null) {
            allFrames.addAll(ctx.getRelatedFrames());
        }
        for (CallChainFrame frame : allFrames) {
            if (frame == null) {
                continue;
            }
            String sig = frame.getLogicalSignature();
            if (sig != null && !sig.isEmpty()) {
                String fqn = JavaMethodHintResolver.classFqnFromSignature(sig);
                if (fqn != null && !fqn.isEmpty()) {
                    int dollar = fqn.indexOf('$');
                    chainClassFqns.add(dollar > 0 ? fqn.substring(0, dollar) : fqn);
                }
            }
        }
        return chainClassFqns;
    }

    /**
     * 将既有静态 {@link GoMethodHintResolver} 适配为 SPI；行为不变。
     */
    private static final class GoMethodHintResolverAdapter implements MethodHintResolver {
        @Override
        public boolean supports(String language, String hint) {
            return GoMethodHintResolver.isGoHint(hint)
                    || AuditLanguageResolver.GO.equals(language);
        }

        @Override
        public CallChainFrame resolveFrame(String methodHint, List<CallChainFrame> scope) {
            return GoMethodHintResolver.resolveFrame(methodHint, scope);
        }

        @Override
        public List<String> fallbackCandidates(String hint, Iterable<String> chainClassFqns) {
            return GoMethodHintResolver.fallbackCandidates(hint);
        }
    }
}
