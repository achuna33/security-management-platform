package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * PHP 补码点名的 hint 解析器(语言 SPI 的 PHP 实现)。
 *
 * <p>把模型回填的 requested_methods(完整 {@code php:} 逻辑串或退化格式)解析为链上帧,
 * 匹配矩阵与拒猜纪律见 docs/multi-language-dify-audit-dsl-design.md §6.2/§6.4:
 * exact 全串 → 文件+方法 → 类名+方法 → 方法/函数名(链上唯一);无法消歧时拒猜,
 * 由调用方返回引导(候选完整逻辑串),要求模型从「签名:」行原样复制。
 *
 * <p>PHP 引擎逻辑签名形态:{@code php:相对路径#方法或函数名},文件内同名方法不止一个时为
 * {@code php:相对路径#类名::方法名};兼容槽位旧形态 {@code php:相对路径#方法或函数名#行号}(行号段可缺省,
 * worker 不产出,仅模型退化填写时出现);
 * 退化格式:{@code 命名空间\类名::方法名}、{@code 类名::方法名}、文件级函数名、
 * {@code .php} 文件路径(文件路径不参与帧解析,仅经归档回退回传全文)。
 *
 * <p>与 Go 解析器相反,PHP 的类名/方法名/函数名比较不区分大小写(PHP 语言语义如此),
 * 文件路径比较区分大小写且支持尾部对齐(模型常给相对短路径)。
 */
public final class PhpMethodHintResolver implements MethodHintResolver {

    public static final PhpMethodHintResolver INSTANCE = new PhpMethodHintResolver();

    private static final String PHP_EXT = ".php";
    private static final String NS_SEPARATOR = "\\";

    private PhpMethodHintResolver() {
    }

    /** PHP hint:完整 php: 逻辑串,或含 {@code ::} 的类::方法退化格式。 */
    public static boolean isPhpHint(String hint) {
        if (hint == null) {
            return false;
        }
        String trimmed = hint.trim();
        return trimmed.startsWith(AuditLanguageResolver.PHP_SIGNATURE_PREFIX)
                || trimmed.contains("::");
    }

    @Override
    public boolean supports(String language, String hint) {
        return isPhpHint(hint)
                || AuditLanguageResolver.PHP.equals(language);
    }

    @Override
    public CallChainFrame resolveFrame(String methodHint, List<CallChainFrame> scope) {
        PhpMethodRef hint = parse(methodHint);
        if (hint == null || scope == null || scope.isEmpty()) {
            return null;
        }
        List<CallChainFrame> exact = new ArrayList<>();
        List<CallChainFrame> fileMethod = new ArrayList<>();
        List<CallChainFrame> classMethod = new ArrayList<>();
        List<CallChainFrame> methodOnly = new ArrayList<>();

        for (CallChainFrame frame : scope) {
            if (frame == null) {
                continue;
            }
            PhpMethodRef ref = frameRef(frame);
            if (ref == null) {
                continue;
            }
            if (hint.base.equals(ref.base)) {
                exact.add(frame);
                continue;
            }
            if (!identifierEquals(hint.method, ref.method)) {
                continue;
            }
            if (hint.file != null && fileCompatible(hint.file, ref.file)) {
                fileMethod.add(frame);
            } else if (hint.clazz != null && identifierEquals(hint.clazz, ref.clazz)) {
                classMethod.add(frame);
            } else if (hint.file == null && hint.clazz == null) {
                methodOnly.add(frame);
            }
        }
        // 同签名重复帧取最后一个(对齐 Go/Java exact 分支行为)
        if (!exact.isEmpty()) {
            return exact.get(exact.size() - 1);
        }
        CallChainFrame resolved = uniqueOrDisambiguateByLine(fileMethod, hint);
        if (resolved != null) {
            return resolved;
        }
        resolved = uniqueOrDisambiguateByLine(classMethod, hint);
        if (resolved != null) {
            return resolved;
        }
        return uniqueOrDisambiguateByLine(methodOnly, hint);
    }

    @Override
    public List<String> fallbackCandidates(String hint, Iterable<String> chainClassFqns) {
        List<String> out = new ArrayList<>();
        if (hint == null || hint.trim().isEmpty()) {
            return out;
        }
        String s = hint.trim();
        addCandidate(out, s);
        String noPrefix = s.startsWith(AuditLanguageResolver.PHP_SIGNATURE_PREFIX)
                ? s.substring(AuditLanguageResolver.PHP_SIGNATURE_PREFIX.length()) : null;
        String noLine = stripLineSegment(s);
        String bare = noPrefix != null ? stripLineSegment(noPrefix) : null;
        addCandidate(out, noPrefix);
        addCandidate(out, noLine);
        addCandidate(out, bare);
        return out;
    }

    /** 解析帧侧 PHP 引用:优先 php: 逻辑签名;php 上下文中无前缀帧退化为 方法名+文件/类名。 */
    static PhpMethodRef frameRef(CallChainFrame frame) {
        String sig = frame.getLogicalSignature();
        if (sig != null && sig.startsWith(AuditLanguageResolver.PHP_SIGNATURE_PREFIX)) {
            return parse(sig);
        }
        String method = frame.getMethodName();
        if (method == null || method.isEmpty()) {
            return null;
        }
        String file = firstNonEmpty(frame.getFile(), frame.getClassName());
        return new PhpMethodRef(file, classFromFile(file), method, null, null);
    }

    /**
     * 解析 PHP 逻辑签名或退化格式 hint。
     * 返回 null 表示形态不完整;{@link PhpMethodRef#method} 恒非空。
     */
    static PhpMethodRef parse(String raw) {
        if (raw == null) {
            return null;
        }
        String s = raw.trim();
        if (s.isEmpty()) {
            return null;
        }
        Integer line = null;
        String base = s;
        if (s.startsWith(AuditLanguageResolver.PHP_SIGNATURE_PREFIX)) {
            String[] parts = s.substring(AuditLanguageResolver.PHP_SIGNATURE_PREFIX.length()).split("#");
            if (parts.length < 2 || isEmpty(parts[0]) || isEmpty(parts[1])) {
                return null;
            }
            String file = parts[0];
            String method = parts[1];
            if (parts.length >= 3) {
                line = parseLine(parts[2]);
            }
            return new PhpMethodRef(file, classFromFile(file), method, base, line);
        }
        // 退化格式: ns\Class::method、Class::method、function_name、file.php[#method]。
        int sep = s.indexOf("::");
        if (sep >= 0) {
            String classPart = s.substring(0, sep);
            String methodPart = stripLineSegment(s.substring(sep + 2));
            if (classPart.isEmpty() || methodPart.isEmpty()) {
                return null;
            }
            String clazz = classPart.contains(NS_SEPARATOR)
                    ? classPart.substring(classPart.lastIndexOf(NS_SEPARATOR) + 1) : classPart;
            return new PhpMethodRef(null, clazz, methodPart, base, null);
        }
        // file.php#method[#line]:带扩展名的文件路径形态
        if (s.toLowerCase(Locale.ROOT).endsWith(PHP_EXT) && s.contains("#")) {
            String[] parts = s.split("#");
            if (parts.length >= 2 && !isEmpty(parts[1])) {
                return new PhpMethodRef(parts[0], classFromFile(parts[0]), parts[1], base, parseLineOrNull(parts));
            }
        }
        // 纯文件路径:无方法段,不参与帧解析(归档回退负责整文件回传)
        if (s.toLowerCase(Locale.ROOT).endsWith(PHP_EXT)) {
            return null;
        }
        // 文件级函数名或裸方法名
        if (s.contains(" ") || s.contains("(")) {
            return null;
        }
        return new PhpMethodRef(null, null, s, base, null);
    }

    /** 候选完整逻辑串(去重保序),用于「拒绝猜测 + 引导复制」文案。 */
    static List<String> candidatesFor(String methodHint, List<CallChainFrame> scope) {
        List<String> candidates = new ArrayList<>();
        PhpMethodRef hint = parse(methodHint);
        if (hint == null || scope == null) {
            return candidates;
        }
        for (CallChainFrame frame : scope) {
            PhpMethodRef ref = frameRef(frame);
            if (ref != null && identifierEquals(hint.method, ref.method)
                    && (hint.clazz == null || identifierEquals(hint.clazz, ref.clazz))) {
                String sig = frame.getLogicalSignature();
                if (sig != null && !sig.isEmpty()) {
                    candidates.add(sig);
                }
            }
        }
        return candidates;
    }

    private static CallChainFrame uniqueOrDisambiguateByLine(List<CallChainFrame> candidates,
                                                             PhpMethodRef hint) {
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

    /** PHP 类名/方法名/函数名不区分大小写;文件路径区分大小写。 */
    private static boolean identifierEquals(String left, String right) {
        return left != null && right != null && left.equalsIgnoreCase(right);
    }

    /** hint 的文件路径可能是完整路径或尾部若干段;按段边界尾部对齐帧的完整路径。 */
    private static boolean fileCompatible(String hintFile, String frameFile) {
        if (frameFile == null || frameFile.isEmpty()) {
            return false;
        }
        return frameFile.equals(hintFile) || frameFile.endsWith("/" + hintFile);
    }

    /** 从文件路径推导类名:UserController.php → UserController(PSR-4 约定,大小写不敏感比较兜底)。 */
    private static String classFromFile(String file) {
        if (file == null || file.isEmpty()) {
            return null;
        }
        String name = file;
        int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
        if (slash >= 0) {
            name = name.substring(slash + 1);
        }
        if (name.toLowerCase(Locale.ROOT).endsWith(PHP_EXT)) {
            name = name.substring(0, name.length() - PHP_EXT.length());
        }
        return name.isEmpty() ? null : name;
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

    private static Integer parseLineOrNull(String[] parts) {
        return parts.length >= 3 ? parseLine(parts[2]) : null;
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

    /** 解析后的 PHP 方法/函数标识(帧签名与 hint 共用)。 */
    static final class PhpMethodRef {
        /** 相对文件路径(php: 逻辑串/文件退化格式才有)。 */
        final String file;
        /** 文件基名推导的类名(PSR-4)或退化格式的末段类名。 */
        final String clazz;
        /** 方法名或文件级函数名。 */
        final String method;
        /** 剥行号语义前的原文(exact 匹配用,保留原始大小写)。 */
        final String base;
        final Integer line;

        PhpMethodRef(String file, String clazz, String method, String base, Integer line) {
            this.file = file;
            this.clazz = clazz;
            this.method = method;
            this.base = base;
            this.line = line;
        }
    }
}
