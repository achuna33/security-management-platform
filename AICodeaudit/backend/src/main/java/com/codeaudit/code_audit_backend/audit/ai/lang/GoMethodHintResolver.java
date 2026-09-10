package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Go 补码点名的 hint 解析器(语言 SPI 的 Go 实现)。
 *
 * <p>把模型回填的 requested_methods(完整 {@code go:} 逻辑串或退化格式)解析为链上帧,
 * 匹配矩阵与拒猜纪律见 docs/multi-language-dify-audit-dsl-design.md §6.2:
 * exact 全串 → 包+接收者+方法 → 接收者+方法 → 方法名(链上唯一);无法消歧时拒猜,
 * 由调用方返回引导(候选完整逻辑串),要求模型从「签名:」行原样复制。
 *
 * <p>Go worker 逻辑签名形态:{@code go:<package>#<Recv.>Name func(<params>) <results>};
 * 调用点变体带 {@code @L<line>} 后缀;未解析调用为 {@code go:pkg#<unresolved:hash>}。
 * 退化格式:{@code pkg/path.Recv.M}、{@code Recv.M}、{@code M}、{@code (*Recv).M}。
 */
public final class GoMethodHintResolver {

    private static final Pattern LINE_SUFFIX = Pattern.compile("@L(\\d+)$");
    private static final Pattern POINTER_METHOD = Pattern.compile("^\\(\\*([A-Za-z0-9_]+)\\)\\.([A-Za-z0-9_]+)$");

    private GoMethodHintResolver() {
    }

    public static boolean isGoHint(String hint) {
        return hint != null && hint.trim().startsWith("go:");
    }

    /**
     * 解析 hint 为链上帧;miss 或歧义拒猜返回 null。
     * 歧义候选可用 {@link #candidatesFor(String, List)} 生成引导文案。
     */
    public static CallChainFrame resolveFrame(String methodHint, List<CallChainFrame> scope) {
        GoMethodRef hint = parse(methodHint);
        if (hint == null || scope == null || scope.isEmpty()) {
            return null;
        }
        List<CallChainFrame> exact = new ArrayList<>();
        List<CallChainFrame> pkgRecvMethod = new ArrayList<>();
        List<CallChainFrame> recvMethod = new ArrayList<>();
        List<CallChainFrame> methodOnly = new ArrayList<>();

        for (CallChainFrame frame : scope) {
            if (frame == null || !AuditLanguageResolver.isGoSignature(frame.getLogicalSignature())) {
                continue;
            }
            GoMethodRef ref = parse(frame.getLogicalSignature());
            if (ref == null) {
                continue;
            }
            if (hint.base.equals(ref.base)) {
                exact.add(frame);
                continue;
            }
            if (!hint.method.equals(ref.method)) {
                continue;
            }
            if (hint.pkg != null && pkgCompatible(hint.pkg, ref.pkg)
                    && ((hint.receiver != null && receiverEquals(hint.receiver, ref.receiver))
                        || (hint.receiver == null && ref.receiver == null))) {
                pkgRecvMethod.add(frame);
            } else if (hint.receiver != null && receiverEquals(hint.receiver, ref.receiver)
                    && (hint.pkg == null || !pkgCompatible(hint.pkg, ref.pkg) || ref.receiver != null)) {
                recvMethod.add(frame);
            } else if (hint.receiver == null && hint.pkg == null) {
                methodOnly.add(frame);
            }
        }
        // 同签名重复帧取最后一个(对齐 Java exact 分支行为)
        if (!exact.isEmpty()) {
            return exact.get(exact.size() - 1);
        }
        CallChainFrame resolved = uniqueOrDisambiguateByLine(pkgRecvMethod, hint);
        if (resolved != null) {
            return resolved;
        }
        resolved = uniqueOrDisambiguateByLine(recvMethod, hint);
        if (resolved != null) {
            return resolved;
        }
        return uniqueOrDisambiguateByLine(methodOnly, hint);
    }

    /**
     * 歧义/miss 时的候选完整逻辑串(去重保序),用于「拒绝猜测 + 引导复制」文案。
     */
    public static List<String> candidatesFor(String methodHint, List<CallChainFrame> scope) {
        List<String> candidates = new ArrayList<>();
        GoMethodRef hint = parse(methodHint);
        if (hint == null || scope == null) {
            return candidates;
        }
        for (CallChainFrame frame : scope) {
            if (frame == null || !AuditLanguageResolver.isGoSignature(frame.getLogicalSignature())) {
                continue;
            }
            GoMethodRef ref = parse(frame.getLogicalSignature());
            if (ref != null && hint.method.equals(ref.method)
                    && (hint.receiver == null || receiverEquals(hint.receiver, ref.receiver))) {
                candidates.add(frame.getLogicalSignature());
            }
        }
        return candidates;
    }

    /**
     * Go hint 的归档回退候选变体:原始串、剥 {@code @L} 行号、剥 {@code func(...)} 段、
     * 剥 {@code go:} 前缀、指针接收者归一({@code (*T).M} → {@code T.M})。
     * 与 Java 的 {@code buildFallbackSignatureCandidates} 互斥使用:
     * Go 上下文不做大小写变体(Go 标识符大小写敏感,变体会引入误匹配)。
     */
    public static List<String> fallbackCandidates(String hint) {
        List<String> out = new ArrayList<>();
        if (hint == null || hint.trim().isEmpty()) {
            return out;
        }
        Set<String> seen = new LinkedHashSet<>();
        String s = hint.trim();
        addCandidate(seen, out, s);

        String noLine = s;
        Matcher lineMatcher = LINE_SUFFIX.matcher(s);
        if (lineMatcher.find()) {
            noLine = s.substring(0, lineMatcher.start()).trim();
            addCandidate(seen, out, noLine);
        }
        String noFunc = stripFuncPart(noLine);
        addCandidate(seen, out, noFunc);

        if (noLine.startsWith("go:")) {
            addCandidate(seen, out, noLine.substring(3));
        }
        if (noFunc.startsWith("go:")) {
            addCandidate(seen, out, noFunc.substring(3));
        }
        GoMethodRef ref = parse(s);
        if (ref != null && ref.pkg != null && ref.receiver != null && ref.method != null) {
            String normalizedReceiver = normalizeReceiver(ref.receiver);
            if (!normalizedReceiver.equals(ref.receiver)) {
                addCandidate(seen, out, "go:" + ref.pkg + "#" + normalizedReceiver + "." + ref.method);
            }
        }
        return out;
    }

    /**
     * 解析 Go 逻辑签名或退化格式 hint。
     * 返回 null 表示形态不完整;{@link GoMethodRef#method} 恒非空。
     */
    static GoMethodRef parse(String raw) {
        if (raw == null) {
            return null;
        }
        String s = raw.trim();
        if (s.isEmpty()) {
            return null;
        }
        Integer line = null;
        Matcher lineMatcher = LINE_SUFFIX.matcher(s);
        if (lineMatcher.find()) {
            try {
                line = Integer.valueOf(lineMatcher.group(1));
            } catch (NumberFormatException ignored) {
                line = null;
            }
            s = s.substring(0, lineMatcher.start()).trim();
        }
        if (s.isEmpty()) {
            return null;
        }
        String base = s;
        String pkg = null;
        String receiver = null;
        String method = null;
        if (s.startsWith("go:")) {
            int hash = s.indexOf('#');
            if (hash < 0) {
                return null;
            }
            pkg = s.substring(3, hash);
            String rest = s.substring(hash + 1);
            int funcIdx = rest.indexOf(" func(");
            String ident = funcIdx >= 0 ? rest.substring(0, funcIdx) : rest;
            int dot = ident.lastIndexOf('.');
            if (dot >= 0) {
                receiver = ident.substring(0, dot);
                method = ident.substring(dot + 1);
            } else {
                method = ident;
            }
        } else {
            Matcher pointer = POINTER_METHOD.matcher(s);
            if (pointer.matches()) {
                receiver = pointer.group(1);
                method = pointer.group(2);
            } else {
                // 退化格式:pkg/path.Recv.M、a.b.Recv.M、Recv.M、pkg/func、M。
                // Go 包路径可含 '/' 与 '.',不能按整段 split:从右固定切出 method 与
                // receiver 两段,其余整体作为包前缀;前缀含 '/' 时视为包路径(接收者
                // 类型名不含 '/'),对应包级函数退化格式。
                int paren = identParenIndex(s);
                String identPart = paren >= 0 ? s.substring(0, paren) : s;
                if (identPart.isEmpty() || identPart.startsWith(".") || identPart.endsWith(".")) {
                    return null;
                }
                int dot1 = identPart.lastIndexOf('.');
                if (dot1 < 0) {
                    method = identPart;
                } else {
                    method = identPart.substring(dot1 + 1);
                    int dot2 = identPart.lastIndexOf('.', dot1 - 1);
                    if (dot2 >= 0) {
                        receiver = identPart.substring(dot2 + 1, dot1);
                        pkg = identPart.substring(0, dot2);
                    } else {
                        String candidate = identPart.substring(0, dot1);
                        if (candidate.contains("/")) {
                            pkg = candidate;
                        } else {
                            receiver = candidate;
                        }
                    }
                }
            }
        }
        if (method == null || method.isEmpty()) {
            return null;
        }
        return new GoMethodRef(pkg, receiver, method, base, line);
    }

    private static CallChainFrame uniqueOrDisambiguateByLine(List<CallChainFrame> candidates,
                                                             GoMethodRef hint) {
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

    /** CallChainFrame.line 为字符串属性(来自调用图 properties),按数值比较。 */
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

    /** 退化格式中参数段的起始 '('(go: 分支用 " func(" 标记,退化格式取首个 '(')。 */
    private static int identParenIndex(String s) {
        return s.indexOf('(');
    }

    /** hint 的包路径可能是完整包或末尾若干段;按段边界对齐帧的完整包路径。 */
    private static boolean pkgCompatible(String hintPkg, String framePkg) {
        if (framePkg == null || hintPkg.isEmpty()) {
            return false;
        }
        return framePkg.equals(hintPkg)
                || framePkg.endsWith("." + hintPkg)
                || framePkg.endsWith("/" + hintPkg);
    }

    private static boolean receiverEquals(String left, String right) {
        if (left == null || right == null) {
            return false;
        }
        return normalizeReceiver(left).equals(normalizeReceiver(right));
    }

    /** 帧侧/hint 侧的接收者可能带指针形态((*T) 与 T),比较与候选生成前统一归一。 */
    private static String normalizeReceiver(String receiver) {
        return receiver.replace("(*", "").replace(")", "").trim();
    }

    private static String stripFuncPart(String s) {
        int funcIdx = s.indexOf(" func(");
        return funcIdx >= 0 ? s.substring(0, funcIdx).trim() : s;
    }

    private static void addCandidate(Set<String> seen, List<String> out, String candidate) {
        if (candidate != null && !candidate.trim().isEmpty() && seen.add(candidate)) {
            out.add(candidate);
        }
    }

    /** 解析后的 Go 方法标识(帧签名与 hint 共用)。 */
    static final class GoMethodRef {
        final String pkg;
        final String receiver;
        final String method;
        /** 剥行号后的原文(exact 匹配用)。 */
        final String base;
        final Integer line;

        GoMethodRef(String pkg, String receiver, String method, String base, Integer line) {
            this.pkg = pkg;
            this.receiver = receiver;
            this.method = method;
            this.base = base;
            this.line = line;
        }
    }
}
