package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.ArrayList;
import java.util.List;

/**
 * Java 补码点名 hint 解析器（语言 SPI 的 Java 实现）。
 *
 * <p>匹配矩阵从 {@code CallChainAuditContext} 原位迁出，行为保持字节级一致：
 * exact 签名 → 类.方法 → 内部类/$ 包围 → 无包简单类名 → 方法名唯一。
 */
public final class JavaMethodHintResolver implements MethodHintResolver {

    public static final JavaMethodHintResolver INSTANCE = new JavaMethodHintResolver();

    private JavaMethodHintResolver() {
    }

    @Override
    public boolean supports(String language, String hint) {
        // Java 为默认承接者：非 Go/PHP hint、非 Go/PHP 上下文均走此实现（含未知语言降级）。
        if (hint != null && (GoMethodHintResolver.isGoHint(hint) || PhpMethodHintResolver.isPhpHint(hint))) {
            return false;
        }
        return !AuditLanguageResolver.GO.equals(language)
                && !AuditLanguageResolver.PHP.equals(language);
    }

    @Override
    public CallChainFrame resolveFrame(String methodHint, List<CallChainFrame> scope) {
        if (methodHint == null || methodHint.trim().isEmpty() || scope == null || scope.isEmpty()) {
            return null;
        }
        String hint = methodHint.trim();
        String requestedClassName = classNameFromMethodHint(hint);
        String requestedMethodName = methodNameFromMethodHint(hint);

        List<CallChainFrame> exact = new ArrayList<>();
        List<CallChainFrame> classMethod = new ArrayList<>();
        List<CallChainFrame> nestedClassMethod = new ArrayList<>();
        List<CallChainFrame> simpleClassMatch = new ArrayList<>();
        List<CallChainFrame> methodOnly = new ArrayList<>();

        for (CallChainFrame frame : scope) {
            if (matchesSignature(hint, frame.getLogicalSignature())
                    || matchesSignature(hint, frame.getNormalizedSignature())) {
                exact.add(frame);
            }
            String cm = frame.getClassName() != null && frame.getMethodName() != null
                    ? frame.getClassName() + "." + frame.getMethodName() : null;
            if (cm != null && (hint.equals(cm) || hint.endsWith("." + frame.getMethodName()))) {
                if (hint.equals(cm) || hint.contains(frame.getClassName())) {
                    classMethod.add(frame);
                }
            }
            if (requestedClassName != null && requestedMethodName != null
                    && requestedMethodName.equals(frame.getMethodName())
                    && isSameOrEnclosingClass(requestedClassName, frame)) {
                nestedClassMethod.add(frame);
            }
            if (requestedClassName != null && requestedMethodName != null
                    && requestedMethodName.equals(frame.getMethodName())
                    && simpleClassNameMatches(requestedClassName, frame)) {
                simpleClassMatch.add(frame);
            }
            if (frame.getMethodName() != null && frame.getMethodName().equals(hint)) {
                methodOnly.add(frame);
            }
        }
        if (exact.size() == 1) {
            return exact.get(0);
        }
        if (exact.size() > 1) {
            return exact.get(exact.size() - 1);
        }
        if (classMethod.size() == 1) {
            return classMethod.get(0);
        }
        if (nestedClassMethod.size() == 1) {
            return nestedClassMethod.get(0);
        }
        if (simpleClassMatch.size() == 1) {
            return simpleClassMatch.get(0);
        }
        if (methodOnly.size() == 1) {
            return methodOnly.get(0);
        }
        return null;
    }

    @Override
    public List<String> fallbackCandidates(String hint, Iterable<String> chainClassFqns) {
        List<String> candidates = new ArrayList<>();
        if (hint == null || hint.trim().isEmpty()) {
            return candidates;
        }
        candidates.add(hint);

        String hintNoParams = hint.contains("(") ? hint.substring(0, hint.indexOf('(')) : hint;
        String params = hint.contains("(") ? hint.substring(hint.indexOf('(')) : "";
        String[] parts = hintNoParams.split("\\.");
        if (parts.length < 2) {
            return candidates;
        }
        String methodName = parts[parts.length - 1];
        String innerClassName = parts[parts.length - 2];

        if (chainClassFqns != null && innerClassName != null && !innerClassName.isEmpty()
                && !innerClassName.contains(".")) {
            for (String outerFqn : chainClassFqns) {
                if (outerFqn == null || outerFqn.isEmpty()) {
                    continue;
                }
                String simpleName = outerFqn.contains(".")
                        ? outerFqn.substring(outerFqn.lastIndexOf('.') + 1) : outerFqn;
                if (simpleName.equals(innerClassName) || simpleName.equals(innerClassName + "Impl")) {
                    String fqVariant = outerFqn + "." + methodName + params;
                    if (!candidates.contains(fqVariant)) {
                        candidates.add(fqVariant);
                    }
                }
            }
            for (String outerFqn : chainClassFqns) {
                if (outerFqn == null || outerFqn.isEmpty()) {
                    continue;
                }
                String innerVariant = outerFqn + "$" + innerClassName + "." + methodName + params;
                if (!candidates.contains(innerVariant)) {
                    candidates.add(innerVariant);
                }
                if (parts.length >= 3) {
                    StringBuilder nestedInner = new StringBuilder(outerFqn);
                    for (int i = parts.length - 2; i >= 1; i--) {
                        nestedInner.insert(outerFqn.length(), "$" + parts[i]);
                    }
                    String deepVariant = nestedInner + "." + methodName + params;
                    if (!candidates.contains(deepVariant)) {
                        candidates.add(deepVariant);
                    }
                }
            }
        }
        return candidates;
    }

    private static boolean isSameOrEnclosingClass(String requestedClassName, CallChainFrame frame) {
        if (frame == null) {
            return false;
        }
        return isSameOrEnclosingClassName(requestedClassName, frame.getClassName())
                || isSameOrEnclosingClassName(requestedClassName,
                classFqnFromSignature(frame.getLogicalSignature()));
    }

    private static boolean isSameOrEnclosingClassName(String requestedClassName, String frameClassName) {
        if (requestedClassName == null || frameClassName == null) {
            return false;
        }
        return requestedClassName.equals(frameClassName)
                || requestedClassName.startsWith(frameClassName + "$")
                || frameClassName.startsWith(requestedClassName + "$");
    }

    private static boolean simpleClassNameMatches(String requestedClassName, CallChainFrame frame) {
        if (requestedClassName == null || requestedClassName.contains(".") || frame == null) {
            return false;
        }
        String frameClass = frame.getClassName();
        if (frameClass != null && simpleNameOf(frameClass).equals(requestedClassName)) {
            return true;
        }
        String fromSig = classFqnFromSignature(frame.getLogicalSignature());
        return fromSig != null && simpleNameOf(fromSig).equals(requestedClassName);
    }

    /** 与 ProjectArchiveSession.classFqnFromSignature 对等（包可见，此处自持副本）。 */
    static String classFqnFromSignature(String sig) {
        if (sig == null || !sig.contains(".")) {
            return null;
        }
        int lastDot = sig.lastIndexOf('.');
        int paren = sig.indexOf('(');
        if (paren > lastDot) {
            return sig.substring(0, lastDot);
        }
        return null;
    }

    private static String simpleNameOf(String fqn) {
        int dollar = fqn.indexOf('$');
        String base = dollar > 0 ? fqn.substring(0, dollar) : fqn;
        int dot = base.lastIndexOf('.');
        return dot >= 0 ? base.substring(dot + 1) : base;
    }

    private static String classNameFromMethodHint(String hint) {
        int paren = hint.indexOf('(');
        int boundary = paren >= 0 ? paren : hint.length();
        int lastDot = hint.lastIndexOf('.', boundary - 1);
        return lastDot > 0 ? hint.substring(0, lastDot) : null;
    }

    private static String methodNameFromMethodHint(String hint) {
        int paren = hint.indexOf('(');
        int boundary = paren >= 0 ? paren : hint.length();
        int lastDot = hint.lastIndexOf('.', boundary - 1);
        return lastDot >= 0 && lastDot + 1 < boundary ? hint.substring(lastDot + 1, boundary) : null;
    }

    private static boolean matchesSignature(String hint, String signature) {
        return signature != null && signature.equals(hint);
    }
}
