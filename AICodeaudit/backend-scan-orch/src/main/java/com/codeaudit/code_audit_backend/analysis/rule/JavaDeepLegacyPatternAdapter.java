package com.codeaudit.code_audit_backend.analysis.rule;

import org.springframework.util.StringUtils;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class JavaDeepLegacyPatternAdapter {

    private static final Pattern JVM_METHOD = Pattern.compile(
            "^(?:MethodInsn:\\s*\\d+\\s+)?"
                    + "([A-Za-z_$][A-Za-z0-9_$]*(?:[./][A-Za-z_$][A-Za-z0-9_$]*)*)"
                    + "\\.([A-Za-z_$][A-Za-z0-9_$]*|<init>|)\\s*:?[ ]*"
                    + "(\\([^)]*\\)(?:\\[*(?:[VZBCDFIJS]|L[A-Za-z0-9_$/.$]+;))?)$");

    private JavaDeepLegacyPatternAdapter() {
    }

    static AdaptedPattern adapt(String rawPattern) {
        if (!StringUtils.hasText(rawPattern)) {
            return null;
        }
        String original = rawPattern.trim();
        Matcher matcher = JVM_METHOD.matcher(original);
        if (!matcher.matches() || !isJvmDescriptor(matcher.group(3))) {
            return null;
        }
        String owner = matcher.group(1).replace('/', '.');
        String method = matcher.group(2);
        boolean constructor = !StringUtils.hasText(method) || "<init>".equals(method);
        if (constructor) {
            method = "<init>";
        }
        String simpleOwner = simpleName(owner);
        String sourcePattern = constructor
                ? constructorPattern(simpleOwner)
                : invocationPattern(owner, simpleOwner, method);
        return new AdaptedPattern(original, owner, method, matcher.group(3), constructor, sourcePattern);
    }

    private static boolean isJvmDescriptor(String descriptor) {
        if (!StringUtils.hasText(descriptor) || descriptor.charAt(0) != '(') {
            return false;
        }
        int close = descriptor.indexOf(')');
        if (close < 1) {
            return false;
        }
        String parameters = descriptor.substring(1, close);
        String returnType = descriptor.substring(close + 1);
        int offset = 0;
        while (offset < parameters.length()) {
            offset = consumeType(parameters, offset, false);
            if (offset < 0) {
                return false;
            }
        }
        return returnType.isEmpty() || consumeType(returnType, 0, true) == returnType.length();
    }

    private static int consumeType(String descriptor, int offset, boolean allowVoid) {
        if (descriptor == null || offset < 0 || offset >= descriptor.length()) {
            return -1;
        }
        int current = offset;
        while (current < descriptor.length() && descriptor.charAt(current) == '[') {
            current++;
        }
        if (current >= descriptor.length()) {
            return -1;
        }
        char kind = descriptor.charAt(current);
        if ("ZBCDFIJS".indexOf(kind) >= 0) {
            return current + 1;
        }
        if (kind == 'V') {
            return allowVoid && current == offset ? current + 1 : -1;
        }
        if (kind != 'L') {
            return -1;
        }
        int semicolon = descriptor.indexOf(';', current + 1);
        if (semicolon <= current + 1) {
            return -1;
        }
        String className = descriptor.substring(current + 1, semicolon);
        return className.matches("[A-Za-z0-9_$/.$]+") ? semicolon + 1 : -1;
    }

    private static String constructorPattern(String simpleOwner) {
        return "\\bnew\\s+(?:[A-Za-z_$][A-Za-z0-9_$]*\\s*\\.\\s*)*"
                + Pattern.quote(simpleOwner)
                + "\\s*\\(";
    }

    private static String invocationPattern(String owner, String simpleOwner, String method) {
        if ("java.lang.Runtime".equals(owner) && "exec".equals(method)) {
            return "(?:\\bRuntime\\s*\\.\\s*getRuntime\\s*\\(\\s*\\)|"
                    + "\\b[A-Za-z_$][A-Za-z0-9_$]*\\b)\\s*\\.\\s*exec\\s*\\(";
        }
        return "(?:\\b"
                + Pattern.quote(simpleOwner)
                + "\\b|\\b[A-Za-z_$][A-Za-z0-9_$]*\\b)\\s*\\.\\s*"
                + Pattern.quote(method)
                + "\\s*\\(";
    }

    private static String simpleName(String owner) {
        int dot = owner.lastIndexOf('.');
        return dot >= 0 ? owner.substring(dot + 1) : owner;
    }

    static final class AdaptedPattern {
        private final String originalPattern;
        private final String owner;
        private final String method;
        private final String descriptor;
        private final boolean constructor;
        private final String sourcePattern;

        private AdaptedPattern(String originalPattern,
                               String owner,
                               String method,
                               String descriptor,
                               boolean constructor,
                               String sourcePattern) {
            this.originalPattern = originalPattern;
            this.owner = owner;
            this.method = method;
            this.descriptor = descriptor;
            this.constructor = constructor;
            this.sourcePattern = sourcePattern;
        }

        String getOriginalPattern() {
            return originalPattern;
        }

        String getOwner() {
            return owner;
        }

        String getMethod() {
            return method;
        }

        String getDescriptor() {
            return descriptor;
        }

        boolean isConstructor() {
            return constructor;
        }

        String getSourcePattern() {
            return sourcePattern;
        }
    }
}
