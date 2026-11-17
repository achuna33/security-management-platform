package com.codeaudit.code_audit_backend.analysis;

import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Shared language normalization for project configuration and scan routing.
 */
public final class LanguageCodes {

    public static final String JAVA = "java";
    public static final String JAVA_SOURCE = "java源码";
    public static final String JAVA_BYTECODE = "java字节码";
    public static final String GO = "go";
    public static final String PHP = "php";
    /** JavaScript/TypeScript/Node.js 归一短码（多语言 AI 审计阶段五）。 */
    public static final String JAVASCRIPT = "javascript";
    public static final String CSHARP = "csharp";
    public static final String PYTHON = "python";
    /** C/C++ 归一短码（单引擎 CPP_SAST 同时覆盖两种方言）。 */
    public static final String CPP = "cpp";

    private static final List<String> JAVA_RULE_LANGUAGES = Collections.unmodifiableList(Arrays.asList(
            JAVA,
            "java source",
            "java-source",
            JAVA_SOURCE,
            "java bytecode",
            "java-bytecode",
            JAVA_BYTECODE,
            "all"
    ));
    private static final List<String> GO_RULE_LANGUAGES = Collections.unmodifiableList(Arrays.asList(
            GO, "golang", "go语言", "all"
    ));
    private static final List<String> PHP_RULE_LANGUAGES = Collections.unmodifiableList(Arrays.asList(
            PHP, "php语言", "all"
    ));
    private static final List<String> JS_RULE_LANGUAGES = Collections.unmodifiableList(Arrays.asList(
            JAVASCRIPT, "js", "nodejs", "node.js", "node", "typescript", "ts",
            "js语言", "javascript语言", "typescript语言", "all"
    ));
    private static final List<String> CSHARP_RULE_LANGUAGES = Collections.unmodifiableList(Arrays.asList(
            CSHARP, "cs", "c#", "csharp语言", "c#语言", ".net", "dotnet", "aspnet", "all"
    ));
    private static final List<String> PYTHON_RULE_LANGUAGES = Collections.unmodifiableList(Arrays.asList(
            PYTHON, "py", "python语言", "all"
    ));
    private static final List<String> CPP_RULE_LANGUAGES = Collections.unmodifiableList(Arrays.asList(
            CPP, "c", "c++", "cxx", "cc", "cplusplus", "c语言", "c++语言", "c/c++", "c/c++语言", "all"
    ));

    private LanguageCodes() {
    }

    public static String normalize(String language) {
        if (!StringUtils.hasText(language)) {
            return JAVA;
        }
        String raw = language.trim();
        String lower = raw.toLowerCase(Locale.ROOT);
        if ("go".equals(lower) || "golang".equals(lower) || "go语言".equals(lower)) {
            return GO;
        }
        if ("php".equals(lower) || "php语言".equals(lower) || "php源码".equals(lower)) {
            return PHP;
        }
        if ("javascript".equals(lower) || "js".equals(lower) || "nodejs".equals(lower)
                || "node.js".equals(lower) || "node".equals(lower) || "js语言".equals(lower)
                || "javascript语言".equals(lower) || "typescript".equals(lower) || "ts".equals(lower)
                || "typescript语言".equals(lower)) {
            return JAVASCRIPT;
        }
        if ("csharp".equals(lower) || "cs".equals(lower) || "c#".equals(lower)
                || "csharp语言".equals(lower) || "c#语言".equals(lower)
                || ".net".equals(lower) || "dotnet".equals(lower) || "aspnet".equals(lower)) {
            return CSHARP;
        }
        if ("python".equals(lower) || "py".equals(lower) || "python语言".equals(lower)) {
            return PYTHON;
        }
        if ("cpp".equals(lower) || "c".equals(lower) || "c++".equals(lower) || "cxx".equals(lower)
                || "cc".equals(lower) || "cplusplus".equals(lower) || "c语言".equals(lower)
                || "c++语言".equals(lower) || "c/c++".equals(lower) || "c/c++语言".equals(lower)
                || "c/c++源码".equals(lower)) {
            return CPP;
        }
        if ("java源码".equals(raw) || "java source".equals(lower) || "java-source".equals(lower)) {
            return JAVA_SOURCE;
        }
        if ("java字节码".equals(raw) || "java bytecode".equals(lower) || "java-bytecode".equals(lower)) {
            return JAVA_BYTECODE;
        }
        if ("java".equals(lower)) {
            return JAVA;
        }
        return lower;
    }

    public static boolean isGo(String language) {
        return GO.equals(normalize(language));
    }

    public static boolean isPhp(String language) {
        return PHP.equals(normalize(language));
    }

    public static boolean isJavaScript(String language) {
        return JAVASCRIPT.equals(normalize(language));
    }

    public static boolean isCsharp(String language) {
        return CSHARP.equals(normalize(language));
    }

    public static boolean isPython(String language) {
        return PYTHON.equals(normalize(language));
    }

    public static boolean isCpp(String language) {
        return CPP.equals(normalize(language));
    }

    public static boolean isJavaFamily(String language) {
        String normalized = normalize(language);
        return JAVA.equals(normalized)
                || JAVA_SOURCE.equals(normalized)
                || JAVA_BYTECODE.equals(normalized);
    }

    /**
     * Database language values compatible with a project scan. Shared rules explicitly use {@code all}.
     */
    public static List<String> compatibleRuleLanguages(String language) {
        String normalized = normalize(language);
        if (isJavaFamily(normalized)) {
            return JAVA_RULE_LANGUAGES;
        }
        if (GO.equals(normalized)) {
            return GO_RULE_LANGUAGES;
        }
        if (PHP.equals(normalized)) {
            return PHP_RULE_LANGUAGES;
        }
        if (JAVASCRIPT.equals(normalized)) {
            return JS_RULE_LANGUAGES;
        }
        if (CSHARP.equals(normalized)) {
            return CSHARP_RULE_LANGUAGES;
        }
        if (PYTHON.equals(normalized)) {
            return PYTHON_RULE_LANGUAGES;
        }
        if (CPP.equals(normalized)) {
            return CPP_RULE_LANGUAGES;
        }
        return Collections.unmodifiableList(Arrays.asList(normalized, "all"));
    }

    public static String displayName(String language) {
        String normalized = normalize(language);
        if (GO.equals(normalized)) {
            return "Go";
        }
        if (PHP.equals(normalized)) {
            return "PHP";
        }
        if (JAVASCRIPT.equals(normalized)) {
            return "JavaScript";
        }
        if (CSHARP.equals(normalized)) {
            return "C#";
        }
        if (PYTHON.equals(normalized)) {
            return "Python";
        }
        if (CPP.equals(normalized)) {
            return "C/C++";
        }
        if (JAVA_SOURCE.equals(normalized)) {
            return "Java源码";
        }
        if (JAVA_BYTECODE.equals(normalized)) {
            return "Java字节码";
        }
        if (JAVA.equals(normalized)) {
            return "Java";
        }
        return normalized;
    }
}
