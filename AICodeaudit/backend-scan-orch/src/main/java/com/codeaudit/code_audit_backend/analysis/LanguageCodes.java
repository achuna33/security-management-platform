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
        if ("php".equals(lower) || "php语言".equals(lower)) {
            return PHP;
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
