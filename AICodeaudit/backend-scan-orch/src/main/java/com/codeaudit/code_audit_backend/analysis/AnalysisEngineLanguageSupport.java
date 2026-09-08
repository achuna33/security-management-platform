package com.codeaudit.code_audit_backend.analysis;

import org.springframework.util.StringUtils;

/**
 * Central language-to-engine compatibility guard.
 */
public final class AnalysisEngineLanguageSupport {

    private AnalysisEngineLanguageSupport() {
    }

    public static String defaultEngineForLanguage(String language) {
        if (LanguageCodes.isGo(language)) {
            return AnalysisEngineCodes.GO_DEEP;
        }
        if (LanguageCodes.isPhp(language)) {
            return AnalysisEngineCodes.PHP_SAST;
        }
        return AnalysisEngineCodes.INTERNAL;
    }

    public static String resolveEngineForLanguage(String requestedEngine, String language) {
        String normalizedEngine = StringUtils.hasText(requestedEngine)
                ? AnalysisEngineCodes.normalize(requestedEngine)
                : defaultEngineForLanguage(language);
        if (LanguageCodes.isPhp(language) && AnalysisEngineCodes.isInternalFast(normalizedEngine)) {
            return AnalysisEngineCodes.PHP_SAST;
        }
        assertSupported(normalizedEngine, language);
        return normalizedEngine;
    }

    public static void assertSupported(String engine, String language) {
        if (!supports(engine, language)) {
            throw new IllegalArgumentException("当前语言 "
                    + LanguageCodes.displayName(language)
                    + " 不支持扫描引擎 "
                    + displayEngine(engine));
        }
    }

    public static boolean supports(String engine, String language) {
        String normalizedEngine = AnalysisEngineCodes.normalize(engine);
        if (AnalysisEngineCodes.isAiMem(normalizedEngine)) {
            return true;
        }
        if (LanguageCodes.isGo(language)) {
            return AnalysisEngineCodes.GO_DEEP.equals(normalizedEngine)
                    || AnalysisEngineCodes.CODEQL.equals(normalizedEngine);
        }
        if (LanguageCodes.isPhp(language)) {
            return AnalysisEngineCodes.PHP_SAST.equals(normalizedEngine);
        }
        if (LanguageCodes.isJavaFamily(language)) {
            return AnalysisEngineCodes.INTERNAL.equals(normalizedEngine)
                    || AnalysisEngineCodes.INTERNAL_FAST.equals(normalizedEngine)
                    || AnalysisEngineCodes.CODEQL.equals(normalizedEngine)
                    || AnalysisEngineCodes.JAVA_DEEP.equals(normalizedEngine);
        }
        return false;
    }

    public static String displayEngine(String engine) {
        String normalizedEngine = AnalysisEngineCodes.normalize(engine);
        if (AnalysisEngineCodes.CODEQL.equals(normalizedEngine)) {
            return "CodeQL";
        }
        if (AnalysisEngineCodes.JAVA_DEEP.equals(normalizedEngine)) {
            return "Java 高精度引擎";
        }
        if (AnalysisEngineCodes.GO_DEEP.equals(normalizedEngine)) {
            return "Go 高精度引擎";
        }
        if (AnalysisEngineCodes.PHP_SAST.equals(normalizedEngine)) {
            return "PHP 内置引擎";
        }
        if (AnalysisEngineCodes.AI_MEM.equals(normalizedEngine)) {
            return "AI 技能引擎";
        }
        if (AnalysisEngineCodes.INTERNAL.equals(normalizedEngine)
                || AnalysisEngineCodes.INTERNAL_FAST.equals(normalizedEngine)) {
            return "默认引擎";
        }
        return normalizedEngine;
    }
}
