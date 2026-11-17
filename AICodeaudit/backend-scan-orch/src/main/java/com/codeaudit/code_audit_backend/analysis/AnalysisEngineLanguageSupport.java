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
        if (LanguageCodes.isJavaScript(language)) {
            return AnalysisEngineCodes.NODE_SAST;
        }
        if (LanguageCodes.isCsharp(language)) {
            return AnalysisEngineCodes.CSHARP_SAST;
        }
        if (LanguageCodes.isPython(language)) {
            return AnalysisEngineCodes.PYTHON_SAST;
        }
        if (LanguageCodes.isCpp(language)) {
            return AnalysisEngineCodes.CPP_SAST;
        }
        return AnalysisEngineCodes.INTERNAL;
    }

    /**
     * M3/TODO-098：单语言引擎 → 语言域反查（polyglot fan-out 任务的语言解析）。
     * 多语言引擎（INTERNAL/CODEQL/JAVA_DEEP/AI_MEM）返回 null（语言仍取项目主语言）。
     */
    public static String languageForEngine(String engine) {
        String normalizedEngine = AnalysisEngineCodes.normalize(engine);
        if (AnalysisEngineCodes.PHP_SAST.equals(normalizedEngine)) {
            return LanguageCodes.PHP;
        }
        if (AnalysisEngineCodes.NODE_SAST.equals(normalizedEngine)) {
            return LanguageCodes.JAVASCRIPT;
        }
        if (AnalysisEngineCodes.CSHARP_SAST.equals(normalizedEngine)) {
            return LanguageCodes.CSHARP;
        }
        if (AnalysisEngineCodes.PYTHON_SAST.equals(normalizedEngine)) {
            return LanguageCodes.PYTHON;
        }
        if (AnalysisEngineCodes.CPP_SAST.equals(normalizedEngine)) {
            return LanguageCodes.CPP;
        }
        if (AnalysisEngineCodes.GO_DEEP.equals(normalizedEngine)) {
            return LanguageCodes.GO;
        }
        return null;
    }

    public static String resolveEngineForLanguage(String requestedEngine, String language) {
        String normalizedEngine = StringUtils.hasText(requestedEngine)
                ? AnalysisEngineCodes.normalize(requestedEngine)
                : defaultEngineForLanguage(language);
        if (LanguageCodes.isPhp(language) && AnalysisEngineCodes.isInternalFast(normalizedEngine)) {
            return AnalysisEngineCodes.PHP_SAST;
        }
        if (LanguageCodes.isJavaScript(language) && AnalysisEngineCodes.isInternalFast(normalizedEngine)) {
            return AnalysisEngineCodes.NODE_SAST;
        }
        if (LanguageCodes.isCsharp(language) && AnalysisEngineCodes.isInternalFast(normalizedEngine)) {
            return AnalysisEngineCodes.CSHARP_SAST;
        }
        if (LanguageCodes.isPython(language) && AnalysisEngineCodes.isInternalFast(normalizedEngine)) {
            return AnalysisEngineCodes.PYTHON_SAST;
        }
        if (LanguageCodes.isCpp(language) && AnalysisEngineCodes.isInternalFast(normalizedEngine)) {
            return AnalysisEngineCodes.CPP_SAST;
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
        if (LanguageCodes.isJavaScript(language)) {
            return AnalysisEngineCodes.NODE_SAST.equals(normalizedEngine);
        }
        if (LanguageCodes.isCsharp(language)) {
            return AnalysisEngineCodes.CSHARP_SAST.equals(normalizedEngine);
        }
        if (LanguageCodes.isPython(language)) {
            return AnalysisEngineCodes.PYTHON_SAST.equals(normalizedEngine)
                    || AnalysisEngineCodes.CODEQL.equals(normalizedEngine);
        }
        if (LanguageCodes.isCpp(language)) {
            return AnalysisEngineCodes.CPP_SAST.equals(normalizedEngine);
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
            return "Java 深度引擎";
        }
        if (AnalysisEngineCodes.GO_DEEP.equals(normalizedEngine)) {
            return "Go AST 引擎";
        }
        if (AnalysisEngineCodes.PHP_SAST.equals(normalizedEngine)) {
            return "PHP 内置引擎";
        }
        if (AnalysisEngineCodes.NODE_SAST.equals(normalizedEngine)) {
            return "Node 内置引擎";
        }
        if (AnalysisEngineCodes.CSHARP_SAST.equals(normalizedEngine)) {
            return "C# 内置引擎";
        }
        if (AnalysisEngineCodes.PYTHON_SAST.equals(normalizedEngine)) {
            return "Python 内置引擎";
        }
        if (AnalysisEngineCodes.CPP_SAST.equals(normalizedEngine)) {
            return "C/C++ 内置引擎";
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
