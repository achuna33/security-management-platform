package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.AuditEvidenceContext;
import org.springframework.util.StringUtils;

/**
 * 从语言短码与 finding 证据解析 {@link AuditDialect}。
 *
 * <p>不向扫描引擎 HTTP 拉取提示词正文；方言目录内置于 backend，
 * 证据上的 engine/engineVersion 仅用于补全与观测。
 */
public final class AuditDialectResolver {

    private AuditDialectResolver() {
    }

    /** 仅按语言短码解析（无证据时）。 */
    public static AuditDialect fromLanguage(String language) {
        return resolve(language, null, null);
    }

    /**
     * 解析顺序：language 短码 → evidence.engine 映射补全 language →
     * 内置目录填 signatureDialect/fence/prefix → 写入 engine/engineVersion。
     */
    public static AuditDialect resolve(String language, AuditEvidenceContext evidence) {
        String engine = evidence != null ? evidence.getEngine() : null;
        String engineVersion = evidence != null ? evidence.getEngineVersion() : null;
        return resolve(language, engine, engineVersion);
    }

    public static AuditDialect resolve(String language, String engine, String engineVersion) {
        // 空语言不走 LanguageCodes「空默认 java」——Composer 空串应对 default 中立段。
        String code = "";
        if (StringUtils.hasText(language)) {
            code = AuditLanguageResolver.normalize(language.trim());
        }
        if (!StringUtils.hasText(code)) {
            code = languageFromEngine(engine);
        }
        if (!StringUtils.hasText(code)) {
            return AuditDialect.builder()
                    .language("")
                    .engine(trimToNull(engine))
                    .engineVersion(trimToNull(engineVersion))
                    .signatureDialect(AuditDialect.SIGNATURE_DEFAULT_V1)
                    .supplementFence("text")
                    .logicalIdPrefix(null)
                    .build();
        }
        if (AuditLanguageResolver.GO.equals(code)) {
            return AuditDialect.builder()
                    .language(AuditLanguageResolver.GO)
                    .engine(first(engine, "GO_DEEP"))
                    .engineVersion(trimToNull(engineVersion))
                    .signatureDialect(AuditDialect.SIGNATURE_GO_LOGICAL_V1)
                    .supplementFence("go")
                    .logicalIdPrefix("go:")
                    .build();
        }
        if (AuditLanguageResolver.PHP.equals(code)) {
            return AuditDialect.builder()
                    .language(AuditLanguageResolver.PHP)
                    .engine(first(engine, "PHP_SAST"))
                    .engineVersion(trimToNull(engineVersion))
                    .signatureDialect(AuditDialect.SIGNATURE_PHP_LOGICAL_V1)
                    .supplementFence("php")
                    .logicalIdPrefix(AuditLanguageResolver.PHP_SIGNATURE_PREFIX)
                    .build();
        }
        if (AuditLanguageResolver.JAVASCRIPT.equals(code)) {
            return AuditDialect.builder()
                    .language(AuditLanguageResolver.JAVASCRIPT)
                    .engine(first(engine, "NODE_SAST"))
                    .engineVersion(trimToNull(engineVersion))
                    .signatureDialect(AuditDialect.SIGNATURE_JS_LOGICAL_V1)
                    .supplementFence("javascript")
                    .logicalIdPrefix(AuditLanguageResolver.JS_SIGNATURE_PREFIX)
                    .build();
        }
        if (AuditLanguageResolver.CSHARP.equals(code) || "csharp".equals(code)) {
            return AuditDialect.builder()
                    .language(AuditLanguageResolver.CSHARP)
                    .engine(first(engine, "CSHARP_SAST"))
                    .engineVersion(trimToNull(engineVersion))
                    .signatureDialect(AuditDialect.SIGNATURE_CSHARP_LOGICAL_V1)
                    .supplementFence("csharp")
                    .logicalIdPrefix(AuditLanguageResolver.CSHARP_SIGNATURE_PREFIX)
                    .build();
        }
        if (AuditLanguageResolver.PYTHON.equals(code)) {
            return AuditDialect.builder()
                    .language(AuditLanguageResolver.PYTHON)
                    .engine(first(engine, "PYTHON_SAST"))
                    .engineVersion(trimToNull(engineVersion))
                    .signatureDialect(AuditDialect.SIGNATURE_PYTHON_LOGICAL_V1)
                    .supplementFence("python")
                    .logicalIdPrefix(AuditLanguageResolver.PYTHON_SIGNATURE_PREFIX)
                    .build();
        }
        if (AuditLanguageResolver.CPP.equals(code)) {
            return AuditDialect.builder()
                    .language(AuditLanguageResolver.CPP)
                    .engine(first(engine, "CPP_SAST"))
                    .engineVersion(trimToNull(engineVersion))
                    .signatureDialect(AuditDialect.SIGNATURE_CPP_LOGICAL_V1)
                    .supplementFence("cpp")
                    .logicalIdPrefix(AuditLanguageResolver.CPP_SIGNATURE_PREFIX)
                    .build();
        }
        if (AuditLanguageResolver.JAVA.equals(code)) {
            return AuditDialect.builder()
                    .language(AuditLanguageResolver.JAVA)
                    .engine(first(engine, "JAVA_DEEP"))
                    .engineVersion(trimToNull(engineVersion))
                    .signatureDialect(AuditDialect.SIGNATURE_JNI_V1)
                    .supplementFence("java")
                    .logicalIdPrefix(null)
                    .build();
        }
        return AuditDialect.builder()
                .language(code)
                .engine(trimToNull(engine))
                .engineVersion(trimToNull(engineVersion))
                .signatureDialect(AuditDialect.SIGNATURE_DEFAULT_V1)
                .supplementFence(code)
                .logicalIdPrefix(null)
                .build();
    }

    /** 引擎码 → 语言短码（证据补全用）。 */
    public static String languageFromEngine(String engine) {
        if (!StringUtils.hasText(engine)) {
            return "";
        }
        String upper = engine.trim().toUpperCase();
        if (upper.contains("CSHARP")) {
            return AuditLanguageResolver.CSHARP;
        }
        if (upper.contains("CPP") || upper.contains("CXX") || upper.contains("C_SAST")) {
            return AuditLanguageResolver.CPP;
        }
        if (upper.contains("PYTHON") || upper.contains("PY_SAST")) {
            return AuditLanguageResolver.PYTHON;
        }
        if (upper.contains("GO")) {
            return AuditLanguageResolver.GO;
        }
        if (upper.contains("PHP")) {
            return AuditLanguageResolver.PHP;
        }
        if (upper.contains("NODE") || upper.contains("JS_SAST") || upper.contains("JS_DEEP")) {
            return AuditLanguageResolver.JAVASCRIPT;
        }
        if (upper.contains("JAVA") || "INTERNAL".equals(upper) || "INTERNAL_FAST".equals(upper)) {
            return AuditLanguageResolver.JAVA;
        }
        return "";
    }

    private static String first(String preferred, String fallback) {
        return StringUtils.hasText(preferred) ? preferred.trim() : fallback;
    }

    private static String trimToNull(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        return value.trim();
    }
}
