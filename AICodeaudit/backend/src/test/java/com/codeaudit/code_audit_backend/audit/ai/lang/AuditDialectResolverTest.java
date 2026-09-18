package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.AuditEvidenceContext;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 引擎方言解析：按语言短码选段，证据仅补 engine/version。
 */
class AuditDialectResolverTest {

    @Test
    void goLanguageMapsToGoLogicalDialect() {
        AuditDialect dialect = AuditDialectResolver.fromLanguage("go");
        assertEquals(AuditLanguageResolver.GO, dialect.getLanguage());
        assertEquals("GO_DEEP", dialect.getEngine());
        assertEquals(AuditDialect.SIGNATURE_GO_LOGICAL_V1, dialect.getSignatureDialect());
        assertEquals("go", dialect.getSupplementFence());
        assertEquals("go:", dialect.getLogicalIdPrefix());
    }

    @Test
    void javaLanguageMapsToJniDialect() {
        AuditDialect dialect = AuditDialectResolver.fromLanguage("java");
        assertEquals(AuditLanguageResolver.JAVA, dialect.getLanguage());
        assertEquals("JAVA_DEEP", dialect.getEngine());
        assertEquals(AuditDialect.SIGNATURE_JNI_V1, dialect.getSignatureDialect());
        assertEquals("java", dialect.getSupplementFence());
        assertNull(dialect.getLogicalIdPrefix());
    }

    @Test
    void phpLanguageMapsToPhpLogicalDialect() {
        AuditDialect dialect = AuditDialectResolver.fromLanguage("PHP");
        assertEquals(AuditLanguageResolver.PHP, dialect.getLanguage());
        assertEquals(AuditDialect.SIGNATURE_PHP_LOGICAL_V1, dialect.getSignatureDialect());
        assertEquals("php", dialect.getSupplementFence());
    }

    @Test
    void jsLanguageMapsToJsLogicalDialect() {
        AuditDialect dialect = AuditDialectResolver.fromLanguage("typescript");
        assertEquals(AuditLanguageResolver.JAVASCRIPT, dialect.getLanguage());
        assertEquals("NODE_SAST", dialect.getEngine());
        assertEquals(AuditDialect.SIGNATURE_JS_LOGICAL_V1, dialect.getSignatureDialect());
        assertEquals("javascript", dialect.getSupplementFence());
        assertEquals("js:", dialect.getLogicalIdPrefix());
    }

    @Test
    void csharpLanguageMapsToCsharpLogicalDialect() {
        AuditDialect dialect = AuditDialectResolver.fromLanguage("csharp");
        assertEquals(AuditLanguageResolver.CSHARP, dialect.getLanguage());
        assertEquals("CSHARP_SAST", dialect.getEngine());
        assertEquals(AuditDialect.SIGNATURE_CSHARP_LOGICAL_V1, dialect.getSignatureDialect());
        assertEquals("csharp", dialect.getSupplementFence());
        assertEquals("csharp:", dialect.getLogicalIdPrefix());
    }

    @Test
    void csharpEngineInfersLanguageBeforeJavaSubstring() {
        assertEquals(AuditLanguageResolver.CSHARP, AuditDialectResolver.languageFromEngine("CSHARP_SAST"));
        AuditDialect dialect = AuditDialectResolver.resolve("", "CSHARP_SAST", "csharp-analysis-worker/0.1.0");
        assertEquals(AuditLanguageResolver.CSHARP, dialect.getLanguage());
        assertEquals(AuditDialect.SIGNATURE_CSHARP_LOGICAL_V1, dialect.getSignatureDialect());
    }

    @Test
    void emptyLanguageUsesDefaultDialect() {
        AuditDialect dialect = AuditDialectResolver.fromLanguage("");
        assertEquals("", dialect.getLanguage());
        assertEquals(AuditDialect.SIGNATURE_DEFAULT_V1, dialect.getSignatureDialect());
        assertEquals("text", dialect.getSupplementFence());
    }

    @Test
    void evidenceEngineVersionIsCopied() {
        AuditEvidenceContext evidence = AuditEvidenceContext.builder()
                .engine("GO_DEEP")
                .engineVersion("go-deep-ast/0.3.0")
                .build();
        AuditDialect dialect = AuditDialectResolver.resolve("go", evidence);
        assertEquals("go-deep-ast/0.3.0", dialect.getEngineVersion());
        assertEquals("GO_DEEP", dialect.getEngine());
        assertEquals(AuditDialect.SIGNATURE_GO_LOGICAL_V1, dialect.getSignatureDialect());
    }

    @Test
    void engineCodeCanInferLanguageWhenBlank() {
        AuditDialect dialect = AuditDialectResolver.resolve("", "JAVA_DEEP", "java-analysis-worker-0.15.0");
        assertEquals(AuditLanguageResolver.JAVA, dialect.getLanguage());
        assertEquals(AuditDialect.SIGNATURE_JNI_V1, dialect.getSignatureDialect());
        assertEquals("java-analysis-worker-0.15.0", dialect.getEngineVersion());
    }

    @Test
    void nodeEngineCodeInfersJavascriptWhenBlank() {
        AuditDialect dialect = AuditDialectResolver.resolve("", "NODE_SAST", "js-worker-0.1.0");
        assertEquals(AuditLanguageResolver.JAVASCRIPT, dialect.getLanguage());
        assertEquals(AuditDialect.SIGNATURE_JS_LOGICAL_V1, dialect.getSignatureDialect());
        assertEquals("NODE_SAST", dialect.getEngine());
    }
}
