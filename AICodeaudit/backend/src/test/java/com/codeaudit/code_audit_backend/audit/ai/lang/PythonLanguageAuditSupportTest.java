package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Python 语言接入：方言解析 / 逻辑签名判定 / 补码 hint 分流与解析。
 */
class PythonLanguageAuditSupportTest {

    @Test
    void pythonLanguageMapsToPythonLogicalDialect() {
        AuditDialect dialect = AuditDialectResolver.fromLanguage("python");
        assertEquals(AuditLanguageResolver.PYTHON, dialect.getLanguage());
        assertEquals("PYTHON_SAST", dialect.getEngine());
        assertEquals(AuditDialect.SIGNATURE_PYTHON_LOGICAL_V1, dialect.getSignatureDialect());
        assertEquals("python", dialect.getSupplementFence());
        assertEquals("python:", dialect.getLogicalIdPrefix());
    }

    @Test
    void pythonEngineCodeCompletesLanguageFromEvidence() {
        assertEquals(AuditLanguageResolver.PYTHON,
                AuditDialectResolver.languageFromEngine("PYTHON_SAST"));
        // 既有映射不被挤占：GO/NODE/JAVA 语义不变
        assertEquals(AuditLanguageResolver.GO, AuditDialectResolver.languageFromEngine("GO_DEEP"));
        assertEquals(AuditLanguageResolver.JAVASCRIPT,
                AuditDialectResolver.languageFromEngine("NODE_SAST"));
    }

    @Test
    void pythonSignatureDetectedFromChainFrames() {
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("python:app/views.py#list_users")
                .build();
        assertEquals(AuditLanguageResolver.PYTHON,
                AuditLanguageResolver.detect(Collections.singletonList(frame), null, null));
        assertTrue(AuditLanguageResolver.isPythonSignature("python:app.py#Cls.run"));
        assertFalse(AuditLanguageResolver.isPythonSignature("js:app.js#run"));
        // project.language 锚点
        assertEquals(AuditLanguageResolver.PYTHON,
                AuditLanguageResolver.detect(null, null, "python"));
        assertEquals(AuditLanguageResolver.PYTHON,
                AuditLanguageResolver.detect(null, null, "Python"));
    }

    @Test
    void pythonNormalizeKeepsShortCode() {
        assertEquals("python", AuditLanguageResolver.normalize("Python"));
        assertEquals("python", AuditLanguageResolver.normalize("py"));
        assertEquals("", AuditLanguageResolver.normalize(null));
    }

    @Test
    void methodHintResolverRouting() {
        assertSame(PythonMethodHintResolver.INSTANCE,
                MethodHintResolvers.select("python", "list_users"));
        assertSame(PythonMethodHintResolver.INSTANCE,
                MethodHintResolvers.select("java", "python:app.py#list_users"));
    }

    @Test
    void pythonHintResolvesFrameByExactFileAndMethod() {
        CallChainFrame exact = CallChainFrame.builder()
                .logicalSignature("python:app/views.py#list_users").build();
        CallChainFrame otherFile = CallChainFrame.builder()
                .logicalSignature("python:services/report.py#list_users").build();
        CallChainFrame otherMethod = CallChainFrame.builder()
                .logicalSignature("python:app/views.py#delete_user").build();

        assertEquals(exact, PythonMethodHintResolver.INSTANCE.resolveFrame(
                "python:app/views.py#list_users", Arrays.asList(exact, otherFile, otherMethod)));
        // 文件 + 短方法名（Class.method → method 匹配）
        CallChainFrame method = CallChainFrame.builder()
                .logicalSignature("python:app/services.py#UserService.query").build();
        assertEquals(method, PythonMethodHintResolver.INSTANCE.resolveFrame(
                "python:app/services.py#UserService.query", Arrays.asList(method, otherMethod)));
        // 无文件 hint 命中唯一同名 → 成功；多同名 → 拒猜
        assertEquals(otherMethod, PythonMethodHintResolver.INSTANCE.resolveFrame(
                "delete_user", Arrays.asList(exact, otherMethod)));
        assertNull(PythonMethodHintResolver.INSTANCE.resolveFrame(
                "list_users", Arrays.asList(exact, otherFile)));
    }

    @Test
    void pythonHintPartsParse() {
        assertEquals("query", PythonMethodHintResolver.methodPart("python:a/b.py#UserService.query"));
        assertEquals("list_users", PythonMethodHintResolver.methodPart("python:app.py#list_users"));
        assertEquals("app/b.py", PythonMethodHintResolver.filePart("python:app/b.py#run"));
        assertNull(PythonMethodHintResolver.filePart("python:standalone_func"));
    }
}
