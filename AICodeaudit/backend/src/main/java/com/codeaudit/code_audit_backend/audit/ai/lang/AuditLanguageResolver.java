package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.List;

/**
 * AI 审计上下文的语言判定(单一入口)。
 *
 * <p>判定优先级(见 docs/multi-language-dify-audit-dsl-design.md §5.1):
 * 帧逻辑签名前缀(go:/php:/js:)→ callGraph schemaVersion 标记 → project.language 归一。
 * Java 帧签名为 JNI 格式、无语言前缀,Java 的实际锚点是 project.language,
 * 存量项目该字段为空时返回 null(未知),调用方按 Java 兼容逻辑处理。
 */
public final class AuditLanguageResolver {

    public static final String GO = "go";
    public static final String JAVA = "java";
    public static final String PHP = "php";
    public static final String JAVASCRIPT = "javascript";
    public static final String CSHARP = "csharp";
    public static final String PYTHON = "python";
    public static final String CPP = "cpp";
    /** Go worker 投影的调用图 schema 标记(go-call-graph/v1)。 */
    public static final String GO_CALL_GRAPH_SCHEMA_MARKER = "go-call-graph/";
    /** PHP 引擎逻辑 ID 前缀(php:相对路径#符号#行号)。 */
    public static final String PHP_SIGNATURE_PREFIX = "php:";
    /** JS 逻辑签名前缀(js:相对路径#导出名或Class.method[#行号])。 */
    public static final String JS_SIGNATURE_PREFIX = "js:";
    public static final String CSHARP_SIGNATURE_PREFIX = "csharp:";
    /** PYTHON_SAST 引擎逻辑 ID 前缀(python:相对路径#函数或类.方法)。 */
    public static final String PYTHON_SIGNATURE_PREFIX = "python:";
    /** CPP_SAST 引擎逻辑 ID 前缀(cpp:相对路径#限定函数名)。 */
    public static final String CPP_SIGNATURE_PREFIX = "cpp:";

    private AuditLanguageResolver() {
    }

    /** Go worker 逻辑签名固定以 "go:" 开头且 "#" 位于前缀之后。 */
    public static boolean isGoSignature(String logicalSignature) {
        return logicalSignature != null && logicalSignature.startsWith("go:");
    }

    /** PHP 引擎逻辑签名固定以 "php:" 开头(php:file#method#line)。 */
    public static boolean isPhpSignature(String logicalSignature) {
        return logicalSignature != null && logicalSignature.startsWith(PHP_SIGNATURE_PREFIX);
    }

    /** JS 逻辑签名固定以 "js:" 开头(js:file#export[#line])。 */
    public static boolean isJsSignature(String logicalSignature) {
        return logicalSignature != null && logicalSignature.startsWith(JS_SIGNATURE_PREFIX);
    }

    public static boolean isCsharpSignature(String logicalSignature) {
        return logicalSignature != null
                && (logicalSignature.startsWith(CSHARP_SIGNATURE_PREFIX)
                || logicalSignature.startsWith("csharp-il:")
                || logicalSignature.startsWith("asp:"));
    }

    /** PYTHON_SAST 逻辑签名固定以 "python:" 开头(python:file#func 或 python:file#Class.method)。 */
    public static boolean isPythonSignature(String logicalSignature) {
        return logicalSignature != null && logicalSignature.startsWith(PYTHON_SIGNATURE_PREFIX);
    }

    /** CPP_SAST 逻辑签名固定以 "cpp:" 开头(cpp:file#qual)。 */
    public static boolean isCppSignature(String logicalSignature) {
        return logicalSignature != null && logicalSignature.startsWith(CPP_SIGNATURE_PREFIX);
    }

    /**
     * 判定审计上下文语言。projectLanguage 为空时按 {@link LanguageCodes}
     * 既有默认归为 java(存量 Java 项目 project.language 常为空,默认 java
     * 保证其不会丢掉 Java 语义,见设计文档 §5.1 Java 判定锚点);归一后仍非
     * go/java 家族的未知语言返回其小写短码(阶段二 LanguageSpecComposer
     * 对未知码给 default 中立段)。
     */
    public static String detect(List<CallChainFrame> chainFrames,
                                String callGraphJson,
                                String projectLanguage) {
        if (chainFrames != null) {
            for (CallChainFrame frame : chainFrames) {
                if (frame != null && isGoSignature(frame.getLogicalSignature())) {
                    return GO;
                }
            }
        }
        if (chainFrames != null) {
            for (CallChainFrame frame : chainFrames) {
                if (frame != null && isPhpSignature(frame.getLogicalSignature())) {
                    return PHP;
                }
            }
        }
        if (chainFrames != null) {
            for (CallChainFrame frame : chainFrames) {
                if (frame != null && isJsSignature(frame.getLogicalSignature())) {
                    return JAVASCRIPT;
                }
            }
        }
        if (chainFrames != null) {
            for (CallChainFrame frame : chainFrames) {
                if (frame != null && isCsharpSignature(frame.getLogicalSignature())) {
                    return CSHARP;
                }
            }
        }
        if (chainFrames != null) {
            for (CallChainFrame frame : chainFrames) {
                if (frame != null && isPythonSignature(frame.getLogicalSignature())) {
                    return PYTHON;
                }
            }
        }
        if (chainFrames != null) {
            for (CallChainFrame frame : chainFrames) {
                if (frame != null && isCppSignature(frame.getLogicalSignature())) {
                    return CPP;
                }
            }
        }
        if (callGraphJson != null && callGraphJson.contains(GO_CALL_GRAPH_SCHEMA_MARKER)) {
            return GO;
        }
        String normalized = LanguageCodes.normalize(projectLanguage);
        if (LanguageCodes.isGo(normalized)) {
            return GO;
        }
        if (LanguageCodes.isPython(normalized)) {
            return PYTHON;
        }
        if (LanguageCodes.isCpp(normalized)) {
            return CPP;
        }
        if (LanguageCodes.isJavaScript(normalized)) {
            return JAVASCRIPT;
        }
        if (LanguageCodes.isCsharp(normalized)) {
            return CSHARP;
        }
        if (LanguageCodes.isJavaFamily(normalized)) {
            return JAVA;
        }
        return normalized;
    }

    /** 归一为短码;无法识别或空输入返回空串（不套用 LanguageCodes 空默认 java）。 */
    public static String normalize(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "";
        }
        String normalized = LanguageCodes.normalize(raw.trim());
        if (normalized == null || normalized.isEmpty()) {
            return "";
        }
        if (LanguageCodes.isGo(normalized)) {
            return GO;
        }
        if (LanguageCodes.isJavaFamily(normalized)) {
            return JAVA;
        }
        return normalized;
    }
}