package com.codeaudit.code_audit_backend.audit.ai.lang;

import lombok.Builder;
import lombok.Data;

/**
 * 扫描引擎声明的结构化审计方言（机器契约，不含 LLM 提示词正文）。
 *
 * <p>见 docs/engine-sourced-language-prompt-design.md。
 */
@Data
@Builder
public class AuditDialect {

    public static final String SIGNATURE_JNI_V1 = "jni-v1";
    public static final String SIGNATURE_GO_LOGICAL_V1 = "go-logical-v1";
    public static final String SIGNATURE_PHP_LOGICAL_V1 = "php-logical-v1";
    public static final String SIGNATURE_JS_LOGICAL_V1 = "js-logical-v1";
    public static final String SIGNATURE_CSHARP_LOGICAL_V1 = "csharp-logical-v1";
    public static final String SIGNATURE_PYTHON_LOGICAL_V1 = "python-logical-v1";
    public static final String SIGNATURE_CPP_LOGICAL_V1 = "cpp-logical-v1";
    public static final String SIGNATURE_DEFAULT_V1 = "default-v1";

    /** 语言短码：go / java / php / … */
    private String language;
    /** 引擎码：GO_DEEP / JAVA_DEEP / … */
    private String engine;
    private String engineVersion;
    /** 签名规范选段键。 */
    private String signatureDialect;
    /** 补码 Markdown 围栏语言标签。 */
    private String supplementFence;
    /** 逻辑签名前缀；Java JNI 可为空。 */
    private String logicalIdPrefix;
}
