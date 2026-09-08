package com.codeaudit.code_audit_backend.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 反射调用图补边配置（缓解 {@code Method.invoke} 等导致的链断层）。
 */
@Data
@Component
@ConfigurationProperties(prefix = "scan.callgraph.reflection")
public class ReflectionCallGraphProperties {

    /** 是否启用反射补边（AST + 字节码） */
    private boolean enabled = true;

    /** 单处反射站点最多补边数 */
    private int maxTargetsPerSite = 12;

    /** 字节码路径：仅当类名出现在 globalDeclarationIndex 中时才补边（降低误连） */
    private boolean bytecodeRequireProjectClass = true;

    /** 字节码路径：FQN 字面量后向前匹配方法名的窗口（含自身） */
    private int bytecodeMethodNameWindow = 5;

    /** 类名无法解析时，按方法名字面量在全项目内回退匹配（有上限） */
    private boolean dynamicMethodNameFallback = false;
}
