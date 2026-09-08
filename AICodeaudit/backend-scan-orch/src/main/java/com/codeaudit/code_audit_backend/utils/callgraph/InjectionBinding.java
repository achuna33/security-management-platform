package com.codeaudit.code_audit_backend.utils.callgraph;

/**
 * 源码注入点的静态绑定信息。
 *
 * <p>beanName 既可以是显式名称，也可以是无名称 {@code @Resource} 的字段/
 * Setter 属性名。strongName 只对显式名称生效，避免显式名称解析失败时退化成
 * 与所有实现类的无约束类型匹配。</p>
 */
public final class InjectionBinding {

    private final String declaredType;
    private final String beanName;
    private final String source;
    private final boolean strongName;

    public InjectionBinding(String declaredType,
                            String beanName,
                            String source,
                            boolean strongName) {
        this.declaredType = declaredType;
        this.beanName = beanName;
        this.source = source;
        this.strongName = strongName;
    }

    public String getDeclaredType() {
        return declaredType;
    }

    public String getBeanName() {
        return beanName;
    }

    public String getSource() {
        return source;
    }

    public boolean isStrongName() {
        return strongName;
    }
}
