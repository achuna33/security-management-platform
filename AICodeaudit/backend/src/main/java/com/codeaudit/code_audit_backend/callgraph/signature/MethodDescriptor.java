package com.codeaudit.code_audit_backend.callgraph.signature;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 统一的方法签名值类型：{@code Class.method(JNI params)JNI return}。
 *
 * <p>用于取代 {@code MethodCallGraphGenerator}、{@code CallChainSignatureUtils}、
 * {@code CPGFlowService} 里各自手搓的方法描述符拼接逻辑。字段均为 JNI 段
 * （例如 {@code Ljava/lang/String;}、{@code Z}、{@code [I}），而非 Java 源码类型名——
 * 源码类型名到 JNI 段的转换由 {@link JvmTypeConverter} 负责。
 */
public final class MethodDescriptor {

    private final String ownerClassFqn;
    private final String methodName;
    private final List<String> parameterJvmTypes;
    private final String returnJvmType;
    private final boolean constructor;

    private MethodDescriptor(String ownerClassFqn, String methodName,
                              List<String> parameterJvmTypes, String returnJvmType) {
        this.ownerClassFqn = ownerClassFqn;
        this.methodName = methodName;
        this.parameterJvmTypes = parameterJvmTypes == null
                ? Collections.emptyList() : Collections.unmodifiableList(new ArrayList<>(parameterJvmTypes));
        this.returnJvmType = returnJvmType == null ? "" : returnJvmType;
        this.constructor = "<init>".equals(methodName);
    }

    public static MethodDescriptor of(String ownerClassFqn, String methodName,
                                       List<String> parameterJvmTypes, String returnJvmType) {
        return new MethodDescriptor(ownerClassFqn, methodName, parameterJvmTypes, returnJvmType);
    }

    public String getOwnerClassFqn() {
        return ownerClassFqn;
    }

    public String getMethodName() {
        return methodName;
    }

    public List<String> getParameterJvmTypes() {
        return parameterJvmTypes;
    }

    public String getReturnJvmType() {
        return returnJvmType;
    }

    public boolean isConstructor() {
        return constructor;
    }

    /**
     * {@code Class.method(params)return} —— 与调用图 logicalId 格式一致。
     */
    public String toLogicalId() {
        StringBuilder sb = new StringBuilder();
        sb.append(ownerClassFqn).append('.').append(methodName).append('(');
        for (String p : parameterJvmTypes) {
            sb.append(p);
        }
        sb.append(')').append(returnJvmType);
        return sb.toString();
    }

    /**
     * {@code Class.method(params)} —— 省略返回类型，便于与只含参数段的键匹配。
     */
    public String toLogicalIdWithoutReturn() {
        StringBuilder sb = new StringBuilder();
        sb.append(ownerClassFqn).append('.').append(methodName).append('(');
        for (String p : parameterJvmTypes) {
            sb.append(p);
        }
        sb.append(')');
        return sb.toString();
    }

    @Override
    public String toString() {
        return toLogicalId();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof MethodDescriptor)) {
            return false;
        }
        return toLogicalId().equals(((MethodDescriptor) o).toLogicalId());
    }

    @Override
    public int hashCode() {
        return toLogicalId().hashCode();
    }
}
