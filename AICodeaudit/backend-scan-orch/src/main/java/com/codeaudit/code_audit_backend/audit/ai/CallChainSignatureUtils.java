package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.callgraph.signature.DescriptorMatcher;
import com.codeaudit.code_audit_backend.callgraph.signature.JvmTypeConverter;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * JVM 方法签名工具：调用链 logicalId（含返回类型描述符）与 Java 源码解析结果对齐。
 *
 * <p>断链架构重构 Phase 2：本类曾是签名转换的独立实现之一（与 CPGFlowService、
 * MethodCallGraphGenerator 各自 drift）。现作为 AI 审计层的兼容门面，全部转换/匹配
 * 规则统一委托 {@link JvmTypeConverter} / {@link DescriptorMatcher}
 * （backend-common 的 callgraph.signature 包），不再保留私有副本——装箱等价、
 * 泛型感知切参等修复自此对 AI 补码链路与污点引擎同源生效。
 */
public final class CallChainSignatureUtils {

    private CallChainSignatureUtils() {
    }

    /**
     * 生成与调用图 logicalId 一致的完整 JVM 键：{@code Class.method(params)return}。
     */
    public static String generateFullJvmKey(String className, String methodName,
                                           List<String> paramTypes, String returnType) {
        return JvmTypeConverter.generateFullJvmKey(className, methodName, paramTypes, returnType);
    }

    /** 兼容旧调用：不含返回类型。 */
    public static String generateJniSignature(String className, String methodName,
                                               List<String> paramTypes, String returnType) {
        return generateFullJvmKey(className, methodName, paramTypes, returnType);
    }

    /**
     * 从 {@link CodeParser.MethodInfo} 生成全部索引别名（含/不含返回类型）。
     */
    public static List<String> indexKeysForMethod(String className, CodeParser.MethodInfo method) {
        return indexKeysForMethod(className, method, null);
    }

    /**
     * 从 {@link CodeParser.MethodInfo} 生成全部索引别名，支持同包类型名补全。
     *
     * <p>当 {@code packageName} 非空时，对参数/返回类型中不含 '.' 的简单名，
     * 额外尝试以 {@code packageName.SimpleName} 补全 FQN 生成一组别名 key，
     * 覆盖同包类无 import 导致简单名无法与调用图 JNI 描述符对齐的场景。
     */
    public static List<String> indexKeysForMethod(String className, CodeParser.MethodInfo method,
                                                   String packageName) {
        Set<String> keys = new LinkedHashSet<>();
        if (method == null || className == null) {
            return new ArrayList<>();
        }
        List<String> paramTypes = new ArrayList<>();
        if (method.getParameters() != null) {
            for (CodeParser.ParameterInfo p : method.getParameters()) {
                if (p != null && p.getType() != null) {
                    paramTypes.add(p.getType());
                }
            }
        }
        String returnType = method.getReturnType();

        String full = generateFullJvmKey(className, method.getName(), paramTypes, returnType);
        keys.add(full);
        String withoutReturn = stripReturnDescriptor(full);
        if (withoutReturn != null) {
            keys.add(withoutReturn);
        }

        // 当 packageName 有效时，对含简单名（无 '.'）的参数/返回类型用同包 FQN 重新生成别名
        if (packageName != null && !packageName.isEmpty()) {
            boolean hasSimpleName = false;
            for (String p : paramTypes) {
                if (p != null && !p.contains(".") && !isPrimitive(p)) {
                    hasSimpleName = true;
                    break;
                }
            }
            if (!hasSimpleName && returnType != null && !returnType.contains(".")
                    && !isPrimitive(returnType) && !"void".equals(returnType)) {
                hasSimpleName = true;
            }
            if (hasSimpleName) {
                List<String> resolvedParams = new ArrayList<>();
                for (String p : paramTypes) {
                    resolvedParams.add(qualifyWithPackage(p, packageName));
                }
                String resolvedReturn = qualifyWithPackage(returnType, packageName);
                String fullQualified = generateFullJvmKey(className, method.getName(),
                        resolvedParams, resolvedReturn);
                keys.add(fullQualified);
                String withoutReturnQ = stripReturnDescriptor(fullQualified);
                if (withoutReturnQ != null) {
                    keys.add(withoutReturnQ);
                }
            }
        }

        return new ArrayList<>(keys);
    }

    /**
     * 对简单类型名（无 '.'、非基本类型、非 void）前缀 packageName，其余原样返回。
     */
    static String qualifyWithPackage(String typeName, String packageName) {
        return JvmTypeConverter.qualifyWithPackage(typeName, packageName);
    }

    static boolean isPrimitive(String type) {
        return JvmTypeConverter.isPrimitive(type);
    }

    /**
     * 去掉链上签名末尾的 JVM 返回类型描述符，便于与仅含参数段的键匹配。
     */
    public static String stripReturnDescriptor(String logicalSignature) {
        return JvmTypeConverter.stripReturnDescriptor(logicalSignature);
    }

    /**
     * 扩展 lookup：原签名、规范化、去返回类型、构造函数别名、装箱→原始展开的全部变体。
     * 规则本体见 {@link DescriptorMatcher#allLookupKeys}（含/不含返回、构造器别名、
     * {@code Ljava/lang/Boolean;} ↔ {@code Z} 装箱等价）。
     */
    public static List<String> allLookupKeys(String chainSignature) {
        return DescriptorMatcher.allLookupKeys(chainSignature);
    }

    /**
     * 装箱 JNI 描述符 → 原始类型（{@code Ljava/lang/Boolean;} → {@code Z}），参数段与返回段同则。
     */
    public static String unboxJniDescriptors(String sig) {
        return DescriptorMatcher.unboxJniDescriptors(sig);
    }

    public static List<String> parseParameterTypesFromSignature(String signature) {
        return JvmTypeConverter.parseParameterTypesFromSignature(signature);
    }

    public static String parseReturnTypeFromSignature(String signature) {
        return JvmTypeConverter.parseReturnTypeFromSignature(signature);
    }
}
