package com.codeaudit.code_audit_backend.callgraph.signature;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

/**
 * 统一的方法描述符/签名模糊匹配规则。
 *
 * <p>把此前分散在 {@code MethodCallGraphGenerator.matchingDeclaredMethods}、
 * {@code CallChainSignatureUtils.allLookupKeys}/{@code unboxJniDescriptors}、
 * {@code CallChainAuditContext.resolveFrameByMethodHint}/{@code simpleClassNameMatches}
 * 里各自独立实现、且已经互相 drift 的三条模糊匹配规则收敛为一等公民：
 * <ol>
 *     <li>候选唯一时跳过描述符过滤——AST 对实参类型的推断在 null 字面量、
 *     数组、链式调用等场景下并不精确，唯一候选不应被误过滤掉。</li>
 *     <li>装箱/原始类型等价——AI 返回的 {@code Ljava/lang/Boolean;} 应能匹配
 *     真实签名里的原始类型 {@code Z}，反之亦然。</li>
 *     <li>无包名简单类名匹配——AI 经常只返回 {@code OrderService.getList}
 *     这样省略包名的类名。</li>
 * </ol>
 * 以后新增同类模糊匹配需求，只需要在此处加一条规则，而不是在多个独立实现里各打一次补丁。
 */
public final class DescriptorMatcher {

    private DescriptorMatcher() {
    }

    // ---- 规则 1：候选唯一时跳过描述符过滤 ----

    /**
     * 用描述符缩小候选集合，但唯一候选或无描述符可比较时直接返回原候选（不做过滤）。
     *
     * @param candidates             同名同参数个数的候选集合
     * @param callDescriptor         调用点推断出的参数描述符（可能不精确），为空时跳过过滤
     * @param descriptorExtractor    从候选中提取可与 {@code callDescriptor} 直接比较的完整描述符
     * @param parameterDescriptorExtractor 从候选中提取仅参数段的描述符，用于第二档匹配
     * @param compatibilityCheck     参数描述符间的宽松兼容性判断（如允许泛型擦除、装箱差异），用于第三档匹配
     */
    public static <T> List<T> disambiguateByDescriptor(
            List<T> candidates,
            String callDescriptor,
            String callParameterDescriptor,
            Function<T, String> descriptorExtractor,
            Function<T, String> parameterDescriptorExtractor,
            ParameterCompatibility compatibilityCheck) {
        List<T> safe = candidates == null ? new ArrayList<>() : candidates;
        if (safe.size() <= 1 || callDescriptor == null || callDescriptor.isEmpty()) {
            return safe;
        }
        List<T> exact = new ArrayList<>();
        for (T candidate : safe) {
            if (callDescriptor.equals(descriptorExtractor.apply(candidate))) {
                exact.add(candidate);
            }
        }
        if (!exact.isEmpty()) {
            return exact;
        }
        List<T> parameterMatch = new ArrayList<>();
        for (T candidate : safe) {
            if (callParameterDescriptor != null
                    && callParameterDescriptor.equals(parameterDescriptorExtractor.apply(candidate))) {
                parameterMatch.add(candidate);
            }
        }
        if (!parameterMatch.isEmpty()) {
            return parameterMatch;
        }
        if (compatibilityCheck == null) {
            return safe;
        }
        List<T> genericCompatible = new ArrayList<>();
        for (T candidate : safe) {
            if (compatibilityCheck.isCompatible(parameterDescriptorExtractor.apply(candidate),
                    callParameterDescriptor)) {
                genericCompatible.add(candidate);
            }
        }
        return genericCompatible;
    }

    @FunctionalInterface
    public interface ParameterCompatibility {
        boolean isCompatible(String candidateParameterDescriptor, String callParameterDescriptor);
    }

    // ---- 规则 2：装箱/原始类型等价 ----

    /**
     * 将 JNI 签名中的装箱包装类型（如 {@code Ljava/lang/Boolean;}）替换为对应原始类型
     * （{@code Z}），作用于参数段和返回段。无需替换时原样返回。
     */
    public static String unboxJniDescriptors(String sig) {
        if (sig == null || !sig.contains("Ljava/lang/")) {
            return sig;
        }
        int open = sig.indexOf('(');
        int close = sig.lastIndexOf(')');
        if (open < 0 || close <= open) {
            return sig;
        }
        String params = sig.substring(open + 1, close);
        String unboxedParams = replaceBoxedJni(params);
        String returnPart = sig.substring(close + 1);
        String unboxedReturn = replaceBoxedJni(returnPart);
        if (unboxedParams.equals(params) && unboxedReturn.equals(returnPart)) {
            return sig;
        }
        return sig.substring(0, open + 1) + unboxedParams + ")" + unboxedReturn;
    }

    private static String replaceBoxedJni(String s) {
        return s.replace("Ljava/lang/Boolean;", "Z")
                .replace("Ljava/lang/Byte;", "B")
                .replace("Ljava/lang/Character;", "C")
                .replace("Ljava/lang/Short;", "S")
                .replace("Ljava/lang/Integer;", "I")
                .replace("Ljava/lang/Long;", "J")
                .replace("Ljava/lang/Float;", "F")
                .replace("Ljava/lang/Double;", "D");
    }

    /**
     * 简单类名形态的装箱等价：{@code Boolean} -> {@code boolean}、{@code Integer} -> {@code int} 等。
     * 与 {@link #unboxJniDescriptors(String)}（JNI 描述符形态）同源同则，供源码/描述符简单名
     * 对齐场景使用。输入应为已剥泛型/数组/包前缀的裸简单名；非八大装箱名原样返回。
     */
    public static String unboxSimpleTypeName(String simpleTypeName) {
        if (simpleTypeName == null) {
            return null;
        }
        switch (simpleTypeName) {
            case "Boolean":
                return "boolean";
            case "Byte":
                return "byte";
            case "Character":
                return "char";
            case "Short":
                return "short";
            case "Integer":
                return "int";
            case "Long":
                return "long";
            case "Float":
                return "float";
            case "Double":
                return "double";
            default:
                return simpleTypeName;
        }
    }

    // ---- 规则 3：无包名简单类名匹配 ----

    /**
     * 判断 {@code requestedClassName}（预期为无 '.' 的简单名）是否等于
     * {@code actualClassFqn} 的简单（去包名、去外部类前缀）部分。
     */
    public static boolean simpleNameMatches(String requestedClassName, String actualClassFqn) {
        if (requestedClassName == null || requestedClassName.contains(".")
                || actualClassFqn == null || actualClassFqn.isEmpty()) {
            return false;
        }
        return simpleNameOf(actualClassFqn).equals(requestedClassName);
    }

    public static String simpleNameOf(String fqn) {
        if (fqn == null) {
            return null;
        }
        int dollar = fqn.indexOf('$');
        String base = dollar > 0 ? fqn.substring(0, dollar) : fqn;
        int dot = base.lastIndexOf('.');
        return dot >= 0 ? base.substring(dot + 1) : base;
    }

    /**
     * 判断两个类名是否相同，或互为内部类关系（{@code Outer} vs {@code Outer$Inner}）——
     * 源码归档只有 {@code Outer.java}，而字节码/JNI 请求可能指向 {@code Outer$Inner}。
     */
    public static boolean isSameOrEnclosingClassName(String classNameA, String classNameB) {
        if (classNameA == null || classNameB == null) {
            return false;
        }
        return classNameA.equals(classNameB)
                || classNameA.startsWith(classNameB + "$")
                || classNameB.startsWith(classNameA + "$");
    }

    // ---- 组合规则：签名规范化与全部查找别名 ----

    /**
     * 将链上签名规范为构造函数形式（空方法名 -&gt; {@code <init>}）。
     */
    public static String normalizeConstructorSignature(String logicalSignature) {
        if (logicalSignature == null || logicalSignature.isEmpty()) {
            return logicalSignature;
        }
        int paren = logicalSignature.indexOf('(');
        if (paren < 0) {
            return logicalSignature;
        }
        int lastDot = logicalSignature.lastIndexOf('.', paren);
        if (lastDot < 0) {
            return logicalSignature;
        }
        String methodPart = logicalSignature.substring(lastDot + 1, paren);
        if (!methodPart.isEmpty()) {
            return logicalSignature;
        }
        return logicalSignature.substring(0, lastDot) + ".<init>" + logicalSignature.substring(paren);
    }

    /**
     * 生成签名的全部等价查找 key：原始、规范化（构造函数）、去返回类型、
     * 构造函数类名别名（{@code Class.<init>(...)} <-> {@code Class.Class(...)}）、
     * 以及装箱->原始类型展开后的以上全部变体。
     */
    public static List<String> allLookupKeys(String chainSignature) {
        Set<String> keys = new LinkedHashSet<>();
        if (chainSignature == null || chainSignature.isEmpty()) {
            return new ArrayList<>();
        }
        keys.add(chainSignature);
        String normalized = normalizeConstructorSignature(chainSignature);
        if (normalized != null) {
            keys.add(normalized);
        }
        String withoutReturn = JvmTypeConverter.stripReturnDescriptor(chainSignature);
        if (withoutReturn != null) {
            keys.add(withoutReturn);
        }
        String withoutReturnNorm = JvmTypeConverter.stripReturnDescriptor(normalized);
        if (withoutReturnNorm != null) {
            keys.add(withoutReturnNorm);
        }
        addConstructorAliasKeys(keys, chainSignature);
        if (normalized != null) {
            addConstructorAliasKeys(keys, normalized);
        }
        String unboxed = unboxJniDescriptors(chainSignature);
        if (unboxed != null && !unboxed.equals(chainSignature)) {
            keys.add(unboxed);
            String unboxedWithoutReturn = JvmTypeConverter.stripReturnDescriptor(unboxed);
            if (unboxedWithoutReturn != null) {
                keys.add(unboxedWithoutReturn);
            }
            addConstructorAliasKeys(keys, unboxed);
        }
        return new ArrayList<>(keys);
    }

    private static void addConstructorAliasKeys(Set<String> keys, String logicalSignature) {
        if (logicalSignature == null) {
            return;
        }
        int paren = logicalSignature.indexOf('(');
        if (paren <= 0) {
            return;
        }
        int lastDot = logicalSignature.lastIndexOf('.', paren);
        if (lastDot < 0) {
            return;
        }
        String methodPart = logicalSignature.substring(lastDot + 1, paren);
        if (methodPart.isEmpty()) {
            keys.add(logicalSignature);
        } else if ("<init>".equals(methodPart)) {
            String classFqn = logicalSignature.substring(0, lastDot);
            int dollar = classFqn.lastIndexOf('$');
            int dot = classFqn.lastIndexOf('.');
            int sep = Math.max(dollar, dot);
            String simple = sep >= 0 ? classFqn.substring(sep + 1) : classFqn;
            if (!simple.isEmpty()) {
                keys.add(classFqn + "." + simple + logicalSignature.substring(paren));
            }
        }
    }
}
