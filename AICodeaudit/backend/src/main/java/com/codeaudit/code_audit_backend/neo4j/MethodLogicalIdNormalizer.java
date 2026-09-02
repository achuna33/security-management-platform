package com.codeaudit.code_audit_backend.neo4j;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * 调用图方法键规范化：对齐 AST（无返回类型）与字节码/索引（含返回类型）描述符。
 */
public final class MethodLogicalIdNormalizer {

    private MethodLogicalIdNormalizer() {
    }

    /** 仅参数描述符部分，如 {@code (Ljava/lang/String;)} */
    public static String paramDescriptorPart(String logicalId) {
        if (logicalId == null || logicalId.isEmpty()) {
            return "()";
        }
        int open = logicalId.indexOf('(');
        if (open < 0) {
            return "()";
        }
        int close = logicalId.indexOf(')', open);
        if (close < 0) {
            return logicalId.substring(open);
        }
        return logicalId.substring(open, close + 1);
    }

    /** 类名 + 方法名，不含参数与返回类型 */
    public static String methodHead(String logicalId) {
        if (logicalId == null || logicalId.isEmpty()) {
            return "";
        }
        int open = logicalId.indexOf('(');
        return open >= 0 ? logicalId.substring(0, open) : logicalId;
    }

    public static boolean sameMethodIdentity(String classFqn,
                                             String methodName,
                                             String paramJvmDesc,
                                             String candidateLogicalId) {
        if (candidateLogicalId == null || candidateLogicalId.isEmpty()) {
            return false;
        }
        MethodLogicalIdParser.ParsedMethodKey parsed = MethodLogicalIdParser.parse(candidateLogicalId);
        if (!classFqn.equals(parsed.getClassName()) || !methodName.equals(parsed.getMethodName())) {
            return false;
        }
        if (paramJvmDesc == null || paramJvmDesc.isEmpty()) {
            return true;
        }
        return paramJvmDesc.equals(paramDescriptorPart(candidateLogicalId));
    }

    /**
     * 在候选集合中查找与 (class, method, params) 一致的所有 logicalId（含不同返回类型写法）。
     */
    public static Set<String> findMatchingLogicalIds(String classFqn,
                                                     String methodName,
                                                     String paramJvmDesc,
                                                     Collection<String> candidates) {
        Set<String> matches = new LinkedHashSet<String>();
        if (candidates == null || classFqn == null || methodName == null) {
            return matches;
        }
        for (String candidate : candidates) {
            if (sameMethodIdentity(classFqn, methodName, paramJvmDesc, candidate)) {
                matches.add(candidate);
            }
        }
        return matches;
    }

    /**
     * 从 globalDeclarationIndex 的 value 集 + key 派生信息中收集所有可连通别名。
     */
    public static Set<String> resolveAliases(String classFqn,
                                             String methodName,
                                             String paramJvmDesc,
                                             Map<String, String> globalIndex) {
        Set<String> aliases = new LinkedHashSet<String>();
        if (globalIndex == null || globalIndex.isEmpty()) {
            return aliases;
        }
        aliases.addAll(findMatchingLogicalIds(classFqn, methodName, paramJvmDesc, globalIndex.values()));
        String head = classFqn + "." + methodName;
        String params = paramJvmDesc != null ? paramJvmDesc : "()";
        aliases.add(head + params);
        return aliases;
    }
}
