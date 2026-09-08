package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.neo4j.MethodLogicalIdNormalizer;

import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * 将反射解析出的 (类, 方法, 参数描述) 映射为调用图方法键集合（含 logicalId 别名对齐）。
 */
public final class ReflectionTargetResolver {

    private ReflectionTargetResolver() {
    }

    public static Set<String> resolve(String classFqn,
                                      String methodName,
                                      String paramJvmDesc,
                                      Map<String, String> globalIndex,
                                      boolean constructor,
                                      int maxTargets) {
        Set<String> keys = new LinkedHashSet<String>();
        if (classFqn == null || classFqn.isEmpty() || methodName == null || methodName.isEmpty()) {
            return keys;
        }
        String safeDesc = paramJvmDesc != null ? paramJvmDesc : "()";
        int argCount = ReflectionCallGraphEnhancer.countJvmParams(safeDesc);

        keys.addAll(MethodLogicalIdNormalizer.resolveAliases(classFqn, methodName, safeDesc, globalIndex));

        String globalKey = classFqn + "." + methodName + "#" + argCount;
        if (globalIndex != null && globalIndex.containsKey(globalKey)) {
            String exact = globalIndex.get(globalKey);
            if (exact != null) {
                keys.add(exact);
            } else {
                keys.addAll(findIndexedMethods(globalIndex, classFqn, methodName));
            }
        } else if (globalIndex != null && argCount == 0 && !constructor) {
            keys.addAll(findIndexedMethods(globalIndex, classFqn, methodName));
        }

        if (constructor) {
            keys.add(classFqn + ".<init>" + safeDesc);
        }

        if (keys.isEmpty()) {
            keys.add(classFqn + "." + methodName + safeDesc);
        }
        return limit(keys, maxTargets);
    }

    /**
     * 动态方法名回退：类名不可解析时，将字面量方法名映射到项目内所有同名方法（有上限）。
     */
    public static Set<String> resolveByMethodNameAcrossProject(String methodName,
                                                               Map<String, String> globalIndex,
                                                               int maxTargets) {
        return resolveByMethodNameAcrossPackage(methodName, null, globalIndex, maxTargets);
    }

    /**
     * 动态方法名回退：类名不可解析时，优先限定在当前包前缀内匹配同名方法。
     */
    public static Set<String> resolveByMethodNameAcrossPackage(String methodName,
                                                               String packagePrefix,
                                                               Map<String, String> globalIndex,
                                                               int maxTargets) {
        Set<String> keys = new LinkedHashSet<String>();
        if (methodName == null || methodName.isEmpty() || globalIndex == null) {
            return keys;
        }
        String needle = "." + methodName + "(";
        String prefix = packagePrefix != null && !packagePrefix.isEmpty() ? packagePrefix + "." : null;
        for (String fullKey : globalIndex.values()) {
            if (fullKey != null
                    && fullKey.contains(needle)
                    && (prefix == null || fullKey.startsWith(prefix))) {
                keys.add(fullKey);
                if (keys.size() >= maxTargets) {
                    break;
                }
            }
        }
        return keys;
    }

    /**
     * 动态方法名回退：类名已知、方法名未知时，按参数个数在该类内补候选方法。
     */
    public static Set<String> resolveByClassAndArgCount(String classFqn,
                                                        int argCount,
                                                        Map<String, String> globalIndex,
                                                        int maxTargets) {
        Set<String> keys = new LinkedHashSet<String>();
        if (classFqn == null || classFqn.isEmpty() || globalIndex == null || argCount < 0) {
            return keys;
        }
        String prefix = classFqn + ".";
        for (String fullKey : globalIndex.values()) {
            if (fullKey == null || !fullKey.startsWith(prefix)) {
                continue;
            }
            if ("<init>".equals(com.codeaudit.code_audit_backend.neo4j.MethodLogicalIdParser
                    .parse(fullKey).getMethodName())) {
                continue;
            }
            String params = MethodLogicalIdNormalizer.paramDescriptorPart(fullKey);
            if (ReflectionCallGraphEnhancer.countJvmParams(params) == argCount) {
                keys.add(fullKey);
                if (keys.size() >= maxTargets) {
                    break;
                }
            }
        }
        return keys;
    }

    public static boolean isProjectClass(String classFqn, Map<String, String> globalIndex) {
        if (classFqn == null || classFqn.isEmpty() || globalIndex == null || globalIndex.isEmpty()) {
            return false;
        }
        String prefix = classFqn + ".";
        for (String key : globalIndex.keySet()) {
            if (key.startsWith(prefix)) {
                return true;
            }
        }
        for (String fullKey : globalIndex.values()) {
            if (fullKey != null && fullKey.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    static Set<String> findIndexedMethods(Map<String, String> globalIndex,
                                          String classFqn,
                                          String methodName) {
        return MethodLogicalIdNormalizer.findMatchingLogicalIds(
                classFqn, methodName, null, globalIndex.values());
    }

    static Set<String> limit(Set<String> keys, int maxTargets) {
        if (keys.size() <= maxTargets) {
            return keys;
        }
        Set<String> limited = new LinkedHashSet<String>();
        int i = 0;
        for (String k : keys) {
            limited.add(k);
            if (++i >= maxTargets) {
                break;
            }
        }
        return limited;
    }
}
