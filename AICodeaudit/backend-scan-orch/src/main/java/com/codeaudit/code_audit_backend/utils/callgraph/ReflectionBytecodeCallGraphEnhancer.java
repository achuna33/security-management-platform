package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.config.ReflectionCallGraphSettings;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 字节码路径反射补边：在含 {@code Method.invoke} / {@code Constructor.newInstance} 的方法内，
 * 根据 {@code ldc} 字符串常量或 {@code ldc Class} 序列推断目标类与方法名。
 */
public final class ReflectionBytecodeCallGraphEnhancer {

    private static final Logger log = LoggerFactory.getLogger(ReflectionBytecodeCallGraphEnhancer.class);

    private ReflectionBytecodeCallGraphEnhancer() {
    }

    public static void enhance(MethodNode methodNode,
                               String callerKey,
                               Map<String, String> globalDeclarationIndex,
                               Set<String> calleesOut) {
        ReflectionCallGraphSettings settings = ReflectionCallGraphSettings.current();
        if (!settings.isEnabled() || methodNode == null || calleesOut == null) {
            return;
        }
        if (methodNode.instructions == null || methodNode.instructions.size() == 0) {
            return;
        }

        boolean hasReflectInvoke = false;
        boolean hasReflectNewInstance = false;
        List<String> orderedStrings = new ArrayList<String>();
        List<String> orderedClasses = new ArrayList<String>();

        for (AbstractInsnNode insn : methodNode.instructions) {
            if (insn instanceof LdcInsnNode) {
                Object cst = ((LdcInsnNode) insn).cst;
                if (cst instanceof String) {
                    orderedStrings.add((String) cst);
                } else if (cst instanceof Type) {
                    Type type = (Type) cst;
                    if (type.getSort() == Type.OBJECT) {
                        orderedClasses.add(type.getClassName());
                    }
                }
            } else if (insn instanceof MethodInsnNode) {
                MethodInsnNode min = (MethodInsnNode) insn;
                if ("java/lang/reflect/Method".equals(min.owner) && "invoke".equals(min.name)) {
                    hasReflectInvoke = true;
                }
                if ("java/lang/reflect/Constructor".equals(min.owner) && "newInstance".equals(min.name)) {
                    hasReflectNewInstance = true;
                }
                if ("java/lang/Class".equals(min.owner) && "newInstance".equals(min.name)) {
                    hasReflectNewInstance = true;
                }
            }
        }

        if (!hasReflectInvoke && !hasReflectNewInstance) {
            return;
        }

        Map<String, String> indexSafe = globalDeclarationIndex != null
                ? globalDeclarationIndex : java.util.Collections.<String, String>emptyMap();
        int window = settings.getBytecodeMethodNameWindow();
        int maxTargets = settings.getMaxTargetsPerSite();
        Set<String> added = new LinkedHashSet<String>();

        added.addAll(resolveFromStringLiterals(
                orderedStrings, indexSafe, settings, hasReflectInvoke, hasReflectNewInstance, window, maxTargets));
        added.addAll(resolveFromClassLiterals(
                orderedClasses, orderedStrings, indexSafe, settings, hasReflectInvoke, hasReflectNewInstance,
                window, maxTargets));

        if (!added.isEmpty()) {
            calleesOut.addAll(added);
            log.debug("[Reflection][bytecode] caller={} addedEdges={}", callerKey, added.size());
        }
    }

    private static Set<String> resolveFromStringLiterals(List<String> orderedStrings,
                                                       Map<String, String> indexSafe,
                                                       ReflectionCallGraphSettings settings,
                                                       boolean hasReflectInvoke,
                                                       boolean hasReflectNewInstance,
                                                       int window,
                                                       int maxTargets) {
        Set<String> added = new LinkedHashSet<String>();
        for (int i = 0; i < orderedStrings.size(); i++) {
            String candidateClass = orderedStrings.get(i);
            if (!looksLikeFqn(candidateClass)) {
                continue;
            }
            if (settings.isBytecodeRequireProjectClass()
                    && !ReflectionTargetResolver.isProjectClass(candidateClass, indexSafe)) {
                continue;
            }
            String methodName = findMethodNameAfter(orderedStrings, i, window);
            if (methodName != null && hasReflectInvoke) {
                added.addAll(ReflectionTargetResolver.resolve(
                        candidateClass, methodName, "()", indexSafe, false, maxTargets));
            }
            if (hasReflectNewInstance) {
                added.addAll(ReflectionTargetResolver.resolve(
                        candidateClass, "<init>", "()", indexSafe, true, maxTargets));
            }
        }
        return added;
    }

    private static Set<String> resolveFromClassLiterals(List<String> orderedClasses,
                                                        List<String> orderedStrings,
                                                        Map<String, String> indexSafe,
                                                        ReflectionCallGraphSettings settings,
                                                        boolean hasReflectInvoke,
                                                        boolean hasReflectNewInstance,
                                                        int window,
                                                        int maxTargets) {
        Set<String> added = new LinkedHashSet<String>();
        for (int i = 0; i < orderedClasses.size(); i++) {
            String candidateClass = orderedClasses.get(i);
            if (candidateClass == null || candidateClass.isEmpty()) {
                continue;
            }
            if (settings.isBytecodeRequireProjectClass()
                    && !ReflectionTargetResolver.isProjectClass(candidateClass, indexSafe)) {
                continue;
            }
            String methodName = findMethodNameNearClassLiteral(orderedStrings, i, window);
            if (methodName != null && hasReflectInvoke) {
                added.addAll(ReflectionTargetResolver.resolve(
                        candidateClass, methodName, "()", indexSafe, false, maxTargets));
            }
            if (hasReflectNewInstance) {
                added.addAll(ReflectionTargetResolver.resolve(
                        candidateClass, "<init>", "()", indexSafe, true, maxTargets));
            }
        }
        return added;
    }

    private static String findMethodNameAfter(List<String> strings, int classIndex, int window) {
        int end = Math.min(strings.size(), classIndex + window);
        for (int j = classIndex + 1; j < end; j++) {
            if (looksLikeMethodName(strings.get(j))) {
                return strings.get(j);
            }
        }
        return null;
    }

    /** ldc Class 之后，在字符串常量列表中取第 i 个 Class 之后最近的方法名字面量。 */
    private static String findMethodNameNearClassLiteral(List<String> strings, int classIndex, int window) {
        if (strings.isEmpty()) {
            return null;
        }
        int end = Math.min(strings.size(), classIndex + window + 1);
        for (int j = classIndex; j < end; j++) {
            if (looksLikeMethodName(strings.get(j))) {
                return strings.get(j);
            }
        }
        return null;
    }

    static boolean looksLikeFqn(String s) {
        if (s == null || s.isEmpty() || s.indexOf(' ') >= 0) {
            return false;
        }
        int dot = s.indexOf('.');
        if (dot <= 0 || dot >= s.length() - 1) {
            return false;
        }
        return s.matches("^[a-zA-Z_$][\\w$]*(\\.[a-zA-Z_$][\\w$]*)+$");
    }

    static boolean looksLikeMethodName(String s) {
        if (s == null || s.isEmpty() || looksLikeFqn(s)) {
            return false;
        }
        if (!s.matches("^[a-zA-Z_$][\\w$]*$")) {
            return false;
        }
        if (s.length() > 48) {
            return false;
        }
        return !isCommonNonMethodLiteral(s);
    }

    private static boolean isCommonNonMethodLiteral(String s) {
        return "UTF-8".equals(s)
                || "true".equals(s)
                || "false".equals(s)
                || "GET".equals(s)
                || "POST".equals(s);
    }
}
