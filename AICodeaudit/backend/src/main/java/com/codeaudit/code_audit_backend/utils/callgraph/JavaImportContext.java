package com.codeaudit.code_audit_backend.utils.callgraph;

import com.github.javaparser.ast.CompilationUnit;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * 编译单元 import 上下文：普通类型 import + static import（单成员 / 通配符）。
 */
public final class JavaImportContext {

    private final Map<String, String> typeImports;
    private final Set<String> typeWildcardPackages;
    private final Map<String, String> staticMemberOwners;
    private final Set<String> staticWildcardOwners;

    public JavaImportContext(Map<String, String> typeImports,
                             Map<String, String> staticMemberOwners,
                             Set<String> staticWildcardOwners) {
        this(typeImports, Collections.<String>emptySet(), staticMemberOwners, staticWildcardOwners);
    }

    public JavaImportContext(Map<String, String> typeImports,
                             Set<String> typeWildcardPackages,
                             Map<String, String> staticMemberOwners,
                             Set<String> staticWildcardOwners) {
        this.typeImports = typeImports != null ? typeImports : Collections.<String, String>emptyMap();
        this.typeWildcardPackages = typeWildcardPackages != null
                ? typeWildcardPackages : Collections.<String>emptySet();
        this.staticMemberOwners = staticMemberOwners != null
                ? staticMemberOwners : Collections.<String, String>emptyMap();
        this.staticWildcardOwners = staticWildcardOwners != null
                ? staticWildcardOwners : Collections.<String>emptySet();
    }

    public static JavaImportContext from(CompilationUnit cu) {
        Map<String, String> types = new HashMap<String, String>();
        Set<String> typeWildcards = new HashSet<String>();
        Map<String, String> staticMembers = new HashMap<String, String>();
        Set<String> staticWildcards = new HashSet<String>();
        if (cu == null) {
            return new JavaImportContext(types, typeWildcards, staticMembers, staticWildcards);
        }
        cu.getImports().forEach(imp -> {
            String fqn = imp.getNameAsString();
            if (imp.isStatic()) {
                if (imp.isAsterisk()) {
                    staticWildcards.add(fqn);
                } else {
                    int dot = fqn.lastIndexOf('.');
                    if (dot > 0) {
                        staticMembers.put(fqn.substring(dot + 1), fqn.substring(0, dot));
                    }
                }
                return;
            }
            if (imp.isAsterisk()) {
                typeWildcards.add(fqn);
                return;
            }
            int dot = fqn.lastIndexOf('.');
            if (dot > 0) {
                types.put(fqn.substring(dot + 1), fqn);
            }
        });
        return new JavaImportContext(types, typeWildcards, staticMembers, staticWildcards);
    }

    public Map<String, String> getTypeImports() {
        return typeImports;
    }

    public Set<String> getTypeWildcardPackages() {
        return typeWildcardPackages;
    }

    /**
     * 无 scope 的方法调用（如 {@code abs(x)}）解析静态 import 的 owner 类。
     */
    public String resolveStaticCallOwner(String methodName) {
        if (methodName == null || methodName.isEmpty()) {
            return null;
        }
        if (staticMemberOwners.containsKey(methodName)) {
            return staticMemberOwners.get(methodName);
        }
        if (staticWildcardOwners.isEmpty()) {
            return null;
        }
        for (String owner : staticWildcardOwners) {
            if (StaticImportHeuristics.likelyStaticMethod(owner, methodName)) {
                return owner;
            }
        }
        return null;
    }

    /**
     * 常见 JDK 工具类 static import 通配符的启发式匹配。
     */
    static final class StaticImportHeuristics {

        private StaticImportHeuristics() {
        }

        static boolean likelyStaticMethod(String ownerFqn, String methodName) {
            if (ownerFqn == null || methodName == null) {
                return false;
            }
            String simple = ownerFqn.contains(".")
                    ? ownerFqn.substring(ownerFqn.lastIndexOf('.') + 1)
                    : ownerFqn;
            if ("Math".equals(simple)) {
                return isMathMethod(methodName);
            }
            if ("Objects".equals(simple)) {
                return "requireNonNull".equals(methodName)
                        || "equals".equals(methodName)
                        || "hash".equals(methodName)
                        || "isNull".equals(methodName)
                        || "nonNull".equals(methodName)
                        || "deepEquals".equals(methodName);
            }
            if ("Collections".equals(simple)) {
                return methodName.startsWith("empty")
                        || methodName.startsWith("singleton")
                        || methodName.startsWith("unmodifiable")
                        || "sort".equals(methodName)
                        || "reverse".equals(methodName);
            }
            if ("Arrays".equals(simple)) {
                return methodName.startsWith("asList")
                        || methodName.startsWith("copyOf")
                        || methodName.startsWith("equals")
                        || methodName.startsWith("fill")
                        || methodName.startsWith("sort");
            }
            return false;
        }

        private static boolean isMathMethod(String methodName) {
            return "abs".equals(methodName)
                    || "max".equals(methodName)
                    || "min".equals(methodName)
                    || "sqrt".equals(methodName)
                    || "pow".equals(methodName)
                    || "sin".equals(methodName)
                    || "cos".equals(methodName)
                    || "tan".equals(methodName)
                    || "round".equals(methodName)
                    || "floor".equals(methodName)
                    || "ceil".equals(methodName)
                    || "random".equals(methodName)
                    || "toRadians".equals(methodName)
                    || "toDegrees".equals(methodName);
        }
    }
}
