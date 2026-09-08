package com.codeaudit.code_audit_backend.utils.callgraph;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * 类级反射上下文：静态/实例字段上的 Class、Method 绑定，供同类跨方法使用。
 */
public final class ReflectionClassContext {

    private final Map<String, ReflectiveClassTarget> classFields;
    private final Map<String, ReflectiveMethodTarget> methodFields;

    ReflectionClassContext(Map<String, ReflectiveClassTarget> classFields,
                           Map<String, ReflectiveMethodTarget> methodFields) {
        this.classFields = classFields != null ? classFields : new HashMap<String, ReflectiveClassTarget>();
        this.methodFields = methodFields != null ? methodFields : new HashMap<String, ReflectiveMethodTarget>();
    }

    public static ReflectionClassContext empty() {
        return new ReflectionClassContext(new HashMap<String, ReflectiveClassTarget>(),
                new HashMap<String, ReflectiveMethodTarget>());
    }

    ReflectiveClassTarget classField(String name) {
        return classFields.get(name);
    }

    ReflectiveMethodTarget methodField(String name) {
        return methodFields.get(name);
    }

    public static ReflectionClassContext collect(TypeDeclaration<?> typeDecl,
                                          String classFqn,
                                          String packageName,
                                          Map<String, String> importMap,
                                          Map<String, String> staticStringFields) {
        Set<String> fieldNames = new HashSet<String>();
        for (FieldDeclaration fd : typeDecl.getFields()) {
            for (VariableDeclarator vd : fd.getVariables()) {
                fieldNames.add(vd.getNameAsString());
            }
        }
        if (fieldNames.isEmpty()) {
            return empty();
        }

        Map<String, ReflectiveClassTarget> classFields =
                new HashMap<String, ReflectiveClassTarget>();
        Map<String, ReflectiveMethodTarget> methodFields =
                new HashMap<String, ReflectiveMethodTarget>();

        for (Node member : typeDecl.getMembers()) {
            member.findAll(AssignExpr.class).forEach(ae -> {
                String fieldName = resolveFieldName(ae.getTarget(), fieldNames);
                if (fieldName == null) {
                    return;
                }
                bindFieldAssignment(fieldName, ae.getValue(), classFields, methodFields,
                        packageName, importMap, staticStringFields);
            });
            member.findAll(VariableDeclarator.class).forEach(vd -> {
                if (!vd.getInitializer().isPresent()) {
                    return;
                }
                String fieldName = vd.getNameAsString();
                if (!fieldNames.contains(fieldName)) {
                    return;
                }
                bindFieldAssignment(fieldName, vd.getInitializer().get(), classFields, methodFields,
                        packageName, importMap, staticStringFields);
            });
        }
        return new ReflectionClassContext(classFields, methodFields);
    }

    private static String resolveFieldName(Expression target, Set<String> fieldNames) {
        if (target instanceof NameExpr) {
            String n = ((NameExpr) target).getNameAsString();
            return fieldNames.contains(n) ? n : null;
        }
        if (target instanceof FieldAccessExpr) {
            FieldAccessExpr fa = (FieldAccessExpr) target;
            String n = fa.getNameAsString();
            if (!fieldNames.contains(n)) {
                return null;
            }
            Expression scope = fa.getScope();
            if (scope instanceof NameExpr && "this".equals(((NameExpr) scope).getNameAsString())) {
                return n;
            }
            if (scope instanceof com.github.javaparser.ast.expr.ThisExpr) {
                return n;
            }
            if (scope == null) {
                return n;
            }
        }
        return null;
    }

    private static void bindFieldAssignment(String fieldName,
                                            Expression value,
                                            Map<String, ReflectiveClassTarget> classFields,
                                            Map<String, ReflectiveMethodTarget> methodFields,
                                            String packageName,
                                            Map<String, String> importMap,
                                            Map<String, String> staticStringFields) {
        ReflectiveClassTarget cls =
                ReflectionCallGraphEnhancer.parseReflectiveClassExpr(
                        value, null, packageName, importMap, staticStringFields, null);
        if (cls != null) {
            classFields.put(fieldName, cls);
            return;
        }
        if (value instanceof MethodCallExpr) {
            MethodCallExpr call = (MethodCallExpr) value;
            String n = call.getNameAsString();
            if ("getMethod".equals(n) || "getDeclaredMethod".equals(n)) {
                ReflectiveMethodTarget mt =
                        ReflectionCallGraphEnhancer.parseGetMethodCall(
                                call, null, packageName, importMap, staticStringFields, null, classFields);
                if (mt != null) {
                    methodFields.put(fieldName, mt);
                }
            }
        }
    }
}
