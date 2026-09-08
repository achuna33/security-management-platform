package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.config.ReflectionCallGraphSettings;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.EnumConstantDeclaration;
import com.github.javaparser.ast.body.EnumDeclaration;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.ClassExpr;
import com.github.javaparser.ast.expr.EnclosedExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.expr.VariableDeclarationExpr;
import com.github.javaparser.ast.stmt.ExpressionStmt;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 反射调用图补边（AST）：为可静态解析的反射调用补充 {@code CALLS} 目标。
 */
public final class ReflectionCallGraphEnhancer {

    private static final Logger log = LoggerFactory.getLogger(ReflectionCallGraphEnhancer.class);
    public static final String SYNTHETIC_REASON_DYNAMIC_FALLBACK = "reflection-dynamic-fallback";

    private static final ThreadLocal<Map<String, String>> SYNTHETIC_EDGE_REASONS =
            new ThreadLocal<Map<String, String>>() {
                @Override
                protected Map<String, String> initialValue() {
                    return new HashMap<String, String>();
                }
            };

    private ReflectionCallGraphEnhancer() {
    }

    public static void enhance(Node methodBody,
                               String callerKey,
                               String currentClassFqn,
                               String packageName,
                               Map<String, String> importMap,
                               Map<String, String> globalDeclarationIndex,
                               Set<String> calleesOut) {
        enhance(methodBody, callerKey, currentClassFqn, packageName, importMap,
                globalDeclarationIndex, calleesOut, ReflectionClassContext.empty());
    }

    public static void enhance(Node methodBody,
                               String callerKey,
                               String currentClassFqn,
                               String packageName,
                               Map<String, String> importMap,
                               Map<String, String> globalDeclarationIndex,
                               Set<String> calleesOut,
                               ReflectionClassContext classContext) {
        ReflectionCallGraphSettings settings = ReflectionCallGraphSettings.current();
        if (!settings.isEnabled() || methodBody == null || calleesOut == null) {
            return;
        }

        Map<String, String> importSafe = importMap != null ? importMap : new HashMap<String, String>();
        Map<String, String> indexSafe = globalDeclarationIndex != null
                ? globalDeclarationIndex : new HashMap<String, String>();
        String pkg = packageName != null ? packageName : packageFromFqn(currentClassFqn);
        int maxTargets = settings.getMaxTargetsPerSite();

        Map<String, String> staticStringFields = collectStaticStringFields(methodBody);
        ReflectionBindings bindings = ReflectionBindings.collect(
                methodBody, pkg, importSafe, staticStringFields, classContext);

        Set<String> added = new LinkedHashSet<String>();
        for (MethodCallExpr call : methodBody.findAll(MethodCallExpr.class)) {
            String name = call.getNameAsString();
            if ("invoke".equals(name) && isReflectInvoke(call)) {
                Set<String> targets = resolveInvokeTargets(call, bindings, pkg, importSafe,
                        indexSafe, maxTargets, staticStringFields, classContext);
                if (targets.isEmpty() && settings.isDynamicMethodNameFallback()) {
                    targets = resolveDynamicFallback(call, bindings, pkg, importSafe,
                            indexSafe, staticStringFields, classContext, maxTargets);
                    markSyntheticEdges(callerKey, targets, SYNTHETIC_REASON_DYNAMIC_FALLBACK);
                }
                added.addAll(targets);
            } else if ("newInstance".equals(name) && isReflectNewInstance(call)) {
                added.addAll(resolveNewInstanceTargets(call, bindings, pkg, importSafe,
                        indexSafe, maxTargets, staticStringFields, classContext));
            } else if ("invokeMethod".equals(name) && isSpringReflectionUtils(call)) {
                added.addAll(resolveSpringInvokeMethod(call, bindings, pkg, importSafe,
                        indexSafe, maxTargets, staticStringFields, classContext));
            }
        }

        if (!added.isEmpty()) {
            calleesOut.addAll(added);
            log.debug("[Reflection][ast] caller={} addedEdges={}", callerKey, added.size());
        }
    }

    public static void clearSyntheticEdgeReasons() {
        SYNTHETIC_EDGE_REASONS.get().clear();
    }

    public static Map<String, String> snapshotSyntheticEdgeReasons() {
        return new HashMap<String, String>(SYNTHETIC_EDGE_REASONS.get());
    }

    public static String syntheticEdgeKey(String callerKey, String calleeKey) {
        return (callerKey != null ? callerKey : "") + "\u0000" + (calleeKey != null ? calleeKey : "");
    }

    private static void markSyntheticEdges(String callerKey, Set<String> targets, String reason) {
        if (callerKey == null || targets == null || targets.isEmpty()) {
            return;
        }
        Map<String, String> reasons = SYNTHETIC_EDGE_REASONS.get();
        for (String target : targets) {
            if (target != null && !target.isEmpty()) {
                reasons.put(syntheticEdgeKey(callerKey, target), reason);
            }
        }
    }

    private static boolean isReflectInvoke(MethodCallExpr call) {
        if (!"invoke".equals(call.getNameAsString())) {
            return false;
        }
        if (parseReflectiveMethodChain(call, null, null, null, null, null) != null) {
            return true;
        }
        return call.getScope().isPresent() && isMethodLikeScope(call.getScope().get());
    }

    private static boolean isReflectNewInstance(MethodCallExpr call) {
        if (!"newInstance".equals(call.getNameAsString()) || !call.getScope().isPresent()) {
            return false;
        }
        Expression scope = call.getScope().get();
        if (scope instanceof MethodCallExpr) {
            String n = ((MethodCallExpr) scope).getNameAsString();
            return "getConstructor".equals(n) || "getDeclaredConstructor".equals(n)
                    || "forName".equals(n);
        }
        return scope instanceof NameExpr
                || parseReflectiveClassExpr(scope, null, null, null, null, null) != null;
    }

    private static boolean isMethodLikeScope(Expression scope) {
        if (scope instanceof NameExpr) {
            return true;
        }
        if (scope instanceof MethodCallExpr) {
            String n = ((MethodCallExpr) scope).getNameAsString();
            return "getMethod".equals(n) || "getDeclaredMethod".equals(n) || "get".equals(n);
        }
        return false;
    }

    private static Set<String> resolveInvokeTargets(MethodCallExpr invokeCall,
                                                    ReflectionBindings bindings,
                                                    String packageName,
                                                    Map<String, String> importMap,
                                                    Map<String, String> globalIndex,
                                                    int maxTargets,
                                                    Map<String, String> staticStringFields,
                                                    ReflectionClassContext classContext) {
        ReflectiveMethodTarget chained = parseReflectiveMethodChain(invokeCall, bindings, packageName,
                importMap, staticStringFields, classContext);
        if (chained != null) {
            return ReflectionTargetResolver.resolve(
                    chained.classFqn, chained.methodName, chained.paramJvmDesc,
                    globalIndex, false, maxTargets);
        }
        if (!invokeCall.getScope().isPresent()) {
            return new HashSet<String>();
        }
        Expression scope = invokeCall.getScope().get();
        if (scope instanceof NameExpr) {
            String var = ((NameExpr) scope).getNameAsString();
            ReflectiveMethodTarget bound = bindings.methodVars.get(var);
            if (bound == null && classContext != null) {
                bound = classContext.methodField(var);
            }
            if (bound != null) {
                return ReflectionTargetResolver.resolve(
                        bound.classFqn, bound.methodName, bound.paramJvmDesc,
                        globalIndex, false, maxTargets);
            }
        }
        if (scope instanceof MethodCallExpr) {
            ReflectiveMethodTarget fromMap = bindings.methodFromMapGet((MethodCallExpr) scope,
                    packageName, importMap, staticStringFields);
            if (fromMap != null) {
                return ReflectionTargetResolver.resolve(
                        fromMap.classFqn, fromMap.methodName, fromMap.paramJvmDesc,
                        globalIndex, false, maxTargets);
            }
            ReflectiveMethodTarget fromCall = parseGetMethodCall(
                    (MethodCallExpr) scope, bindings, packageName, importMap, staticStringFields, classContext);
            if (fromCall != null) {
                return ReflectionTargetResolver.resolve(
                        fromCall.classFqn, fromCall.methodName, fromCall.paramJvmDesc,
                        globalIndex, false, maxTargets);
            }
        }
        return new HashSet<String>();
    }

    private static Set<String> resolveNewInstanceTargets(MethodCallExpr newInstanceCall,
                                                         ReflectionBindings bindings,
                                                         String packageName,
                                                         Map<String, String> importMap,
                                                         Map<String, String> globalIndex,
                                                         int maxTargets,
                                                         Map<String, String> staticStringFields,
                                                         ReflectionClassContext classContext) {
        if (!newInstanceCall.getScope().isPresent()) {
            return new HashSet<String>();
        }
        Expression scope = newInstanceCall.getScope().get();
        if (scope instanceof MethodCallExpr) {
            MethodCallExpr scopeCall = (MethodCallExpr) scope;
            String scopeName = scopeCall.getNameAsString();
            if ("getConstructor".equals(scopeName) || "getDeclaredConstructor".equals(scopeName)) {
                ReflectiveCtorTarget ctor = parseGetConstructorCall(scopeCall, bindings, packageName, importMap,
                        staticStringFields, classContext);
                if (ctor != null) {
                    return ReflectionTargetResolver.resolve(
                            ctor.classFqn, "<init>", ctor.paramJvmDesc, globalIndex, true, maxTargets);
                }
            }
            if ("forName".equals(scopeName) && isClassForName(scopeCall)) {
                ReflectiveClassTarget cls = parseReflectiveClassExpr(scopeCall, bindings, packageName, importMap,
                        staticStringFields, classContext);
                if (cls != null) {
                    return ReflectionTargetResolver.resolve(
                            cls.classFqn, "<init>", "()", globalIndex, true, maxTargets);
                }
            }
        }
        ReflectiveClassTarget cls = null;
        if (scope instanceof NameExpr) {
            String var = ((NameExpr) scope).getNameAsString();
            cls = bindings.classVars.get(var);
            if (cls == null && classContext != null) {
                cls = classContext.classField(var);
            }
            if (cls == null) {
                ReflectiveCtorTarget ctor = bindings.ctorVars.get(var);
                if (ctor != null) {
                    return ReflectionTargetResolver.resolve(
                            ctor.classFqn, "<init>", ctor.paramJvmDesc, globalIndex, true, maxTargets);
                }
            }
        } else {
            cls = parseReflectiveClassExpr(scope, bindings, packageName, importMap, staticStringFields, classContext);
        }
        if (cls != null) {
            return ReflectionTargetResolver.resolve(
                    cls.classFqn, "<init>", "()", globalIndex, true, maxTargets);
        }
        return new HashSet<String>();
    }

    private static Set<String> resolveDynamicFallback(MethodCallExpr invokeCall,
                                                      ReflectionBindings bindings,
                                                      String packageName,
                                                      Map<String, String> importMap,
                                                      Map<String, String> globalIndex,
                                                      Map<String, String> staticStringFields,
                                                      ReflectionClassContext classContext,
                                                      int maxTargets) {
        if (!invokeCall.getScope().isPresent()) {
            return new HashSet<String>();
        }
        Expression scope = invokeCall.getScope().get();
        if (!(scope instanceof MethodCallExpr)) {
            return new HashSet<String>();
        }
        MethodCallExpr getMethodCall = (MethodCallExpr) scope;
        String gmName = getMethodCall.getNameAsString();
        if ("get".equals(gmName)) {
            ReflectiveMethodTarget fromMap = bindings.methodFromMapGet(getMethodCall,
                    packageName, importMap, staticStringFields);
            if (fromMap != null) {
                return ReflectionTargetResolver.resolve(
                        fromMap.classFqn, fromMap.methodName, fromMap.paramJvmDesc,
                        globalIndex, false, maxTargets);
            }
        }
        if (!"getMethod".equals(gmName) && !"getDeclaredMethod".equals(gmName)) {
            return new HashSet<String>();
        }
        if (getMethodCall.getArguments().isEmpty()) {
            return new HashSet<String>();
        }
        String methodName = extractStringConstant(
                getMethodCall.getArguments().get(0), bindings, packageName, importMap, staticStringFields);
        ReflectiveClassTarget cls = null;
        if (getMethodCall.getScope().isPresent()) {
            cls = resolveClassExpr(getMethodCall.getScope().get(), bindings, packageName, importMap,
                    staticStringFields, classContext);
        }
        List<String> paramTypes = new ArrayList<String>();
        for (int i = 1; i < getMethodCall.getArguments().size(); i++) {
            String jvm = classExprToJvm(getMethodCall.getArguments().get(i), importMap, packageName);
            if (jvm != null) {
                paramTypes.add(jvm);
            }
        }
        String paramDesc = "(" + join(paramTypes) + ")";
        if (methodName == null && cls != null) {
            return ReflectionTargetResolver.resolveByClassAndArgCount(
                    cls.classFqn, paramTypes.size(), globalIndex, maxTargets);
        }
        if (methodName == null) {
            return new HashSet<String>();
        }
        if (cls != null) {
            return ReflectionTargetResolver.resolve(
                    cls.classFqn, methodName, paramDesc, globalIndex, false, maxTargets);
        }
        Set<String> narrowed = ReflectionTargetResolver.resolveByMethodNameAcrossPackage(
                methodName, packageName, globalIndex, maxTargets);
        if (!narrowed.isEmpty()) {
            return narrowed;
        }
        return ReflectionTargetResolver.resolveByMethodNameAcrossProject(methodName, globalIndex, maxTargets);
    }

    private static boolean isSpringReflectionUtils(MethodCallExpr call) {
        if (!"invokeMethod".equals(call.getNameAsString()) || call.getArguments().isEmpty()) {
            return false;
        }
        if (!call.getScope().isPresent()) {
            return false;
        }
        String scopeText = call.getScope().get().toString();
        return scopeText.contains("ReflectionUtils");
    }

    private static Set<String> resolveSpringInvokeMethod(MethodCallExpr call,
                                                         ReflectionBindings bindings,
                                                         String packageName,
                                                         Map<String, String> importMap,
                                                         Map<String, String> globalIndex,
                                                         int maxTargets,
                                                         Map<String, String> staticStringFields,
                                                         ReflectionClassContext classContext) {
        Expression methodArg = call.getArguments().get(0);
        ReflectiveMethodTarget mt = null;
        if (methodArg instanceof NameExpr) {
            String var = ((NameExpr) methodArg).getNameAsString();
            mt = bindings.methodVars.get(var);
            if (mt == null && classContext != null) {
                mt = classContext.methodField(var);
            }
        } else if (methodArg instanceof MethodCallExpr) {
            MethodCallExpr mc = (MethodCallExpr) methodArg;
            String n = mc.getNameAsString();
            if ("getMethod".equals(n) || "getDeclaredMethod".equals(n)) {
                mt = parseGetMethodCall(mc, bindings, packageName, importMap, staticStringFields, classContext);
            }
        }
        if (mt == null) {
            return new HashSet<String>();
        }
        return ReflectionTargetResolver.resolve(
                mt.classFqn, mt.methodName, mt.paramJvmDesc, globalIndex, false, maxTargets);
    }

    private static ReflectiveMethodTarget parseReflectiveMethodChain(MethodCallExpr invokeCall,
                                                                     ReflectionBindings bindings,
                                                                     String packageName,
                                                                     Map<String, String> importMap,
                                                                     Map<String, String> staticStringFields,
                                                         ReflectionClassContext classContext) {
        if (!invokeCall.getScope().isPresent()) {
            return null;
        }
        Expression scope = invokeCall.getScope().get();
        if (!(scope instanceof MethodCallExpr)) {
            return null;
        }
        MethodCallExpr getMethodCall = (MethodCallExpr) scope;
        String gmName = getMethodCall.getNameAsString();
        if (!"getMethod".equals(gmName) && !"getDeclaredMethod".equals(gmName)) {
            return null;
        }
        return parseGetMethodCall(getMethodCall, bindings, packageName, importMap, staticStringFields, classContext);
    }

    static ReflectiveMethodTarget parseGetMethodCall(MethodCallExpr getMethodCall,
                                                             ReflectionBindings bindings,
                                                             String packageName,
                                                             Map<String, String> importMap,
                                                             Map<String, String> staticStringFields,
                                                             ReflectionClassContext classContext) {
        return parseGetMethodCall(getMethodCall, bindings, packageName, importMap,
                staticStringFields, classContext, null);
    }

    static ReflectiveMethodTarget parseGetMethodCall(MethodCallExpr getMethodCall,
                                                             ReflectionBindings bindings,
                                                             String packageName,
                                                             Map<String, String> importMap,
                                                             Map<String, String> staticStringFields,
                                                             ReflectionClassContext classContext,
                                                             Map<String, ReflectiveClassTarget> fieldClassHints) {
        if (getMethodCall.getArguments().isEmpty()) {
            return null;
        }
        String methodName = extractStringConstant(
                getMethodCall.getArguments().get(0), bindings, packageName, importMap, staticStringFields);
        if (methodName == null) {
            return null;
        }
        ReflectiveClassTarget cls = null;
        if (getMethodCall.getScope().isPresent()) {
            cls = resolveClassExpr(getMethodCall.getScope().get(), bindings, packageName, importMap,
                    staticStringFields, classContext, fieldClassHints);
        }
        if (cls == null) {
            return null;
        }
        List<String> paramTypes = new ArrayList<String>();
        for (int i = 1; i < getMethodCall.getArguments().size(); i++) {
            String jvm = classExprToJvm(getMethodCall.getArguments().get(i), importMap, packageName);
            if (jvm != null) {
                paramTypes.add(jvm);
            }
        }
        return new ReflectiveMethodTarget(cls.classFqn, methodName, "(" + join(paramTypes) + ")");
    }

    private static ReflectiveCtorTarget parseGetConstructorCall(MethodCallExpr getCtorCall,
                                                                ReflectionBindings bindings,
                                                                String packageName,
                                                                Map<String, String> importMap,
                                                                Map<String, String> staticStringFields,
                                                         ReflectionClassContext classContext) {
        String name = getCtorCall.getNameAsString();
        if (!"getConstructor".equals(name) && !"getDeclaredConstructor".equals(name)) {
            return null;
        }
        ReflectiveClassTarget cls = null;
        if (getCtorCall.getScope().isPresent()) {
            cls = resolveClassExpr(getCtorCall.getScope().get(), bindings, packageName, importMap,
                    staticStringFields, classContext);
        }
        if (cls == null) {
            return null;
        }
        List<String> paramTypes = new ArrayList<String>();
        for (Expression arg : getCtorCall.getArguments()) {
            String jvm = classExprToJvm(arg, importMap, packageName);
            if (jvm != null) {
                paramTypes.add(jvm);
            }
        }
        return new ReflectiveCtorTarget(cls.classFqn, "(" + join(paramTypes) + ")");
    }

    static ReflectiveClassTarget parseReflectiveClassExpr(Expression expr,
                                                                  ReflectionBindings bindings,
                                                                  String packageName,
                                                                  Map<String, String> importMap,
                                                                  Map<String, String> staticStringFields,
                                                                  ReflectionClassContext classContext) {
        if (expr instanceof ClassExpr) {
            ClassExpr ce = (ClassExpr) expr;
            String type = ce.getType().asString();
            int lt = type.indexOf('<');
            if (lt != -1) {
                type = type.substring(0, lt).trim();
            }
            return new ReflectiveClassTarget(resolveTypeFqn(type, importMap, packageName));
        }
        if (!(expr instanceof MethodCallExpr)) {
            return null;
        }
        MethodCallExpr call = (MethodCallExpr) expr;
        String callName = call.getNameAsString();
        if ("forName".equals(callName) && isClassForName(call) && !call.getArguments().isEmpty()) {
            String cn = extractStringConstant(call.getArguments().get(0), bindings, packageName, importMap, staticStringFields);
            if (cn != null) {
                return new ReflectiveClassTarget(normalizeClassName(cn));
            }
        }
        if ("loadClass".equals(callName) && !call.getArguments().isEmpty()) {
            String cn = extractStringConstant(call.getArguments().get(0), bindings, packageName, importMap, staticStringFields);
            if (cn != null) {
                return new ReflectiveClassTarget(normalizeClassName(cn));
            }
        }
        return null;
    }

    private static ReflectiveClassTarget resolveClassExpr(Expression expr,
                                                          ReflectionBindings bindings,
                                                          String packageName,
                                                          Map<String, String> importMap,
                                                          Map<String, String> staticStringFields,
                                                          ReflectionClassContext classContext) {
        return resolveClassExpr(expr, bindings, packageName, importMap, staticStringFields, classContext, null);
    }

    private static ReflectiveClassTarget resolveClassExpr(Expression expr,
                                                          ReflectionBindings bindings,
                                                          String packageName,
                                                          Map<String, String> importMap,
                                                          Map<String, String> staticStringFields,
                                                          ReflectionClassContext classContext,
                                                          Map<String, ReflectiveClassTarget> fieldClassHints) {
        ReflectiveClassTarget direct = parseReflectiveClassExpr(expr, bindings, packageName, importMap,
                staticStringFields, classContext);
        if (direct != null) {
            return direct;
        }
        if (expr instanceof NameExpr) {
            String name = ((NameExpr) expr).getNameAsString();
            if (fieldClassHints != null && fieldClassHints.containsKey(name)) {
                return fieldClassHints.get(name);
            }
            if (classContext != null) {
                ReflectiveClassTarget field = classContext.classField(name);
                if (field != null) {
                    return field;
                }
            }
            if (bindings != null) {
                return bindings.classVars.get(name);
            }
        }
        if (expr instanceof FieldAccessExpr) {
            String name = ((FieldAccessExpr) expr).getNameAsString();
            if (classContext != null) {
                ReflectiveClassTarget field = classContext.classField(name);
                if (field != null) {
                    return field;
                }
            }
        }
        if (expr instanceof MethodCallExpr && bindings != null) {
            MethodCallExpr call = (MethodCallExpr) expr;
            if (call.getScope().isPresent() && call.getScope().get() instanceof NameExpr) {
                ReflectiveClassTarget base = bindings.classVars.get(
                        ((NameExpr) call.getScope().get()).getNameAsString());
                if (base != null && "forName".equals(call.getNameAsString())) {
                    String cn = call.getArguments().isEmpty()
                            ? null
                            : extractStringConstant(call.getArguments().get(0), bindings, packageName, importMap, staticStringFields);
                    if (cn != null) {
                        return new ReflectiveClassTarget(normalizeClassName(cn));
                    }
                    return base;
                }
            }
        }
        return null;
    }

    private static boolean isClassForName(MethodCallExpr call) {
        if (!"forName".equals(call.getNameAsString()) || !call.getScope().isPresent()) {
            return false;
        }
        Expression scope = call.getScope().get();
        if (scope instanceof NameExpr) {
            return "Class".equals(((NameExpr) scope).getNameAsString());
        }
        if (scope instanceof FieldAccessExpr) {
            FieldAccessExpr fa = (FieldAccessExpr) scope;
            return "Class".equals(fa.getNameAsString())
                    || "java.lang.Class".equals(fa.toString());
        }
        return false;
    }

    public static Map<String, String> collectStaticStringFieldsForType(TypeDeclaration<?> typeDecl) {
        Map<String, String> out = new HashMap<String, String>();
        if (typeDecl == null) {
            return out;
        }
        collectStaticStringFieldsForType(typeDecl, out);
        return out;
    }

    private static void collectStaticStringFieldsForType(TypeDeclaration<?> typeDecl, Map<String, String> out) {
        for (FieldDeclaration fd : typeDecl.getFields()) {
            if (fd.isStatic()) {
                for (VariableDeclarator vd : fd.getVariables()) {
                    if (!vd.getInitializer().isPresent()) {
                        continue;
                    }
                    String literal = extractStringConstant(
                            vd.getInitializer().get(), null, null, null, out);
                    if (literal != null) {
                        out.put(vd.getNameAsString(), literal);
                        out.put(typeDecl.getNameAsString() + "." + vd.getNameAsString(), literal);
                    }
                }
            }
        }
        collectEnumStringConstants(typeDecl, out);
        for (Node member : typeDecl.getMembers()) {
            if (member instanceof TypeDeclaration) {
                collectStaticStringFieldsForType((TypeDeclaration<?>) member, out);
            }
        }
    }

    private static void collectEnumStringConstants(TypeDeclaration<?> typeDecl, Map<String, String> out) {
        List<EnumDeclaration> enumDeclarations = new ArrayList<EnumDeclaration>();
        if (typeDecl instanceof EnumDeclaration) {
            enumDeclarations.add((EnumDeclaration) typeDecl);
        }
        enumDeclarations.addAll(typeDecl.findAll(EnumDeclaration.class));
        for (EnumDeclaration enumDecl : enumDeclarations) {
            for (EnumConstantDeclaration constant : enumDecl.getEntries()) {
                if (!constant.getArguments().isEmpty()) {
                    String literal = extractStringConstant(
                            constant.getArguments().get(0), null, null, null, out);
                    if (literal != null) {
                        out.put(constant.getNameAsString(), literal);
                        out.put(enumDecl.getNameAsString() + "." + constant.getNameAsString(), literal);
                    }
                }
            }
        }
    }

    private static Map<String, String> collectStaticStringFields(Node methodBody) {
        Map<String, String> out = new HashMap<String, String>();
        Node typeRoot = methodBody;
        while (typeRoot.getParentNode().isPresent()) {
            typeRoot = typeRoot.getParentNode().get();
        }
        if (typeRoot instanceof TypeDeclaration) {
            return collectStaticStringFieldsForType((TypeDeclaration<?>) typeRoot);
        }
        for (TypeDeclaration<?> typeDecl : typeRoot.findAll(TypeDeclaration.class)) {
            collectStaticStringFieldsForType(typeDecl, out);
        }
        for (FieldDeclaration fd : typeRoot.findAll(FieldDeclaration.class)) {
            if (!fd.isStatic()) {
                continue;
            }
            for (VariableDeclarator vd : fd.getVariables()) {
                if (!vd.getInitializer().isPresent()) {
                    continue;
                }
                String literal = extractStringConstant(
                        vd.getInitializer().get(), null, null, null, null);
                if (literal != null) {
                    out.put(vd.getNameAsString(), literal);
                }
            }
        }
        return out;
    }

    static final class ReflectionBindings {
        final Map<String, String> stringVars = new HashMap<String, String>();
        final Map<String, ReflectiveClassTarget> classVars = new HashMap<String, ReflectiveClassTarget>();
        final Map<String, ReflectiveMethodTarget> methodVars = new HashMap<String, ReflectiveMethodTarget>();
        final Map<String, ReflectiveCtorTarget> ctorVars = new HashMap<String, ReflectiveCtorTarget>();
        final Map<String, Map<String, ReflectiveMethodTarget>> methodMaps =
                new HashMap<String, Map<String, ReflectiveMethodTarget>>();

        static ReflectionBindings collect(Node body,
                                          String packageName,
                                          Map<String, String> importMap,
                                          Map<String, String> staticStringFields,
                                          ReflectionClassContext classContext) {
            ReflectionBindings b = new ReflectionBindings();
            bindVariables(body, b, packageName, importMap, staticStringFields, classContext);
            bindMethodMapPuts(body, b, packageName, importMap, staticStringFields, classContext);
            bindVariables(body, b, packageName, importMap, staticStringFields, classContext);
            return b;
        }

        private static void bindVariables(Node body,
                                          ReflectionBindings b,
                                          String packageName,
                                          Map<String, String> importMap,
                                          Map<String, String> staticStringFields,
                                          ReflectionClassContext classContext) {
            body.findAll(VariableDeclarationExpr.class).forEach(vde -> {
                for (VariableDeclarator vd : vde.getVariables()) {
                    if (!vd.getInitializer().isPresent()) {
                        continue;
                    }
                    bindFromExpr(vd.getNameAsString(), vd.getInitializer().get(),
                            b, packageName, importMap, staticStringFields, classContext);
                }
            });
            body.findAll(AssignExpr.class).forEach(ae -> {
                if (ae.getTarget() instanceof NameExpr) {
                    bindFromExpr(((NameExpr) ae.getTarget()).getNameAsString(), ae.getValue(),
                            b, packageName, importMap, staticStringFields, classContext);
                }
            });
        }

        private static void bindMethodMapPuts(Node body,
                                              ReflectionBindings b,
                                              String packageName,
                                              Map<String, String> importMap,
                                              Map<String, String> staticStringFields,
                                              ReflectionClassContext classContext) {
            for (MethodCallExpr call : body.findAll(MethodCallExpr.class)) {
                if (!"put".equals(call.getNameAsString())
                        || !call.getScope().isPresent()
                        || call.getArguments().size() < 2) {
                    continue;
                }
                String mapName = mapName(call.getScope().get());
                String key = extractStringConstant(call.getArguments().get(0), b, packageName,
                        importMap, staticStringFields);
                if (mapName == null || key == null) {
                    continue;
                }
                Expression methodExpr = call.getArguments().get(1);
                ReflectiveMethodTarget target = null;
                if (methodExpr instanceof MethodCallExpr) {
                    target = parseGetMethodCall((MethodCallExpr) methodExpr, b, packageName,
                            importMap, staticStringFields, classContext);
                } else if (methodExpr instanceof NameExpr) {
                    target = b.methodVars.get(((NameExpr) methodExpr).getNameAsString());
                }
                if (target != null) {
                    Map<String, ReflectiveMethodTarget> entries = b.methodMaps.get(mapName);
                    if (entries == null) {
                        entries = new HashMap<String, ReflectiveMethodTarget>();
                        b.methodMaps.put(mapName, entries);
                    }
                    entries.put(key, target);
                }
            }
        }

        private static void bindFromExpr(String varName,
                                         Expression expr,
                                         ReflectionBindings b,
                                         String packageName,
                                         Map<String, String> importMap,
                                         Map<String, String> staticStringFields,
                                         ReflectionClassContext classContext) {
            String str = extractStringConstant(expr, b, packageName, importMap, staticStringFields);
            if (str != null) {
                b.stringVars.put(varName, str);
            }
            ReflectiveClassTarget cls = resolveClassExpr(expr, b, packageName, importMap, staticStringFields, classContext);
            if (cls == null) {
                cls = parseReflectiveClassExpr(expr, b, packageName, importMap, staticStringFields, classContext);
            }
            if (cls != null) {
                b.classVars.put(varName, cls);
                return;
            }
            if (!(expr instanceof MethodCallExpr)) {
                return;
            }
            MethodCallExpr call = (MethodCallExpr) expr;
            String n = call.getNameAsString();
            if ("get".equals(n)) {
                ReflectiveMethodTarget mt = b.methodFromMapGet(call, packageName, importMap, staticStringFields);
                if (mt != null) {
                    b.methodVars.put(varName, mt);
                }
            } else if ("getMethod".equals(n) || "getDeclaredMethod".equals(n)) {
                ReflectiveMethodTarget mt = parseGetMethodCall(call, b, packageName, importMap,
                        staticStringFields, classContext);
                if (mt != null) {
                    b.methodVars.put(varName, mt);
                }
            } else if ("getConstructor".equals(n) || "getDeclaredConstructor".equals(n)) {
                ReflectiveCtorTarget ct = parseGetConstructorCall(call, b, packageName, importMap,
                        staticStringFields, classContext);
                if (ct != null) {
                    b.ctorVars.put(varName, ct);
                }
            }
        }

        private ReflectiveMethodTarget methodFromMapGet(MethodCallExpr call,
                                                        String packageName,
                                                        Map<String, String> importMap,
                                                        Map<String, String> staticStringFields) {
            if (!"get".equals(call.getNameAsString())
                    || !call.getScope().isPresent()
                    || call.getArguments().isEmpty()) {
                return null;
            }
            String mapName = mapName(call.getScope().get());
            String key = extractStringConstant(call.getArguments().get(0), this, packageName,
                    importMap, staticStringFields);
            if (mapName == null || key == null) {
                return null;
            }
            Map<String, ReflectiveMethodTarget> entries = methodMaps.get(mapName);
            return entries != null ? entries.get(key) : null;
        }

        private static String mapName(Expression expr) {
            if (expr instanceof NameExpr) {
                return ((NameExpr) expr).getNameAsString();
            }
            if (expr instanceof FieldAccessExpr) {
                return ((FieldAccessExpr) expr).getNameAsString();
            }
            return null;
        }
    }

    static String extractStringConstant(Expression expr,
                                        ReflectionBindings bindings,
                                        String packageName,
                                        Map<String, String> importMap,
                                        Map<String, String> staticStringFields) {
        if (expr instanceof StringLiteralExpr) {
            return ((StringLiteralExpr) expr).asString();
        }
        if (expr instanceof EnclosedExpr) {
            return extractStringConstant(((EnclosedExpr) expr).getInner(), bindings, packageName, importMap, staticStringFields);
        }
        if (expr instanceof BinaryExpr) {
            BinaryExpr bin = (BinaryExpr) expr;
            if (bin.getOperator() == BinaryExpr.Operator.PLUS) {
                String left = extractStringConstant(bin.getLeft(), bindings, packageName, importMap, staticStringFields);
                String right = extractStringConstant(bin.getRight(), bindings, packageName, importMap, staticStringFields);
                if (left != null && right != null) {
                    return left + right;
                }
            }
        }
        if (expr instanceof NameExpr) {
            String name = ((NameExpr) expr).getNameAsString();
            if (bindings != null && bindings.stringVars.containsKey(name)) {
                return bindings.stringVars.get(name);
            }
            if (staticStringFields != null) {
                return staticStringFields.get(name);
            }
        }
        if (expr instanceof FieldAccessExpr && staticStringFields != null) {
            FieldAccessExpr fieldAccess = (FieldAccessExpr) expr;
            String full = fieldAccess.toString();
            if (staticStringFields.containsKey(full)) {
                return staticStringFields.get(full);
            }
            String name = fieldAccess.getNameAsString();
            if (staticStringFields.containsKey(name)) {
                return staticStringFields.get(name);
            }
            Expression scope = fieldAccess.getScope();
            if (scope instanceof FieldAccessExpr) {
                String scoped = ((FieldAccessExpr) scope).toString();
                if (staticStringFields.containsKey(scoped)) {
                    return staticStringFields.get(scoped);
                }
            }
        }
        if (expr instanceof MethodCallExpr && staticStringFields != null) {
            MethodCallExpr call = (MethodCallExpr) expr;
            if (call.getArguments().isEmpty()
                    && ("methodName".equals(call.getNameAsString())
                    || "value".equals(call.getNameAsString())
                    || "getValue".equals(call.getNameAsString()))
                    && call.getScope().isPresent()) {
                Expression scope = call.getScope().get();
                String scoped = scope.toString();
                if (staticStringFields.containsKey(scoped)) {
                    return staticStringFields.get(scoped);
                }
                if (scope instanceof FieldAccessExpr) {
                    String constantName = ((FieldAccessExpr) scope).getNameAsString();
                    if (staticStringFields.containsKey(constantName)) {
                        return staticStringFields.get(constantName);
                    }
                }
            }
        }
        return null;
    }

    private static String classExprToJvm(Expression expr,
                                         Map<String, String> importMap,
                                         String packageName) {
        if (!(expr instanceof ClassExpr)) {
            return null;
        }
        ClassExpr ce = (ClassExpr) expr;
        String type = ce.getType().asString();
        int lt = type.indexOf('<');
        if (lt != -1) {
            type = type.substring(0, lt).trim();
        }
        return javaTypeToJvm(type, importMap, packageName);
    }

    static String javaTypeToJvm(String javaType, Map<String, String> importMap, String packageName) {
        if (javaType == null || javaType.isEmpty()) {
            return null;
        }
        String t = javaType.trim();
        if (t.endsWith("[]")) {
            return "[" + javaTypeToJvm(t.substring(0, t.length() - 2).trim(), importMap, packageName);
        }
        switch (t) {
            case "void":    return "V";
            case "boolean": return "Z";
            case "byte":    return "B";
            case "char":    return "C";
            case "short":   return "S";
            case "int":     return "I";
            case "long":    return "J";
            case "float":   return "F";
            case "double":  return "D";
            default:
                break;
        }
        return "L" + resolveTypeFqn(t, importMap, packageName) + ";";
    }

    static String resolveTypeFqn(String simpleOrFqn, Map<String, String> importMap, String packageName) {
        if (simpleOrFqn == null) {
            return "";
        }
        if (simpleOrFqn.contains(".")) {
            return simpleOrFqn;
        }
        if (importMap != null && importMap.containsKey(simpleOrFqn)) {
            return importMap.get(simpleOrFqn);
        }
        switch (simpleOrFqn) {
            case "String":  return "java.lang.String";
            case "Integer": return "java.lang.Integer";
            case "Object":  return "java.lang.Object";
            case "Class":   return "java.lang.Class";
            default:
                if (packageName != null && !packageName.isEmpty()) {
                    return packageName + "." + simpleOrFqn;
                }
                return simpleOrFqn;
        }
    }

    static String normalizeClassName(String className) {
        return className == null ? "" : className.replace('/', '.').trim();
    }

    public static String packageFromFqn(String classFqn) {
        if (classFqn == null || !classFqn.contains(".")) {
            return "";
        }
        int last = classFqn.lastIndexOf('.');
        return last > 0 ? classFqn.substring(0, last) : "";
    }

    public static int countJvmParams(String paramDesc) {
        if (paramDesc == null || paramDesc.length() < 2) {
            return 0;
        }
        String inner = paramDesc.startsWith("(") && paramDesc.endsWith(")")
                ? paramDesc.substring(1, paramDesc.length() - 1) : paramDesc;
        if (inner.isEmpty()) {
            return 0;
        }
        int count = 0;
        int i = 0;
        while (i < inner.length()) {
            char c = inner.charAt(i);
            if (c == 'L') {
                int semi = inner.indexOf(';', i);
                if (semi < 0) {
                    break;
                }
                i = semi + 1;
            } else if (c == '[') {
                i++;
            } else {
                i++;
            }
            count++;
        }
        return count;
    }

    private static String join(List<String> parts) {
        StringBuilder sb = new StringBuilder();
        for (String p : parts) {
            sb.append(p);
        }
        return sb.toString();
    }
}
