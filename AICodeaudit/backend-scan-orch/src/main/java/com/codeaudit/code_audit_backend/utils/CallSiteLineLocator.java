package com.codeaudit.code_audit_backend.utils;

import com.codeaudit.code_audit_backend.audit.ai.CallChainSignatureUtils;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.ImportDeclaration;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.stmt.BlockStmt;
import com.github.javaparser.ast.visitor.VoidVisitorAdapter;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 在展示用源码上按 callee logicalId 定位调用表达式行号（表达式级，非 CPG 语句级）。
 */
public final class CallSiteLineLocator {

    private static final Set<String> JAVA_LANG_CLASSES = new HashSet<>(Arrays.asList(
            "String", "Integer", "Long", "Boolean", "Object", "Class", "Exception"
    ));

    private CallSiteLineLocator() {
    }

    /**
     * @param sourceCode       jar-file-content 返回的同一份源码
     * @param callerMethodName 缩小到 caller 方法体；为空则全类搜索
     * @param calleeLogicalId  callGraph 节点 logicalId
     * @param primaryLine      主高亮行，多候选时优先取其后最近的调用
     * @return 调用表达式起始行；无法唯一定位时返回 0
     */
    public static int locate(String sourceCode, String callerMethodName,
                             String calleeLogicalId, int primaryLine) {
        if (sourceCode == null || sourceCode.isEmpty()
                || calleeLogicalId == null || calleeLogicalId.isEmpty()) {
            return 0;
        }

        CalleeSignature callee = CalleeSignature.parse(calleeLogicalId);
        if (callee == null) {
            return 0;
        }

        CompilationUnit cu = parseCompilationUnit(sourceCode);
        if (cu == null) {
            return 0;
        }

        Map<String, String> importMap = extractImportMap(cu);
        String packageName = cu.getPackageDeclaration()
                .map(p -> p.getNameAsString())
                .orElse("");

        List<Candidate> candidates = new ArrayList<>();
        for (ClassOrInterfaceDeclaration typeDecl : cu.findAll(ClassOrInterfaceDeclaration.class)) {
            if (!typeDecl.isTopLevelType()) {
                continue;
            }
            String enclosingClassFqn = typeDecl.getFullyQualifiedName()
                    .orElse(packageName.isEmpty()
                            ? typeDecl.getNameAsString()
                            : packageName + "." + typeDecl.getNameAsString());
            List<MethodDeclaration> methods = new ArrayList<>();
            if (callerMethodName != null && !callerMethodName.isEmpty()) {
                for (MethodDeclaration md : typeDecl.getMethods()) {
                    if (callerMethodName.equals(md.getNameAsString())) {
                        methods.add(md);
                    }
                }
            } else {
                methods.addAll(typeDecl.getMethods());
            }

            for (MethodDeclaration md : methods) {
                Map<String, String> variableTypes = buildVariableTypes(md, importMap, packageName);
                mergeFieldTypes(typeDecl, variableTypes, importMap, packageName);
                md.accept(new VoidVisitorAdapter<Void>() {
                    @Override
                    public void visit(MethodCallExpr call, Void arg) {
                        super.visit(call, arg);
                        Candidate candidate = matchMethodCall(call, callee, importMap, packageName,
                                variableTypes, enclosingClassFqn);
                        if (candidate != null) {
                            candidates.add(candidate);
                        }
                    }

                    @Override
                    public void visit(ObjectCreationExpr creation, Void arg) {
                        super.visit(creation, arg);
                        if (!callee.constructor) {
                            return;
                        }
                        Candidate candidate = matchConstructor(creation, callee, importMap, packageName, variableTypes);
                        if (candidate != null) {
                            candidates.add(candidate);
                        }
                    }
                }, null);
            }
        }

        return pickBest(candidates, primaryLine);
    }

    private static CompilationUnit parseCompilationUnit(String sourceCode) {
        try {
            JavaParser parser = JavaParsers.light();
            return parser.parse(sourceCode)
                    .getResult()
                    .orElse(null);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static Map<String, String> extractImportMap(CompilationUnit cu) {
        Map<String, String> importMap = new HashMap<>();
        for (ImportDeclaration importDecl : cu.getImports()) {
            String importName = importDecl.getNameAsString();
            int lastDot = importName.lastIndexOf('.');
            if (lastDot >= 0) {
                importMap.put(importName.substring(lastDot + 1), importName);
            }
        }
        return importMap;
    }

    private static Map<String, String> buildVariableTypes(MethodDeclaration md,
                                                          Map<String, String> importMap,
                                                          String packageName) {
        Map<String, String> variableTypes = new HashMap<>();
        for (Parameter param : md.getParameters()) {
            variableTypes.put(param.getNameAsString(), resolveTypeName(param.getTypeAsString(), importMap, packageName));
        }
        BlockStmt body = md.getBody().orElse(null);
        if (body != null) {
            body.findAll(VariableDeclarator.class).forEach(varDecl -> {
                String type = varDecl.getTypeAsString();
                variableTypes.put(varDecl.getNameAsString(), resolveTypeName(type, importMap, packageName));
            });
        }
        return variableTypes;
    }

    /**
     * 补充类级字段（含 static 字段，如 private static final Logger log）的类型映射，
     * 否则 log.error(...) 的 receiver 类型解析失败导致调用点行号定位恒为 0。
     * 局部变量/参数已存在的键不覆盖（就近优先）。
     */
    private static void mergeFieldTypes(ClassOrInterfaceDeclaration typeDecl,
                                        Map<String, String> variableTypes,
                                        Map<String, String> importMap,
                                        String packageName) {
        typeDecl.getFields().forEach(field ->
                field.getVariables().forEach(varDecl ->
                        variableTypes.putIfAbsent(
                                varDecl.getNameAsString(),
                                resolveTypeName(varDecl.getTypeAsString(), importMap, packageName))));
    }

    private static Candidate matchMethodCall(MethodCallExpr call,
                                             CalleeSignature callee,
                                             Map<String, String> importMap,
                                             String packageName,
                                             Map<String, String> variableTypes,
                                             String enclosingClassFqn) {
        if (callee.constructor) {
            return null;
        }
        if (!callee.methodName.equals(call.getNameAsString())) {
            return null;
        }

        String resolvedCalleeType = resolveCallTargetType(call, importMap, packageName, variableTypes);
        if (resolvedCalleeType.isEmpty() && typeMatches(callee.classFqn, enclosingClassFqn)) {
            resolvedCalleeType = enclosingClassFqn;
        }
        if (!typeMatches(callee.classFqn, resolvedCalleeType)) {
            return null;
        }

        int argCount = call.getArguments().size();
        if (argCount != callee.paramCount) {
            return null;
        }

        int line = call.getBegin().map(p -> p.line).orElse(0);
        if (line <= 0) {
            return null;
        }

        int score = 2;
        String inferredKey = buildInferredJvmKey(resolvedCalleeType, callee.methodName, call, importMap, packageName, variableTypes);
        if (inferredKey != null && jniKeysMatch(inferredKey, callee.logicalId)) {
            score = 3;
        }
        return new Candidate(line, score);
    }

    private static Candidate matchConstructor(ObjectCreationExpr creation,
                                              CalleeSignature callee,
                                              Map<String, String> importMap,
                                              String packageName,
                                              Map<String, String> variableTypes) {
        String createdType = resolveTypeName(creation.getTypeAsString(), importMap, packageName);
        if (!typeMatches(callee.classFqn, createdType)) {
            return null;
        }
        if (creation.getArguments().size() != callee.paramCount) {
            return null;
        }
        int line = creation.getBegin().map(p -> p.line).orElse(0);
        if (line <= 0) {
            return null;
        }
        int score = 2;
        String inferredKey = buildInferredJvmKey(createdType, "", creation.getArguments(), importMap, packageName, variableTypes);
        if (inferredKey != null && jniKeysMatch(inferredKey, callee.logicalId)) {
            score = 3;
        }
        return new Candidate(line, score);
    }

    private static String resolveCallTargetType(MethodCallExpr call,
                                                Map<String, String> importMap,
                                                String packageName,
                                                Map<String, String> variableTypes) {
        if (!call.getScope().isPresent()) {
            return "";
        }
        Expression scope = call.getScope().get();
        if (scope.isNameExpr()) {
            String name = scope.asNameExpr().getNameAsString();
            if (variableTypes.containsKey(name)) {
                return variableTypes.get(name);
            }
            return resolveTypeName(name, importMap, packageName);
        }
        if (scope.isFieldAccessExpr()) {
            FieldAccessExpr fieldAccess = scope.asFieldAccessExpr();
            String fieldName = fieldAccess.getNameAsString();
            if (variableTypes.containsKey(fieldName)) {
                return variableTypes.get(fieldName);
            }
            return resolveTypeName(fieldName, importMap, packageName);
        }
        if (scope.isMethodCallExpr()) {
            return "";
        }
        return "";
    }

    private static String buildInferredJvmKey(String classFqn,
                                              String methodName,
                                              MethodCallExpr call,
                                              Map<String, String> importMap,
                                              String packageName,
                                              Map<String, String> variableTypes) {
        return buildInferredJvmKey(classFqn, methodName, call.getArguments(), importMap, packageName, variableTypes);
    }

    private static String buildInferredJvmKey(String classFqn,
                                              String methodName,
                                              List<Expression> args,
                                              Map<String, String> importMap,
                                              String packageName,
                                              Map<String, String> variableTypes) {
        if (classFqn == null || classFqn.isEmpty()) {
            return null;
        }
        List<String> paramTypes = new ArrayList<>();
        for (Expression arg : args) {
            String type = inferExpressionType(arg, importMap, packageName, variableTypes);
            if (type == null) {
                return null;
            }
            paramTypes.add(type);
        }
        return CallChainSignatureUtils.generateFullJvmKey(classFqn, methodName, paramTypes, "void");
    }

    private static String inferExpressionType(Expression expr,
                                              Map<String, String> importMap,
                                              String packageName,
                                              Map<String, String> variableTypes) {
        if (expr.isNameExpr()) {
            String name = expr.asNameExpr().getNameAsString();
            if (variableTypes.containsKey(name)) {
                return variableTypes.get(name);
            }
            return resolveTypeName(name, importMap, packageName);
        }
        if (expr.isStringLiteralExpr()) {
            return "java.lang.String";
        }
        if (expr.isIntegerLiteralExpr() || expr.isLongLiteralExpr()) {
            return "long";
        }
        if (expr.isBooleanLiteralExpr()) {
            return "boolean";
        }
        if (expr.isNullLiteralExpr()) {
            return "java.lang.Object";
        }
        if (expr.isMethodCallExpr()) {
            return "java.lang.Object";
        }
        if (expr.isFieldAccessExpr()) {
            return "java.lang.Object";
        }
        if (expr.isObjectCreationExpr()) {
            return resolveTypeName(expr.asObjectCreationExpr().getTypeAsString(), importMap, packageName);
        }
        return null;
    }

    private static boolean jniKeysMatch(String inferredKey, String calleeLogicalId) {
        String strippedInferred = CallChainSignatureUtils.stripReturnDescriptor(inferredKey);
        for (String key : CallChainSignatureUtils.allLookupKeys(calleeLogicalId)) {
            String strippedKey = CallChainSignatureUtils.stripReturnDescriptor(key);
            if (inferredKey.equals(key) || inferredKey.equals(strippedKey)
                    || strippedInferred.equals(key) || strippedInferred.equals(strippedKey)) {
                return true;
            }
        }
        return false;
    }

    private static boolean typeMatches(String expectedFqn, String resolvedType) {
        if (expectedFqn == null || expectedFqn.isEmpty() || resolvedType == null || resolvedType.isEmpty()) {
            return false;
        }
        if (expectedFqn.equals(resolvedType)) {
            return true;
        }
        String expectedSimple = simpleName(expectedFqn);
        String resolvedSimple = simpleName(resolvedType);
        return !expectedSimple.isEmpty() && expectedSimple.equals(resolvedSimple);
    }

    private static String simpleName(String fqn) {
        int dot = fqn.lastIndexOf('.');
        return dot >= 0 ? fqn.substring(dot + 1) : fqn;
    }

    private static String resolveTypeName(String typeName, Map<String, String> importMap, String packageName) {
        if (typeName == null || typeName.isEmpty()) {
            return typeName;
        }
        String base = typeName;
        int lt = base.indexOf('<');
        if (lt >= 0) {
            base = base.substring(0, lt).trim();
        }
        while (base.endsWith("[]")) {
            base = base.substring(0, base.length() - 2).trim();
        }
        if (base.contains(".")) {
            return typeName;
        }
        if (importMap.containsKey(base)) {
            return importMap.get(base);
        }
        if (JAVA_LANG_CLASSES.contains(base)) {
            return "java.lang." + base;
        }
        if (packageName != null && !packageName.isEmpty()) {
            return packageName + "." + base;
        }
        return base;
    }

    private static int pickBest(List<Candidate> candidates, int primaryLine) {
        if (candidates.isEmpty()) {
            return 0;
        }
        int maxScore = 0;
        for (Candidate c : candidates) {
            if (c.score > maxScore) {
                maxScore = c.score;
            }
        }
        List<Candidate> top = new ArrayList<>();
        for (Candidate c : candidates) {
            if (c.score == maxScore) {
                top.add(c);
            }
        }
        if (top.size() == 1) {
            return top.get(0).line;
        }
        if (primaryLine > 0) {
            Candidate bestAfter = null;
            for (Candidate c : top) {
                if (c.line > primaryLine && (bestAfter == null || c.line < bestAfter.line)) {
                    bestAfter = c;
                }
            }
            if (bestAfter != null) {
                return bestAfter.line;
            }
        }
        if (top.size() == 1) {
            return top.get(0).line;
        }
        return 0;
    }

    private static final class Candidate {
        final int line;
        final int score;

        Candidate(int line, int score) {
            this.line = line;
            this.score = score;
        }
    }

    static final class CalleeSignature {
        final String logicalId;
        final String classFqn;
        final String methodName;
        final boolean constructor;
        final int paramCount;

        private CalleeSignature(String logicalId, String classFqn, String methodName,
                                boolean constructor, int paramCount) {
            this.logicalId = logicalId;
            this.classFqn = classFqn;
            this.methodName = methodName;
            this.constructor = constructor;
            this.paramCount = paramCount;
        }

        static CalleeSignature parse(String logicalId) {
            int open = logicalId.indexOf('(');
            if (open < 0) {
                return null;
            }
            int lastDot = logicalId.lastIndexOf('.', open);
            if (lastDot < 0) {
                return null;
            }
            String classFqn = logicalId.substring(0, lastDot);
            String methodPart = logicalId.substring(lastDot + 1, open);
            boolean constructor = methodPart.isEmpty() || "<init>".equals(methodPart);
            String methodName = constructor ? "<init>" : methodPart;

            int close = findMatchingCloseParen(logicalId, open);
            if (close < 0) {
                return null;
            }
            String jniParams = logicalId.substring(open + 1, close);
            int paramCount = countJvmParameters(jniParams);
            return new CalleeSignature(logicalId, classFqn, methodName, constructor, paramCount);
        }

        private static int countJvmParameters(String jniParams) {
            if (jniParams == null || jniParams.isEmpty()) {
                return 0;
            }
            int count = 0;
            int i = 0;
            while (i < jniParams.length()) {
                i = skipOneJvmDescriptor(jniParams, i);
                if (i < 0) {
                    break;
                }
                count++;
            }
            return count;
        }

        private static int skipOneJvmDescriptor(String s, int start) {
            if (start >= s.length()) {
                return -1;
            }
            int i = start;
            while (i < s.length() && s.charAt(i) == '[') {
                i++;
            }
            if (i >= s.length()) {
                return -1;
            }
            char c = s.charAt(i);
            if (c == 'L') {
                int semi = s.indexOf(';', i);
                return semi < 0 ? -1 : semi + 1;
            }
            return i + 1;
        }

        private static int findMatchingCloseParen(String s, int open) {
            int depth = 0;
            for (int i = open; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '(') {
                    depth++;
                } else if (c == ')') {
                    depth--;
                    if (depth == 0) {
                        return i;
                    }
                }
            }
            return -1;
        }
    }
}
