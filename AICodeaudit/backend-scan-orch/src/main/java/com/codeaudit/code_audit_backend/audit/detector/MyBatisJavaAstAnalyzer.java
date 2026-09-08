package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.utils.JavaParsers;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.ImportDeclaration;
import com.github.javaparser.ast.NodeList;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.ClassExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MemberValuePair;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.NormalAnnotationExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.stmt.BlockStmt;
import com.github.javaparser.ast.stmt.ReturnStmt;
import com.github.javaparser.ast.stmt.SwitchStmt;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

final class MyBatisJavaAstAnalyzer {
    private MyBatisJavaAstAnalyzer() {
    }

    static Analysis analyze(String code) {
        if (code == null || code.trim().isEmpty()) {
            return Analysis.empty();
        }
        CompilationUnit compilationUnit = parseCompilationUnit(code);
        if (compilationUnit == null) {
            return Analysis.empty();
        }

        String[] sourceLines = code.split("\\r?\\n", -1);
        String packageName = compilationUnit.getPackageDeclaration().isPresent()
                ? compilationUnit.getPackageDeclaration().get().getNameAsString()
                : "";
        Map<String, String> importedTypes = collectImportedTypes(compilationUnit);
        List<String> wildcardImportPackages = collectWildcardImportPackages(compilationUnit);
        Map<String, List<String>> staticImportedMethodOwners = collectStaticImportedMethodOwners(compilationUnit);
        List<String> staticWildcardImportOwners = collectStaticWildcardImportOwners(compilationUnit);
        List<AnalyzedMethod> methods = new ArrayList<AnalyzedMethod>();
        for (MethodDeclaration declaration : compilationUnit.findAll(MethodDeclaration.class)) {
            if (!declaration.getBody().isPresent() || !declaration.getRange().isPresent()) {
                continue;
            }
            List<String> parameterNames = new ArrayList<String>();
            List<String> parameterTypeNames = new ArrayList<String>();
            NodeList<Parameter> parameters = declaration.getParameters();
            for (Parameter parameter : parameters) {
                parameterNames.add(parameter.getNameAsString());
                parameterTypeNames.add(parameter.getType().asString());
            }

            int beginLine = declaration.getRange().get().begin.line;
            int endLine = declaration.getRange().get().end.line;
            String source = sliceLines(sourceLines, beginLine, endLine);
            List<Invocation> invocations = collectInvocations(declaration.getBody().get());
            AstHelperSummary summary = summarize(declaration, parameterNames);
            String ownerName = resolveOwnerName(declaration);
            methods.add(new AnalyzedMethod(
                    ownerName,
                    declaration.getNameAsString(),
                    parameterNames,
                    parameterTypeNames,
                    source,
                    beginLine,
                    invocations,
                    summary
            ));
        }
        List<ProviderBinding> providerBindings = collectProviderBindings(compilationUnit);
        List<String> providerTypeNames = collectProviderTypeNames(providerBindings);
        List<String> referencedTypeNames = collectReferencedTypeNames(methods);
        return new Analysis(methods, packageName, importedTypes, wildcardImportPackages,
                staticImportedMethodOwners, staticWildcardImportOwners,
                providerBindings, providerTypeNames, referencedTypeNames);
    }

    static List<Invocation> extractInvocations(String expression) {
        if (expression == null || expression.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String wrapper = "class __CodexMyBatisWrapper { Object __f() { Object value = " + expression + "; return value; } }";
        CompilationUnit compilationUnit = parseCompilationUnit(wrapper);
        if (compilationUnit == null) {
            return Collections.emptyList();
        }
        List<MethodDeclaration> methods = compilationUnit.findAll(MethodDeclaration.class);
        if (methods.isEmpty() || !methods.get(0).getBody().isPresent()) {
            return Collections.emptyList();
        }
        return collectInvocations(methods.get(0).getBody().get());
    }

    private static CompilationUnit parseCompilationUnit(String code) {
        try {
            ParseResult<CompilationUnit> parseResult = JavaParsers.light().parse(code);
            if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) {
                return null;
            }
            return parseResult.getResult().get();
        } catch (AssertionError error) {
            return null;
        } catch (RuntimeException exception) {
            return null;
        }
    }

    private static String resolveOwnerName(MethodDeclaration declaration) {
        if (!declaration.findAncestor(TypeDeclaration.class).isPresent()) {
            return "";
        }
        return declaration.findAncestor(TypeDeclaration.class).get().getNameAsString();
    }

    private static List<Invocation> collectInvocations(BlockStmt blockStmt) {
        List<Invocation> invocations = new ArrayList<Invocation>();
        for (MethodCallExpr methodCallExpr : blockStmt.findAll(MethodCallExpr.class)) {
            invocations.add(toInvocation(methodCallExpr));
        }
        return invocations;
    }

    private static Invocation toInvocation(MethodCallExpr methodCallExpr) {
        List<String> arguments = new ArrayList<String>();
        NodeList<Expression> argumentNodes = methodCallExpr.getArguments();
        for (Expression argument : argumentNodes) {
            arguments.add(argument.toString());
        }
        String scope = methodCallExpr.getScope().isPresent() ? methodCallExpr.getScope().get().toString() : "";
        return new Invocation(methodCallExpr.getNameAsString(), arguments, scope);
    }

    private static AstHelperSummary summarize(MethodDeclaration declaration, List<String> parameterNames) {
        AstHelperSummary summary = new AstHelperSummary();
        if (!declaration.getBody().isPresent()) {
            return summary;
        }
        BlockStmt body = declaration.getBody().get();
        Map<String, Integer> aliases = new LinkedHashMap<String, Integer>();
        for (int i = 0; i < parameterNames.size(); i++) {
            aliases.put(parameterNames.get(i), Integer.valueOf(i));
        }

        List<VariableDeclarator> variableDeclarators = body.findAll(VariableDeclarator.class);
        List<AssignExpr> assignExprs = body.findAll(AssignExpr.class);
        boolean changed = true;
        int remainingPasses = Math.max(1, Math.min(8, variableDeclarators.size() + assignExprs.size() + 1));
        while (changed && remainingPasses-- > 0) {
            changed = false;
            for (VariableDeclarator variableDeclarator : variableDeclarators) {
                if (!variableDeclarator.getInitializer().isPresent()) {
                    continue;
                }
                Integer index = resolveReferencedParameterIndex(variableDeclarator.getInitializer().get(), aliases);
                if (index != null && !index.equals(aliases.get(variableDeclarator.getNameAsString()))) {
                    aliases.put(variableDeclarator.getNameAsString(), index);
                    changed = true;
                }
            }
            for (AssignExpr assignExpr : assignExprs) {
                if (!assignExpr.getTarget().isNameExpr()) {
                    continue;
                }
                Integer index = resolveReferencedParameterIndex(assignExpr.getValue(), aliases);
                if (index != null) {
                    String name = assignExpr.getTarget().asNameExpr().getNameAsString();
                    if (!index.equals(aliases.get(name))) {
                        aliases.put(name, index);
                        changed = true;
                    }
                }
            }
        }

        for (SwitchStmt switchStmt : body.findAll(SwitchStmt.class)) {
            Integer index = resolveReferencedParameterIndex(switchStmt.getSelector(), aliases);
            if (index != null) {
                summary.whitelistGuarded = true;
                summary.taintedParameterIndex = index.intValue();
            }
        }

        for (MethodCallExpr methodCallExpr : body.findAll(MethodCallExpr.class)) {
            Integer index = findWhitelistGuardedParameter(methodCallExpr, aliases);
            if (index != null) {
                summary.whitelistGuarded = true;
                summary.taintedParameterIndex = index.intValue();
            }
        }

        for (ReturnStmt returnStmt : body.findAll(ReturnStmt.class)) {
            if (!returnStmt.getExpression().isPresent()) {
                continue;
            }
            Integer index = resolveReferencedParameterIndex(returnStmt.getExpression().get(), aliases);
            if (index != null) {
                summary.taintPreserving = true;
                if (summary.taintedParameterIndex < 0) {
                    summary.taintedParameterIndex = index.intValue();
                }
            }
        }

        return summary;
    }

    private static Integer findWhitelistGuardedParameter(MethodCallExpr methodCallExpr, Map<String, Integer> aliases) {
        if (!methodCallExpr.getArguments().isEmpty()) {
            Integer argumentIndex = resolveReferencedParameterIndex(methodCallExpr.getArgument(0), aliases);
            if (argumentIndex != null && looksLikeNamedAllowlist(methodCallExpr)) {
                return argumentIndex;
            }
            if (argumentIndex != null && looksLikeInlineAllowlist(methodCallExpr)) {
                return argumentIndex;
            }
            if (argumentIndex != null && "valueOf".equals(methodCallExpr.getNameAsString())) {
                return argumentIndex;
            }
        }
        return null;
    }

    private static boolean looksLikeNamedAllowlist(MethodCallExpr methodCallExpr) {
        String methodName = methodCallExpr.getNameAsString();
        if (!"contains".equals(methodName) && !"containsKey".equals(methodName)) {
            return false;
        }
        if (!methodCallExpr.getScope().isPresent()) {
            return false;
        }
        String scope = methodCallExpr.getScope().get().toString().toLowerCase(Locale.ROOT);
        return scope.contains("allow")
                || scope.contains("white")
                || scope.contains("valid")
                || scope.contains("safe")
                || scope.contains("sortable")
                || scope.contains("sort")
                || scope.contains("column")
                || scope.contains("field")
                || scope.contains("order");
    }

    private static boolean looksLikeInlineAllowlist(MethodCallExpr methodCallExpr) {
        if (!"contains".equals(methodCallExpr.getNameAsString()) || !methodCallExpr.getScope().isPresent()) {
            return false;
        }
        String scope = methodCallExpr.getScope().get().toString();
        return scope.contains("Arrays.asList(")
                || scope.contains("Collections.singletonList(")
                || scope.contains("Collections.singleton(")
                || scope.contains("List.of(")
                || scope.contains("Set.of(");
    }

    private static Integer resolveReferencedParameterIndex(Expression expression, Map<String, Integer> aliases) {
        if (Thread.currentThread().isInterrupted()
                || expression == null
                || aliases == null
                || aliases.isEmpty()
                || !expressionLooksRelevant(expression, aliases)) {
            return null;
        }
        for (NameExpr nameExpr : expression.findAll(NameExpr.class)) {
            Integer index = aliases.get(nameExpr.getNameAsString());
            if (index != null) {
                return index;
            }
        }
        return null;
    }

    private static boolean expressionLooksRelevant(Expression expression, Map<String, Integer> aliases) {
        String expressionText = expression.toString();
        for (String alias : aliases.keySet()) {
            if (alias != null && !alias.isEmpty() && expressionText.contains(alias)) {
                return true;
            }
        }
        return false;
    }

    private static String sliceLines(String[] sourceLines, int beginLine, int endLine) {
        if (sourceLines.length == 0 || beginLine <= 0 || endLine < beginLine) {
            return "";
        }
        StringBuilder builder = new StringBuilder();
        int from = Math.max(1, beginLine);
        int to = Math.min(sourceLines.length, endLine);
        for (int index = from; index <= to; index++) {
            builder.append(sourceLines[index - 1]);
            builder.append('\n');
        }
        return builder.toString();
    }

    private static Map<String, String> collectImportedTypes(CompilationUnit compilationUnit) {
        Map<String, String> importedTypes = new LinkedHashMap<String, String>();
        for (ImportDeclaration importDeclaration : compilationUnit.getImports()) {
            if (importDeclaration.isAsterisk() || importDeclaration.isStatic()) {
                continue;
            }
            String importedName = importDeclaration.getNameAsString();
            int lastDot = importedName.lastIndexOf('.');
            if (lastDot < 0 || lastDot + 1 >= importedName.length()) {
                continue;
            }
            importedTypes.put(importedName.substring(lastDot + 1), importedName);
        }
        return importedTypes;
    }

    private static List<String> collectWildcardImportPackages(CompilationUnit compilationUnit) {
        List<String> wildcardImportPackages = new ArrayList<String>();
        for (ImportDeclaration importDeclaration : compilationUnit.getImports()) {
            if (!importDeclaration.isAsterisk() || importDeclaration.isStatic()) {
                continue;
            }
            wildcardImportPackages.add(importDeclaration.getNameAsString());
        }
        return wildcardImportPackages;
    }

    private static Map<String, List<String>> collectStaticImportedMethodOwners(CompilationUnit compilationUnit) {
        Map<String, List<String>> ownersByMethod = new LinkedHashMap<String, List<String>>();
        for (ImportDeclaration importDeclaration : compilationUnit.getImports()) {
            if (!importDeclaration.isStatic() || importDeclaration.isAsterisk()) {
                continue;
            }
            String importName = importDeclaration.getNameAsString();
            int lastDot = importName.lastIndexOf('.');
            if (lastDot <= 0 || lastDot + 1 >= importName.length()) {
                continue;
            }
            String ownerName = importName.substring(0, lastDot);
            String methodName = importName.substring(lastDot + 1);
            List<String> owners = ownersByMethod.get(methodName);
            if (owners == null) {
                owners = new ArrayList<String>();
                ownersByMethod.put(methodName, owners);
            }
            owners.add(ownerName);
        }
        return ownersByMethod;
    }

    private static List<String> collectStaticWildcardImportOwners(CompilationUnit compilationUnit) {
        List<String> owners = new ArrayList<String>();
        for (ImportDeclaration importDeclaration : compilationUnit.getImports()) {
            if (!importDeclaration.isStatic() || !importDeclaration.isAsterisk()) {
                continue;
            }
            owners.add(importDeclaration.getNameAsString());
        }
        return owners;
    }

    private static List<ProviderBinding> collectProviderBindings(CompilationUnit compilationUnit) {
        List<ProviderBinding> providerBindings = new ArrayList<ProviderBinding>();
        for (AnnotationExpr annotationExpr : compilationUnit.findAll(AnnotationExpr.class)) {
            String annotationName = annotationExpr.getNameAsString();
            if (!annotationName.endsWith("SelectProvider")
                    && !annotationName.endsWith("UpdateProvider")
                    && !annotationName.endsWith("DeleteProvider")
                    && !annotationName.endsWith("InsertProvider")) {
                continue;
            }
            if (!annotationExpr.isNormalAnnotationExpr()) {
                continue;
            }
            NormalAnnotationExpr normalAnnotationExpr = annotationExpr.asNormalAnnotationExpr();
            String providerType = null;
            String providerMethod = null;
            for (MemberValuePair pair : normalAnnotationExpr.getPairs()) {
                if (("type".equals(pair.getNameAsString()) || "value".equals(pair.getNameAsString()))
                        && pair.getValue().isClassExpr()) {
                    providerType = pair.getValue().asClassExpr().getType().asString();
                } else if ("method".equals(pair.getNameAsString()) && pair.getValue().isStringLiteralExpr()) {
                    providerMethod = pair.getValue().asStringLiteralExpr().asString();
                }
            }
            if (providerType != null && !providerType.trim().isEmpty()) {
                providerBindings.add(new ProviderBinding(providerType, providerMethod));
            }
        }
        return providerBindings;
    }

    private static List<String> collectProviderTypeNames(List<ProviderBinding> providerBindings) {
        List<String> providerTypeNames = new ArrayList<String>();
        for (ProviderBinding providerBinding : providerBindings) {
            if (providerBinding.getTypeName() != null && !providerBinding.getTypeName().isEmpty()) {
                providerTypeNames.add(providerBinding.getTypeName());
            }
        }
        return providerTypeNames;
    }

    private static List<String> collectReferencedTypeNames(List<AnalyzedMethod> methods) {
        List<String> typeNames = new ArrayList<String>();
        for (AnalyzedMethod method : methods) {
            for (Invocation invocation : method.getInvocations()) {
                addTypeNameCandidate(typeNames, invocation.getScope());
            }
        }
        return typeNames;
    }

    private static void addTypeNameCandidate(List<String> typeNames, String scope) {
        if (scope == null || scope.trim().isEmpty() || scope.indexOf('(') >= 0) {
            return;
        }
        String[] segments = scope.split("\\.");
        if (segments.length == 0) {
            return;
        }
        String first = segments[0];
        if (looksLikeTypeName(first)) {
            typeNames.add(first);
        }
        String last = segments[segments.length - 1];
        if (!first.equals(last) && looksLikeTypeName(last)) {
            typeNames.add(last);
        }
    }

    private static boolean looksLikeTypeName(String segment) {
        return segment != null
                && !segment.isEmpty()
                && Character.isUpperCase(segment.charAt(0));
    }

    static final class Analysis {
        private final List<AnalyzedMethod> methods;
        private final Map<String, List<AnalyzedMethod>> methodsByName;
        private final String packageName;
        private final Map<String, String> importedTypes;
        private final List<String> wildcardImportPackages;
        private final Map<String, List<String>> staticImportedMethodOwners;
        private final List<String> staticWildcardImportOwners;
        private final List<ProviderBinding> providerBindings;
        private final List<String> providerTypeNames;
        private final List<String> referencedTypeNames;

        private Analysis(List<AnalyzedMethod> methods, String packageName, Map<String, String> importedTypes,
                         List<String> wildcardImportPackages,
                         Map<String, List<String>> staticImportedMethodOwners,
                         List<String> staticWildcardImportOwners,
                         List<ProviderBinding> providerBindings,
                         List<String> providerTypeNames, List<String> referencedTypeNames) {
            this.methods = methods;
            this.packageName = packageName;
            this.importedTypes = importedTypes;
            this.wildcardImportPackages = wildcardImportPackages;
            this.staticImportedMethodOwners = staticImportedMethodOwners;
            this.staticWildcardImportOwners = staticWildcardImportOwners;
            this.providerBindings = providerBindings;
            this.providerTypeNames = providerTypeNames;
            this.referencedTypeNames = referencedTypeNames;
            this.methodsByName = new HashMap<String, List<AnalyzedMethod>>();
            for (AnalyzedMethod method : methods) {
                List<AnalyzedMethod> sameNameMethods = this.methodsByName.get(method.getMethodName());
                if (sameNameMethods == null) {
                    sameNameMethods = new ArrayList<AnalyzedMethod>();
                    this.methodsByName.put(method.getMethodName(), sameNameMethods);
                }
                sameNameMethods.add(method);
            }
        }

        static Analysis empty() {
            return new Analysis(Collections.<AnalyzedMethod>emptyList(),
                    "",
                    Collections.<String, String>emptyMap(),
                    Collections.<String>emptyList(),
                    Collections.<String, List<String>>emptyMap(),
                    Collections.<String>emptyList(),
                    Collections.<ProviderBinding>emptyList(),
                    Collections.<String>emptyList(),
                    Collections.<String>emptyList());
        }

        List<AnalyzedMethod> getMethods() {
            return methods;
        }

        List<AnalyzedMethod> getMethods(String methodName) {
            List<AnalyzedMethod> methodsForName = methodsByName.get(methodName);
            return methodsForName == null ? Collections.<AnalyzedMethod>emptyList() : methodsForName;
        }

        String getPackageName() {
            return packageName;
        }

        Map<String, String> getImportedTypes() {
            return importedTypes;
        }

        List<String> getWildcardImportPackages() {
            return wildcardImportPackages;
        }

        Map<String, List<String>> getStaticImportedMethodOwners() {
            return staticImportedMethodOwners;
        }

        List<String> getStaticWildcardImportOwners() {
            return staticWildcardImportOwners;
        }

        List<ProviderBinding> getProviderBindings() {
            return providerBindings;
        }

        List<String> getProviderTypeNames() {
            return providerTypeNames;
        }

        List<String> getReferencedTypeNames() {
            return referencedTypeNames;
        }
    }

    static final class ProviderBinding {
        private final String typeName;
        private final String methodName;

        private ProviderBinding(String typeName, String methodName) {
            this.typeName = typeName;
            this.methodName = methodName;
        }

        String getTypeName() {
            return typeName;
        }

        String getMethodName() {
            return methodName;
        }
    }

    static final class AnalyzedMethod {
        private final String ownerName;
        private final String methodName;
        private final List<String> parameterNames;
        private final List<String> parameterTypeNames;
        private final String source;
        private final int startLine;
        private final List<Invocation> invocations;
        private final AstHelperSummary helperSummary;

        private AnalyzedMethod(String ownerName, String methodName, List<String> parameterNames,
                               List<String> parameterTypeNames,
                               String source, int startLine, List<Invocation> invocations,
                               AstHelperSummary helperSummary) {
            this.ownerName = ownerName;
            this.methodName = methodName;
            this.parameterNames = parameterNames;
            this.parameterTypeNames = parameterTypeNames;
            this.source = source;
            this.startLine = startLine;
            this.invocations = invocations;
            this.helperSummary = helperSummary;
        }

        String getOwnerName() {
            return ownerName;
        }

        String getMethodName() {
            return methodName;
        }

        List<String> getParameterNames() {
            return parameterNames;
        }

        List<String> getParameterTypeNames() {
            return parameterTypeNames;
        }

        String getSource() {
            return source;
        }

        int getStartLine() {
            return startLine;
        }

        int getArity() {
            return parameterNames.size();
        }

        List<Invocation> getInvocations() {
            return invocations;
        }

        AstHelperSummary getHelperSummary() {
            return helperSummary;
        }
    }

    static final class Invocation {
        private final String methodName;
        private final List<String> arguments;
        private final String scope;

        private Invocation(String methodName, List<String> arguments, String scope) {
            this.methodName = methodName;
            this.arguments = arguments;
            this.scope = scope;
        }

        String getMethodName() {
            return methodName;
        }

        List<String> getArguments() {
            return arguments;
        }

        String getScope() {
            return scope;
        }
    }

    static final class AstHelperSummary {
        private boolean taintPreserving;
        private boolean whitelistGuarded;
        private int taintedParameterIndex = -1;

        boolean isTaintPreserving() {
            return taintPreserving;
        }

        boolean isWhitelistGuarded() {
            return whitelistGuarded;
        }

        int getTaintedParameterIndex() {
            return taintedParameterIndex;
        }
    }
}
