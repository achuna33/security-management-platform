package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.utils.JavaParsers;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import lombok.Builder;
import lombok.Data;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Performs a bounded local backward slice from a Sink argument to value-producing method calls.
 * It discovers context only; it does not claim that a discovered call propagates taint.
 */
@Slf4j
public final class SinkArgumentRelatedMethodFinder {

    private static final int MAX_EXPRESSIONS = 128;

    private SinkArgumentRelatedMethodFinder() {
    }

    public static List<RelatedCall> find(String callerMethodBlock, CallChainFrame sinkFrame) {
        if (callerMethodBlock == null || callerMethodBlock.trim().isEmpty() || sinkFrame == null) {
            return Collections.emptyList();
        }
        MethodDeclaration method = parseMethod(callerMethodBlock);
        if (method == null) {
            return Collections.emptyList();
        }
        Node sink = findSinkNode(method, sinkFrame);
        if (sink == null) {
            return Collections.emptyList();
        }

        List<Expression> sinkArguments = argumentsOf(sink);
        if (sinkArguments.isEmpty()) {
            return Collections.emptyList();
        }
        Map<String, String> variableTypes = collectVariableTypes(method);
        ArrayDeque<WorkItem> queue = new ArrayDeque<WorkItem>();
        int sinkPosition = position(sink);
        for (Expression argument : sinkArguments) {
            queue.add(new WorkItem(argument, sinkPosition));
        }

        Set<String> visitedDefinitions = new HashSet<String>();
        Map<String, RelatedCall> related = new LinkedHashMap<String, RelatedCall>();
        int processed = 0;
        while (!queue.isEmpty() && processed++ < MAX_EXPRESSIONS) {
            WorkItem item = queue.removeFirst();
            collectCalls(item.expression, variableTypes, related);
            for (NameExpr name : item.expression.findAll(NameExpr.class)) {
                String variable = name.getNameAsString();
                Definition definition = findLatestDefinition(method, variable, item.beforePosition);
                if (definition == null) {
                    continue;
                }
                String visitKey = variable + "@" + definition.position;
                if (visitedDefinitions.add(visitKey)) {
                    queue.addLast(new WorkItem(definition.expression, definition.position));
                }
            }
        }
        return new ArrayList<RelatedCall>(related.values());
    }

    private static MethodDeclaration parseMethod(String methodBlock) {
        try {
            String wrapped = "class __AuditEvidenceWrapper {\n" + methodBlock + "\n}";
            ParseResult<CompilationUnit> parsed = JavaParsers.light().parse(wrapped);
            if (!parsed.isSuccessful() || !parsed.getResult().isPresent()) {
                return null;
            }
            List<MethodDeclaration> methods = parsed.getResult().get().findAll(MethodDeclaration.class);
            return methods.isEmpty() ? null : methods.get(0);
        } catch (Exception e) {
            log.debug("Sink 参数反向切片解析方法失败: {}", e.getMessage());
            return null;
        }
    }

    private static Node findSinkNode(MethodDeclaration method, CallChainFrame sinkFrame) {
        String sinkMethod = sinkFrame.getMethodName();
        String sinkClass = simpleName(sinkFrame.getClassName());
        List<Node> matches = new ArrayList<Node>();
        if ("<init>".equals(sinkMethod) || !hasText(sinkMethod)) {
            for (ObjectCreationExpr creation : method.findAll(ObjectCreationExpr.class)) {
                if (hasText(sinkClass) && sinkClass.equals(simpleName(creation.getType().asString()))) {
                    matches.add(creation);
                }
            }
        } else {
            for (MethodCallExpr call : method.findAll(MethodCallExpr.class)) {
                if (sinkMethod.equals(call.getNameAsString())) {
                    matches.add(call);
                }
            }
            for (ObjectCreationExpr creation : method.findAll(ObjectCreationExpr.class)) {
                if (hasText(sinkClass) && sinkClass.equals(simpleName(creation.getType().asString()))) {
                    matches.add(creation);
                }
            }
        }
        if (matches.isEmpty()) {
            return null;
        }
        Collections.sort(matches, new Comparator<Node>() {
            @Override
            public int compare(Node left, Node right) {
                return Integer.compare(position(left), position(right));
            }
        });
        return matches.get(matches.size() - 1);
    }

    private static List<Expression> argumentsOf(Node node) {
        if (node instanceof MethodCallExpr) {
            return new ArrayList<Expression>(((MethodCallExpr) node).getArguments());
        }
        if (node instanceof ObjectCreationExpr) {
            return new ArrayList<Expression>(((ObjectCreationExpr) node).getArguments());
        }
        return Collections.emptyList();
    }

    private static Map<String, String> collectVariableTypes(MethodDeclaration method) {
        Map<String, String> types = new HashMap<String, String>();
        for (Parameter parameter : method.getParameters()) {
            types.put(parameter.getNameAsString(), parameter.getType().asString());
        }
        for (VariableDeclarator variable : method.findAll(VariableDeclarator.class)) {
            types.put(variable.getNameAsString(), variable.getType().asString());
        }
        return types;
    }

    private static void collectCalls(Expression expression,
                                     Map<String, String> variableTypes,
                                     Map<String, RelatedCall> related) {
        for (MethodCallExpr call : expression.findAll(MethodCallExpr.class)) {
            ScopeKind scopeKind = classifyScope(call, variableTypes);
            if (scopeKind == ScopeKind.EXTERNAL) {
                continue;
            }
            String display = call.toString();
            String key = call.getNameAsString() + "#" + call.getArguments().size() + "#" + display;
            if (!related.containsKey(key)) {
                related.put(key, RelatedCall.builder()
                        .methodName(call.getNameAsString())
                        .argumentCount(call.getArguments().size())
                        .displayName(display)
                        .sameCompilationUnit(scopeKind == ScopeKind.SAME_COMPILATION_UNIT)
                        .build());
            }
        }
    }

    private static ScopeKind classifyScope(MethodCallExpr call, Map<String, String> variableTypes) {
        if (!call.getScope().isPresent()) {
            return ScopeKind.SAME_COMPILATION_UNIT;
        }
        Expression scope = call.getScope().get();
        if (scope.isThisExpr() || scope.isSuperExpr() || scope.isObjectCreationExpr()) {
            return ScopeKind.SAME_COMPILATION_UNIT;
        }
        if (scope instanceof FieldAccessExpr && scope.toString().startsWith("this.")) {
            return ScopeKind.PROJECT_UNRESOLVED;
        }
        if (scope instanceof NameExpr) {
            String name = ((NameExpr) scope).getNameAsString();
            String type = variableTypes.get(name);
            if (isKnownExternalType(type)) {
                return ScopeKind.EXTERNAL;
            }
            return ScopeKind.PROJECT_UNRESOLVED;
        }
        return ScopeKind.PROJECT_UNRESOLVED;
    }

    private static boolean isKnownExternalType(String type) {
        if (!hasText(type)) {
            return false;
        }
        String normalized = type.replaceAll("<.*>", "").trim();
        if (normalized.startsWith("java.") || normalized.startsWith("javax.")
                || normalized.startsWith("jakarta.") || normalized.startsWith("org.springframework.")) {
            return true;
        }
        String simple = simpleName(normalized);
        return "String".equals(simple) || "List".equals(simple) || "Map".equals(simple)
                || "Set".equals(simple) || "Collection".equals(simple) || "Optional".equals(simple)
                || "Path".equals(simple) || "File".equals(simple) || "HttpServletRequest".equals(simple)
                || "ServletRequest".equals(simple);
    }

    private static Definition findLatestDefinition(MethodDeclaration method, String variable, int beforePosition) {
        Definition latest = null;
        for (VariableDeclarator declaration : method.findAll(VariableDeclarator.class)) {
            if (!variable.equals(declaration.getNameAsString()) || !declaration.getInitializer().isPresent()) {
                continue;
            }
            int candidatePosition = position(declaration);
            if (candidatePosition < beforePosition && (latest == null || candidatePosition > latest.position)) {
                latest = new Definition(declaration.getInitializer().get(), candidatePosition);
            }
        }
        for (AssignExpr assignment : method.findAll(AssignExpr.class)) {
            if (!assignment.getTarget().isNameExpr()
                    || !variable.equals(assignment.getTarget().asNameExpr().getNameAsString())) {
                continue;
            }
            int candidatePosition = position(assignment);
            if (candidatePosition < beforePosition && (latest == null || candidatePosition > latest.position)) {
                latest = new Definition(assignment.getValue(), candidatePosition);
            }
        }
        return latest;
    }

    private static int position(Node node) {
        if (node == null || !node.getBegin().isPresent()) {
            return Integer.MAX_VALUE;
        }
        return node.getBegin().get().line * 100000 + node.getBegin().get().column;
    }

    private static String simpleName(String type) {
        if (!hasText(type)) {
            return null;
        }
        String normalized = type.replace('$', '.');
        int generic = normalized.indexOf('<');
        if (generic >= 0) {
            normalized = normalized.substring(0, generic);
        }
        int dot = normalized.lastIndexOf('.');
        return dot >= 0 ? normalized.substring(dot + 1) : normalized;
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private enum ScopeKind {
        SAME_COMPILATION_UNIT,
        PROJECT_UNRESOLVED,
        EXTERNAL
    }

    private static final class WorkItem {
        final Expression expression;
        final int beforePosition;

        WorkItem(Expression expression, int beforePosition) {
            this.expression = expression;
            this.beforePosition = beforePosition;
        }
    }

    private static final class Definition {
        final Expression expression;
        final int position;

        Definition(Expression expression, int position) {
            this.expression = expression;
            this.position = position;
        }
    }

    @Data
    @Builder
    public static class RelatedCall {
        private String methodName;
        private int argumentCount;
        private String displayName;
        private boolean sameCompilationUnit;
    }
}
