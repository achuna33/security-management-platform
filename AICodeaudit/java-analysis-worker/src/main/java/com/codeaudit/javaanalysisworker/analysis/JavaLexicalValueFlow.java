package com.codeaudit.javaanalysisworker.analysis;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.*;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.function.Consumer;
import java.util.function.Function;

final class JavaLexicalValueFlow {
    final List<Map<String, Object>> values = new ArrayList<>();
    final Map<MethodCallExpr, List<String>> arguments = new IdentityHashMap<>();
    private final Map<IfStmt, ConditionInput> conditions = new IdentityHashMap<>();
    private final MethodDeclaration method;
    private final Function<Node, Map<String, Object>> anchor;
    private final Consumer<String> debt;
    private final CancellationSignal signal;
    private final int[] remaining;
    private final Deque<Map<String, Slot>> scopes = new ArrayDeque<>();
    private final Deque<String> scopeIds = new ArrayDeque<>();
    private final Map<String, Map<String, Object>> indexed = new HashMap<>();
    private final String methodRef;
    private int visited;
    private boolean terminated;

    JavaLexicalValueFlow(MethodDeclaration method, Function<Node, Map<String, Object>> anchor,
            Consumer<String> debt, CancellationSignal signal, int[] remaining) {
        this.method = method; this.anchor = anchor; this.debt = debt; this.signal = signal; this.remaining = remaining;
        Map<String, Object> source = anchor.apply(method);
        methodRef = "method:" + hash(source.get("sourceSha256") + "\0" + source.get("file") + "\0"
                + method.getNameAsString() + "\0" + source.get("line") + "\0" + source.get("column"));
    }

    void analyze() throws IOException {
        scopes.push(new LinkedHashMap<>()); scopeIds.push(scope(method));
        try {
            for (Parameter parameter : method.getParameters()) {
                Slot slot = new Slot(); scopes.peek().put(parameter.getNameAsString(), slot);
                slot.value = value(parameter, "PARAMETER", Collections.emptyList(), null, 0);
            }
            if (method.getBody().isPresent()) statement(method.getBody().get(), 0);
        } catch (Limit exceeded) {
            arguments.clear(); conditions.clear(); debt.accept("RELATION_VALUE_FLOW_LIMIT:" + methodRef);
        }
    }

    private void step(int depth) throws IOException {
        if (signal != null && signal.isCancelled()) throw new AnalysisCancelledException();
        if (++visited > 20000 || depth > 64) throw new Limit();
    }

    private void statement(Statement statement, int depth) throws IOException {
        step(depth);
        if (statement.isBlockStmt()) {
            scopes.push(new LinkedHashMap<>()); scopeIds.push(scope(statement));
            try { for (Statement child : statement.asBlockStmt().getStatements()) { if (terminated) break; statement(child, depth + 1); } }
            finally { scopes.pop(); scopeIds.pop(); }
        } else if (statement.isExpressionStmt()) expression(statement.asExpressionStmt().getExpression(), depth + 1);
        else if (statement.isReturnStmt()) {
            if (statement.asReturnStmt().getExpression().isPresent()) expression(statement.asReturnStmt().getExpression().get(), depth + 1);
            terminated = true;
        } else if (statement.isThrowStmt()) {
            expression(statement.asThrowStmt().getExpression(), depth + 1); terminated = true;
        } else if (statement.isIfStmt()) {
            IfStmt conditional = statement.asIfStmt(); ConditionInput input = new ConditionInput();
            input.pure = condition(conditional.getCondition(), input, depth + 1); conditions.put(conditional, input);
            if (input.pure && !conditional.getElseStmt().isPresent() && directExit(conditional.getThenStmt(), depth + 1)) {
                Map<Slot, String> saved = new IdentityHashMap<>(); Map<Slot, Integer> versions = new IdentityHashMap<>();
                for (Map<String, Slot> scope : scopes) for (Slot slot : scope.values()) { saved.put(slot, slot.value); versions.put(slot, slot.version); }
                boolean savedTerminated = terminated;
                try { statement(conditional.getThenStmt(), depth + 1); }
                finally {
                    saved.forEach((slot, previous) -> { slot.value = previous; slot.version = versions.get(slot); });
                    terminated = savedTerminated;
                }
            } else opaque(statement, "CONTROL_REGION_UNRESOLVED", depth + 1);
        } else if (!statement.isEmptyStmt()) opaque(statement, "CONTROL_REGION_UNRESOLVED", depth + 1);
    }

    void conditionFacts(IfStmt statement, Map<String, Object> predicate) {
        ConditionInput input = conditions.get(statement);
        boolean resolved = input != null && input.pure && input.tracked;
        predicate.put("inputs", input == null ? Collections.emptyList() : input.reads);
        predicate.put("inputResolution", resolved ? "WORKER_REPORTED_LEXICAL" : "UNRESOLVED");
        if (!resolved) predicate.put("inputReasonCode", input == null ? "CONDITION_CONTEXT_UNAVAILABLE" : "CONDITION_INPUT_UNRESOLVED");
    }

    boolean tracked(List<String> refs) {
        return refs.stream().allMatch(identity -> indexed.containsKey(identity) && "TRACKED".equals(indexed.get(identity).get("resolution")));
    }

    private boolean condition(Expression expression, ConditionInput input, int depth) throws IOException {
        step(depth);
        if (expression.isNameExpr()) {
            if (input.reads.size() >= 16) { input.tracked = false; debt.accept("RELATION_PREDICATE_INPUT_LIMIT:" + methodRef); return false; }
            Slot slot = find(expression.asNameExpr().getNameAsString());
            String identity = slot == null ? value(expression, "UNRESOLVED", Collections.emptyList(), "NON_LOCAL_NAME", 0) : slot.value;
            Map<String, Object> read = new LinkedHashMap<>(); read.put("valueId", identity); read.put("source", anchor.apply(expression));
            input.reads.add(read); input.tracked &= "TRACKED".equals(indexed.get(identity).get("resolution")); return true;
        }
        if (expression.isLiteralExpr()) return true;
        if (expression.isEnclosedExpr()) return condition(expression.asEnclosedExpr().getInner(), input, depth + 1);
        if (expression.isUnaryExpr() && expression.asUnaryExpr().getOperator() == UnaryExpr.Operator.LOGICAL_COMPLEMENT)
            return condition(expression.asUnaryExpr().getExpression(), input, depth + 1);
        if (expression.isBinaryExpr()) {
            boolean first = condition(expression.asBinaryExpr().getLeft(), input, depth + 1);
            boolean second = condition(expression.asBinaryExpr().getRight(), input, depth + 1); return first && second;
        }
        return false;
    }

    private boolean directExit(Statement statement, int depth) throws IOException {
        step(depth);
        if (statement.isReturnStmt() || statement.isThrowStmt()) return true;
        return statement.isBlockStmt() && statement.asBlockStmt().getStatements().size() == 1
                && directExit(statement.asBlockStmt().getStatement(0), depth + 1);
    }

    private String expression(Expression expression, int depth) throws IOException {
        step(depth);
        if (expression.isNameExpr()) {
            Slot slot = find(expression.asNameExpr().getNameAsString());
            return slot == null ? value(expression, "UNRESOLVED", Collections.emptyList(), "NON_LOCAL_NAME", 0) : slot.value;
        }
        if (expression.isLiteralExpr()) return value(expression, "LITERAL", Collections.emptyList(), null, 0);
        if (expression.isEnclosedExpr()) return expression(expression.asEnclosedExpr().getInner(), depth + 1);
        if (expression.isVariableDeclarationExpr()) {
            String last = null;
            for (VariableDeclarator variable : expression.asVariableDeclarationExpr().getVariables()) {
                Slot slot = new Slot(); scopes.peek().put(variable.getNameAsString(), slot);
                slot.value = value(variable, "UNRESOLVED", Collections.emptyList(), "UNINITIALIZED_LOCAL", 0);
                if (variable.getInitializer().isPresent()) {
                    String input = expression(variable.getInitializer().get(), depth + 1);
                    slot.value = value(variable, "COPY", Collections.singletonList(input), unresolved(input), ++slot.version);
                }
                last = slot.value;
            }
            return last;
        }
        if (expression.isAssignExpr()) {
            AssignExpr assignment = expression.asAssignExpr(); String input = expression(assignment.getValue(), depth + 1);
            Slot slot = assignment.getTarget().isNameExpr() ? find(assignment.getTarget().asNameExpr().getNameAsString()) : null;
            if (slot != null) {
                boolean copy = assignment.getOperator() == AssignExpr.Operator.ASSIGN;
                slot.value = value(assignment, copy ? "COPY" : "UNRESOLVED", copy ? Collections.singletonList(input)
                        : Arrays.asList(slot.value, input), copy ? unresolved(input) : "COMPOUND_ASSIGNMENT", ++slot.version);
                return slot.value;
            }
            return opaque(expression, "NON_LOCAL_ASSIGNMENT", depth + 1);
        }
        if (expression.isMethodCallExpr()) {
            MethodCallExpr call = expression.asMethodCallExpr();
            if (call.getScope().isPresent()) expression(call.getScope().get(), depth + 1);
            List<String> inputs = new ArrayList<>();
            for (Expression argument : call.getArguments()) inputs.add(expression(argument, depth + 1));
            arguments.put(call, new ArrayList<>(inputs));
            return value(call, "UNRESOLVED", inputs, "CALL_RETURN_UNRESOLVED", 0);
        }
        if (expression.isUnaryExpr()) {
            UnaryExpr unary = expression.asUnaryExpr(); String input = expression(unary.getExpression(), depth + 1);
            if (Arrays.asList(UnaryExpr.Operator.POSTFIX_DECREMENT, UnaryExpr.Operator.POSTFIX_INCREMENT,
                    UnaryExpr.Operator.PREFIX_DECREMENT, UnaryExpr.Operator.PREFIX_INCREMENT).contains(unary.getOperator())
                    && unary.getExpression().isNameExpr()) {
                Slot slot = find(unary.getExpression().asNameExpr().getNameAsString());
                if (slot != null) slot.value = value(unary, "UNRESOLVED", Collections.singletonList(input), "MUTATED_VALUE", ++slot.version);
            }
            return value(unary, "UNRESOLVED", Collections.singletonList(input), "UNARY_VALUE_UNRESOLVED", 0);
        }
        return opaque(expression, "EXPRESSION_UNRESOLVED", depth + 1);
    }

    private String opaque(Node node, String reason, int depth) throws IOException {
        List<String> inputs = visible();
        String opaque = value(node, "UNRESOLVED", inputs, reason, 0);
        boolean mutated = node instanceof Statement;
        Deque<Node> pending = new ArrayDeque<>(); pending.push(node);
        while (!pending.isEmpty()) {
            Node current = pending.pop(); step(depth);
            if (current instanceof LambdaExpr || current instanceof TypeDeclaration) continue;
            if (current instanceof ObjectCreationExpr && ((ObjectCreationExpr) current).getAnonymousClassBody().isPresent()) {
                ObjectCreationExpr creation = (ObjectCreationExpr) current;
                for (Expression argument : creation.getArguments()) pending.push(argument);
                if (creation.getScope().isPresent()) pending.push(creation.getScope().get());
                continue;
            }
            if (current instanceof AssignExpr || current instanceof UnaryExpr && Arrays.asList(UnaryExpr.Operator.POSTFIX_DECREMENT,
                    UnaryExpr.Operator.POSTFIX_INCREMENT, UnaryExpr.Operator.PREFIX_DECREMENT, UnaryExpr.Operator.PREFIX_INCREMENT)
                    .contains(((UnaryExpr) current).getOperator())) mutated = true;
            if (current instanceof MethodCallExpr) {
                MethodCallExpr call = (MethodCallExpr) current; List<String> refs = new ArrayList<>();
                for (Expression argument : call.getArguments()) refs.add(value(argument, "UNRESOLVED", inputs, reason, 0));
                arguments.put(call, refs);
            }
            List<Node> children = current.getChildNodes();
            for (int index = children.size() - 1; index >= 0; index--) pending.push(children.get(index));
        }
        if (mutated) invalidate(node, reason, opaque);
        return opaque;
    }

    private void invalidate(Node node, String reason, String... opaque) {
        for (Map<String, Slot> scope : scopes) for (Slot slot : scope.values()) {
            List<String> inputs = new ArrayList<>(); inputs.add(slot.value); inputs.addAll(Arrays.asList(opaque));
            slot.value = value(node, "UNRESOLVED", inputs, reason, ++slot.version);
        }
    }

    private List<String> visible() {
        LinkedHashSet<String> inputs = new LinkedHashSet<>();
        for (Map<String, Slot> scope : scopes) for (Slot slot : scope.values()) inputs.add(slot.value);
        return new ArrayList<>(inputs);
    }

    private Slot find(String name) {
        for (Map<String, Slot> scope : scopes) if (scope.containsKey(name)) return scope.get(name);
        return null;
    }

    private String value(Node node, String kind, List<String> inputs, String reason, int assignmentVersion) {
        if (values.size() >= 512 || remaining[0] <= 0) throw new Limit();
        if (inputs.size() > 16) { inputs = new ArrayList<>(inputs.subList(0, 16)); reason = "VALUE_INPUT_LIMIT"; debt.accept("RELATION_VALUE_INPUT_LIMIT:" + methodRef); }
        Map<String, Object> value = new LinkedHashMap<>(); String identity = "value:" + hash(methodRef + "\0" + values.size());
        value.put("valueId", identity); value.put("methodRef", methodRef); value.put("methodName", method.getNameAsString());
        value.put("methodLine", method.getBegin().orElseThrow().line); value.put("lexicalScopeRef", scopeIds.peek());
        value.put("assignmentVersion", assignmentVersion); value.put("kind", kind); value.put("source", anchor.apply(node));
        value.put("inputs", new ArrayList<>(inputs)); value.put("resolution", reason == null ? "TRACKED" : "UNRESOLVED");
        value.put("reasonCode", reason); values.add(value); indexed.put(identity, value); remaining[0]--;
        return identity;
    }

    private String unresolved(String input) { return "TRACKED".equals(indexed.get(input).get("resolution")) ? null : "INPUT_UNRESOLVED"; }
    private String scope(Node node) { return "scope:" + hash(methodRef + "\0" + anchor.apply(node).get("byteStart")); }
    static String hash(String text) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8))); }
        catch (java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }
    private static final class Slot { String value; int version; }
    private static final class ConditionInput {
        final List<Map<String, Object>> reads = new ArrayList<>();
        boolean pure; boolean tracked = true;
    }
    private static final class Limit extends RuntimeException { }
}
