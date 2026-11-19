package com.codeaudit.javaanalysisworker.analysis;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.stmt.*;
import java.io.IOException;
import java.util.*;
import java.util.function.Consumer;
import java.util.function.Function;

final class JavaControlRelationExporter {
    private final MethodDeclaration method;
    private final Function<Node, Map<String, Object>> anchor;
    private final Consumer<String> debt;
    private final CancellationSignal signal;
    private final List<Map<String, Object>> predicates;
    private final List<Map<String, Object>> bindings;
    private final Map<IfStmt, String> indexed = new IdentityHashMap<>();
    private final String methodRef;
    private int work;

    JavaControlRelationExporter(MethodDeclaration method, Function<Node, Map<String, Object>> anchor,
            Consumer<String> debt, CancellationSignal signal, List<Map<String, Object>> predicates, List<Map<String, Object>> bindings) {
        this.method = method; this.anchor = anchor; this.debt = debt; this.signal = signal;
        this.predicates = predicates; this.bindings = bindings;
        Map<String, Object> source = anchor.apply(method);
        methodRef = "method:" + JavaLexicalValueFlow.hash(source.get("sourceSha256") + "\0" + source.get("file") + "\0"
                + method.getNameAsString() + "\0" + source.get("line") + "\0" + source.get("column"));
    }

    void operation(MethodCallExpr call, String operationId, JavaLexicalValueFlow flow) throws IOException {
        int depth = 0;
        Set<String> selected = new HashSet<>();
        for (Node current = call; current != method && current.getParentNode().isPresent(); current = current.getParentNode().get()) {
            if (!step() || ++depth > 64) { debt.accept("RELATION_CONTROL_TRAVERSAL_LIMIT"); return; }
            Node parent = current.getParentNode().get();
            if (parent instanceof IfStmt) {
                IfStmt branch = (IfStmt) parent;
                String outcome = current == branch.getThenStmt() ? "TRUE" : branch.getElseStmt().isPresent()
                        && current == branch.getElseStmt().get() ? "FALSE" : null;
                if (outcome != null) {
                    if (!bind(call, operationId, branch, "BRANCH_CONTAINMENT", outcome, selected, flow)) return;
                }
            }
            if (parent instanceof BlockStmt && current instanceof Statement) {
                List<Statement> statements = ((BlockStmt) parent).getStatements();
                for (Statement previous : statements) {
                    if (previous == current) break;
                    if (!step()) return;
                    if (previous instanceof IfStmt) {
                        IfStmt guard = (IfStmt) previous;
                        if (!guard.getElseStmt().isPresent() && exits(guard.getThenStmt())) {
                            if (!bind(call, operationId, guard, "GUARD_FALLTHROUGH", "FALSE", selected, flow)) return;
                        }
                    }
                }
            }
        }
    }

    private boolean bind(MethodCallExpr call, String operationId, IfStmt statement, String kind, String outcome, Set<String> selected, JavaLexicalValueFlow flow) {
        Map<String, Object> source = anchor.apply(statement.getCondition());
        String predicateId = indexed.getOrDefault(statement, "predicate:" + JavaLexicalValueFlow.hash(methodRef + "\0" + source.get("byteStart")));
        String bindingId = "control:" + JavaLexicalValueFlow.hash(operationId + "\0" + predicateId + "\0" + kind + "\0" + outcome);
        if (selected.contains(bindingId)) return true;
        if (selected.size() >= 16) { debt.accept("RELATION_CONTROL_PER_OPERATION_LIMIT"); return false; }
        if (bindings.size() >= 10000 || !indexed.containsKey(statement) && (indexed.size() >= 128 || predicates.size() >= 4096)) {
            debt.accept("RELATION_CONTROL_FACT_LIMIT"); return false;
        }
        if (!indexed.containsKey(statement)) {
            Map<String, Object> predicate = new LinkedHashMap<>();
            predicate.put("predicateId", predicateId); predicate.put("methodRef", methodRef);
            predicate.put("methodName", method.getNameAsString()); predicate.put("methodLine", method.getBegin().orElseThrow().line);
            predicate.put("source", source); predicate.put("statementSource", anchor.apply(statement));
            predicate.put("operator", statement.getCondition().getClass().getSimpleName());
            flow.conditionFacts(statement, predicate);
            predicates.add(predicate); indexed.put(statement, predicateId);
        }
        selected.add(bindingId);
        Map<String, Object> binding = new LinkedHashMap<>();
        binding.put("bindingId", bindingId); binding.put("operationId", operationId); binding.put("predicateId", predicateId);
        binding.put("kind", kind); binding.put("requiredOutcome", outcome);
        binding.put("resolution", "WORKER_REPORTED_STRUCTURAL"); binding.put("source", anchor.apply(call)); bindings.add(binding);
        return true;
    }

    private boolean step() throws IOException {
        if (signal != null && signal.isCancelled()) throw new AnalysisCancelledException();
        if (++work <= 20000) return true;
        debt.accept("RELATION_CONTROL_TRAVERSAL_LIMIT"); return false;
    }

    private boolean exits(Statement statement) throws IOException {
        for (int depth = 0; depth < 64; depth++) {
            if (!step()) return false;
            if (statement.isReturnStmt() || statement.isThrowStmt()) return true;
            if (!statement.isBlockStmt() || statement.asBlockStmt().getStatements().size() != 1) return false;
            statement = statement.asBlockStmt().getStatement(0);
        }
        return false;
    }
}
