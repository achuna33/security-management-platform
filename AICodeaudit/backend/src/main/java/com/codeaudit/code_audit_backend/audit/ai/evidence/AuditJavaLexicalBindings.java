package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.*;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.*;
import java.util.*;
import java.util.function.BiPredicate;
import java.util.function.BooleanSupplier;

final class AuditJavaLexicalBindings {
    private final MethodDeclaration method;
    private final BooleanSupplier work;
    private final BiPredicate<Node, BusinessRelationFacts.Source> matches;
    private final boolean callTerminals;
    private final Map<Node, Map<String, Definition>> beforeCache = new IdentityHashMap<Node, Map<String, Definition>>();
    private final Map<Expression, Definition> expressions = new IdentityHashMap<Expression, Definition>();
    private boolean limited;

    AuditJavaLexicalBindings(MethodDeclaration method, BooleanSupplier work, BiPredicate<Node, BusinessRelationFacts.Source> matches) {
        this(method, work, matches, false);
    }

    AuditJavaLexicalBindings(MethodDeclaration method, BooleanSupplier work, BiPredicate<Node, BusinessRelationFacts.Source> matches, boolean callTerminals) {
        this.method = method; this.work = work; this.matches = matches;
        this.callTerminals = callTerminals;
    }

    List<NameExpr> reads(Expression condition) {
        List<NameExpr> result = new ArrayList<NameExpr>();
        return condition(condition, result, 0) ? result : null;
    }

    boolean binds(Expression use, String valueId, Map<String, BusinessRelationFacts.Value> values) {
        return binds(expression(use, 0), valueId, values, new HashSet<String>(), 0);
    }

    boolean isLimited() { return limited; }

    OriginTrace originTrace(Expression use) { return trace(use, expression(use, 0), null); }

    OriginTrace branchValue(BranchTrace branch, boolean whenTrue) {
        BranchValue value = whenTrue ? branch.whenTrue : branch.whenFalse;
        return trace(value.definition.node, value.definition, branch.symbol);
    }

    private OriginTrace trace(Node source, Definition definition, String subject) {
        OriginTrace result = new OriginTrace(source, subject);
        while (definition != null && step(result.definitions.size())) {
            if (result.definitions.size() >= 64) { limited = true; result.reason = "LOCAL_DEFINITION_LIMIT"; return result; }
            result.definitions.add(definition.node);
            if (definition.input == null) {
                result.branch = definition.branch;
                if (definition.branch != null) result.subject = definition.branch.symbol;
                if (!Arrays.asList("PARAMETER", "LITERAL", "CALL_RESULT", "EXPRESSION_RESULT", "BRANCH_MERGE").contains(definition.kind))
                    result.reason = definition.reason == null ? "LOCAL_DEFINITION_UNRESOLVED" : definition.reason;
                return result;
            }
            definition = definition.input;
        }
        result.reason = limited ? "LOCAL_DEFINITION_LIMIT" : "LOCAL_DEFINITION_UNRESOLVED"; return result;
    }

    List<Node> definitions(Expression use) {
        Definition definition = expression(use, 0); List<Node> nodes = new ArrayList<Node>();
        while (definition != null && step(nodes.size())) {
            if (nodes.size() >= 64) { limited = true; return null; }
            nodes.add(definition.node);
            if (definition.input == null) return "PARAMETER".equals(definition.kind) || "LITERAL".equals(definition.kind)
                    || callTerminals && Arrays.asList("CALL_RESULT", "EXPRESSION_RESULT").contains(definition.kind) ? nodes : null;
            definition = definition.input;
        }
        return null;
    }

    private boolean binds(Definition expected, String identity, Map<String, BusinessRelationFacts.Value> values, Set<String> path, int depth) {
        if (!step(depth) || expected == null || !path.add(identity)) return false;
        BusinessRelationFacts.Value value = values.get(identity);
        if (value == null || !"TRACKED".equals(value.getResolution()) || !expected.kind.equals(value.getKind())
                || !Objects.equals(expected.version, value.getAssignmentVersion()) || !matches.test(expected.node, value.getSource())
                || value.getInputs() == null || value.getInputs().size() != (expected.input == null ? 0 : 1)) return false;
        return expected.input == null || binds(expected.input, value.getInputs().get(0), values, path, depth + 1);
    }

    private Definition expression(Expression expression, int depth) {
        if (!step(depth)) return null;
        if (expressions.containsKey(expression)) return expressions.get(expression);
        Definition result = null;
        if (expression.isNameExpr()) result = before(expression, expression.asNameExpr().getNameAsString(), depth + 1);
        else if (expression.isLiteralExpr()) result = new Definition(expression, "LITERAL", 0, null);
        else if (expression.isEnclosedExpr()) result = expression(expression.asEnclosedExpr().getInner(), depth + 1);
        else if (callTerminals && expression.isMethodCallExpr()) result = new Definition(expression, "CALL_RESULT", 0, null);
        else if (callTerminals && composition(expression)) result = new Definition(expression, "EXPRESSION_RESULT", 0, null);
        else if (expression.isAssignExpr() && expression.asAssignExpr().getOperator() == AssignExpr.Operator.ASSIGN
                && expression.asAssignExpr().getTarget().isNameExpr()) {
            AssignExpr assignment = expression.asAssignExpr();
            Definition previous = before(assignment, assignment.getTarget().asNameExpr().getNameAsString(), depth + 1);
            Definition input = copyInput(assignment.getValue(), depth + 1);
            if (previous != null && input != null) result = new Definition(assignment, "COPY", previous.version + 1, input);
        }
        expressions.put(expression, result); return result;
    }

    private Definition copyInput(Expression expression, int depth) {
        if (!step(depth)) return null;
        if (expression.isEnclosedExpr()) return copyInput(expression.asEnclosedExpr().getInner(), depth + 1);
        return expression.isNameExpr() || expression.isLiteralExpr() || callTerminals && (expression.isMethodCallExpr() || composition(expression)) ? expression(expression, depth + 1) : null;
    }

    private static boolean composition(Expression expression) {
        return expression.isBinaryExpr() || expression.isConditionalExpr() || expression.isCastExpr()
                || expression.isUnaryExpr() && Arrays.asList(UnaryExpr.Operator.PLUS, UnaryExpr.Operator.MINUS,
                UnaryExpr.Operator.LOGICAL_COMPLEMENT, UnaryExpr.Operator.BITWISE_COMPLEMENT).contains(expression.asUnaryExpr().getOperator());
    }

    private Definition before(Node use, String name, int depth) {
        if (!step(depth)) return null;
        Map<String, Definition> cached = beforeCache.computeIfAbsent(use, ignored -> new HashMap<String, Definition>());
        if (cached.containsKey(name)) return cached.get(name);
        Definition result = search(use, name, depth + 1); cached.put(name, result); return result;
    }

    private Definition search(Node use, String name, int depth) {
        Node current = use;
        for (int level = depth; current != method && current.getParentNode().isPresent(); level++) {
            if (!step(level)) return null;
            Node parent = current.getParentNode().get();
            if (parent instanceof LambdaExpr || parent instanceof TypeDeclaration || parent instanceof MethodDeclaration && parent != method
                    || parent instanceof ObjectCreationExpr && ((ObjectCreationExpr) parent).getAnonymousClassBody().isPresent()) return null;
            if (parent instanceof VariableDeclarationExpr && ((VariableDeclarationExpr) parent).getVariables().size() != 1) return null;
            if (parent instanceof VariableDeclarator && ((VariableDeclarator) parent).getNameAsString().equals(name)) return null;
            if (parent instanceof MethodCallExpr) {
                MethodCallExpr call = (MethodCallExpr) parent;
                if (call.getScope().isPresent() && call.getScope().get() != current && writes(call.getScope().get(), name, level + 1)) return null;
                for (Expression argument : call.getArguments()) {
                    if (!step(level)) return null;
                    if (argument == current) break;
                    if (writes(argument, name, level + 1)) return null;
                }
            }
            if (parent instanceof BinaryExpr && ((BinaryExpr) parent).getRight() == current
                    && writes(((BinaryExpr) parent).getLeft(), name, level + 1)) return null;
            if (callTerminals && parent instanceof ConditionalExpr && ((ConditionalExpr) parent).getCondition() != current
                    && writes(((ConditionalExpr) parent).getCondition(), name, level + 1)) return null;
            if (parent instanceof AssignExpr && (!((AssignExpr) parent).getTarget().isNameExpr()
                    || ((AssignExpr) parent).getOperator() != AssignExpr.Operator.ASSIGN)) return null;
            if (parent instanceof Expression && !(parent instanceof EnclosedExpr || parent instanceof MethodCallExpr
                    || parent instanceof BinaryExpr || parent instanceof AssignExpr || parent instanceof VariableDeclarationExpr
                    || parent instanceof UnaryExpr && ((UnaryExpr) parent).getOperator() == UnaryExpr.Operator.LOGICAL_COMPLEMENT
                    || callTerminals && composition((Expression) parent))) return null;
            if (parent instanceof IfStmt && !condition(((IfStmt) parent).getCondition(), new ArrayList<NameExpr>(), level + 1)
                    && (!callTerminals || writes(((IfStmt) parent).getCondition(), name, level + 1))) return null;
            if (parent instanceof Statement && !(parent instanceof BlockStmt || parent instanceof ExpressionStmt
                    || parent instanceof ReturnStmt || parent instanceof ThrowStmt || parent instanceof IfStmt)) return null;
            if (parent instanceof BlockStmt && current instanceof Statement) {
                List<Statement> statements = ((BlockStmt) parent).getStatements(); int position = -1;
                for (int index = 0; index < statements.size(); index++) {
                    if (!step(level)) return null;
                    if (statements.get(index) == current) { position = index; break; }
                }
                for (int index = position - 1; index >= 0; index--) {
                    if (!step(level)) return null;
                    Probe found = preceding(statements.get(index), name, level + 1);
                    if (found.stop) return found.definition;
                }
            }
            current = parent;
        }
        for (Parameter parameter : method.getParameters()) {
            if (!step(depth)) return null;
            if (parameter.getNameAsString().equals(name)) return new Definition(parameter, "PARAMETER", 0, null);
        }
        return null;
    }

    private Probe preceding(Statement statement, String name, int depth) {
        if (!step(depth)) return Probe.BLOCKED;
        if (statement.isEmptyStmt()) return Probe.CONTINUE;
        if (statement.isBlockStmt()) return writes(statement, name, depth + 1) ? Probe.BLOCKED : Probe.CONTINUE;
        if (statement.isIfStmt()) {
            IfStmt conditional = statement.asIfStmt();
            if (callTerminals && writes(conditional, name, depth + 1)) {
                BranchValue merged = merge(conditional, name, before(conditional, name, depth + 1), depth + 1);
                return new Probe(merged.definition == null ? unresolved(conditional, "AFTER_TERMINATING_BRANCH") : merged.definition);
            }
            if (!condition(conditional.getCondition(), new ArrayList<NameExpr>(), depth + 1)) return Probe.BLOCKED;
            if (!conditional.getElseStmt().isPresent() && exits(conditional.getThenStmt(), depth + 1)) return Probe.CONTINUE;
            return writes(conditional, name, depth + 1) ? Probe.BLOCKED : Probe.CONTINUE;
        }
        if (!statement.isExpressionStmt()) return Probe.BLOCKED;
        Expression expression = statement.asExpressionStmt().getExpression();
        if (expression.isVariableDeclarationExpr()) {
            VariableDeclarationExpr declaration = expression.asVariableDeclarationExpr();
            if (declaration.getVariables().size() != 1) return Probe.BLOCKED;
            VariableDeclarator variable = declaration.getVariable(0);
            if (variable.getNameAsString().equals(name)) {
                if (!variable.getInitializer().isPresent()) return new Probe(new Definition(variable, "UNRESOLVED", 0, null));
                Definition input = copyInput(variable.getInitializer().get(), depth + 1);
                return new Probe(input == null ? null : new Definition(variable, "COPY", 1, input));
            }
        }
        if (expression.isAssignExpr() && expression.asAssignExpr().getTarget().isNameExpr()
                && expression.asAssignExpr().getTarget().asNameExpr().getNameAsString().equals(name)) return new Probe(expression(expression, depth + 1));
        return writes(expression, name, depth + 1) ? Probe.BLOCKED : Probe.CONTINUE;
    }

    private BranchValue merge(IfStmt conditional, String name, Definition initial, int depth) {
        if (!step(depth)) return unknownBranch(conditional, "BRANCH_TRAVERSAL_LIMIT", true);
        if (writes(conditional.getCondition(), name, depth + 1)) return unknownBranch(conditional, "BRANCH_CONDITION_WRITE_UNRESOLVED", false);
        Definition carried = initial == null ? unresolved(conditional, "BRANCH_CARRY_UNAVAILABLE") : initial;
        BranchValue whenTrue = advance(conditional.getThenStmt(), name, new BranchValue(carried, "CARRIED", null, false), depth + 1);
        BranchValue whenFalse = conditional.getElseStmt().isPresent()
                ? advance(conditional.getElseStmt().get(), name, new BranchValue(carried, "CARRIED", null, false), depth + 1)
                : new BranchValue(carried, initial == null ? "UNRESOLVED" : "CARRIED", null, false);
        if ("EXITED".equals(whenTrue.outcome) && "EXITED".equals(whenFalse.outcome)) return new BranchValue(null, "EXITED", conditional, false);
        if (initial == null) {
            if (whenTrue.definition == carried) whenTrue = new BranchValue(carried, "UNRESOLVED", null, whenTrue.opaque);
            if (whenFalse.definition == carried) whenFalse = new BranchValue(carried, "UNRESOLVED", null, whenFalse.opaque);
        }
        BranchTrace branch = new BranchTrace(conditional, name, whenTrue, whenFalse);
        Definition definition = new Definition(conditional, "BRANCH_MERGE", 0, null, branch, null);
        return new BranchValue(definition, "DEFINITION", null, whenTrue.opaque || whenFalse.opaque);
    }

    private BranchValue advance(Statement statement, String name, BranchValue current, int depth) {
        if (!step(depth)) return unknownBranch(statement, "BRANCH_TRAVERSAL_LIMIT", true);
        if (current.opaque || "EXITED".equals(current.outcome)) return current;
        if (statement.isEmptyStmt()) return current;
        if (statement.isBlockStmt()) {
            for (Statement child : statement.asBlockStmt().getStatements()) {
                if (!step(depth)) return unknownBranch(statement, "BRANCH_TRAVERSAL_LIMIT", true);
                current = advance(child, name, current, depth + 1);
                if (current.opaque || "EXITED".equals(current.outcome)) break;
            }
            return current;
        }
        if (statement.isReturnStmt() || statement.isThrowStmt()) return new BranchValue(null, "EXITED", statement, false);
        if (statement.isIfStmt()) {
            if (!writes(statement, name, depth + 1)) {
                BranchValue exits = merge(statement.asIfStmt(), name, current.definition, depth + 1);
                if ("EXITED".equals(exits.outcome)) return exits;
                return exits.opaque ? exits : current;
            }
            return merge(statement.asIfStmt(), name, current.definition, depth + 1);
        }
        if (!statement.isExpressionStmt()) return unknownBranch(statement, "BRANCH_CONTROL_UNRESOLVED", true);
        Expression expression = statement.asExpressionStmt().getExpression();
        if (expression.isVariableDeclarationExpr()) {
            for (VariableDeclarator variable : expression.asVariableDeclarationExpr().getVariables()) {
                if (!step(depth)) return unknownBranch(statement, "BRANCH_TRAVERSAL_LIMIT", true);
                if (variable.getNameAsString().equals(name)) return unknownBranch(statement, "BRANCH_DECLARATION_SCOPE_UNRESOLVED", true);
            }
        }
        if (expression.isAssignExpr() && expression.asAssignExpr().getTarget().isNameExpr()
                && name.equals(expression.asAssignExpr().getTarget().asNameExpr().getNameAsString())
                && expression.asAssignExpr().getOperator() == AssignExpr.Operator.ASSIGN) {
            Definition definition = expression(expression, depth + 1);
            return definition == null ? unknownBranch(expression, "BRANCH_ASSIGNMENT_UNRESOLVED", false) : new BranchValue(definition, "DEFINITION", null, false);
        }
        return writes(expression, name, depth + 1) ? unknownBranch(expression, "BRANCH_WRITE_UNRESOLVED", false) : current;
    }

    private BranchValue unknownBranch(Node source, String reason, boolean opaque) {
        return new BranchValue(unresolved(source, reason), "UNRESOLVED", null, opaque);
    }

    private Definition unresolved(Node source, String reason) { return new Definition(source, "UNRESOLVED", 0, null, null, reason); }

    private boolean writes(Node node, String name, int depth) {
        Deque<Node> pending = new ArrayDeque<Node>(); pending.push(node);
        while (!pending.isEmpty()) {
            if (!step(depth)) return true;
            Node current = pending.pop();
            if (current instanceof LambdaExpr || current instanceof TypeDeclaration) continue;
            if (current instanceof ObjectCreationExpr && ((ObjectCreationExpr) current).getAnonymousClassBody().isPresent()) {
                ObjectCreationExpr creation = (ObjectCreationExpr) current; pending.addAll(creation.getArguments());
                if (creation.getScope().isPresent()) pending.add(creation.getScope().get()); continue;
            }
            if (current instanceof AssignExpr && ((AssignExpr) current).getTarget().isNameExpr()
                    && ((AssignExpr) current).getTarget().asNameExpr().getNameAsString().equals(name)) return true;
            if (current instanceof UnaryExpr && Arrays.asList(UnaryExpr.Operator.POSTFIX_INCREMENT, UnaryExpr.Operator.POSTFIX_DECREMENT,
                    UnaryExpr.Operator.PREFIX_INCREMENT, UnaryExpr.Operator.PREFIX_DECREMENT).contains(((UnaryExpr) current).getOperator())
                    && ((UnaryExpr) current).getExpression().isNameExpr()
                    && ((UnaryExpr) current).getExpression().asNameExpr().getNameAsString().equals(name)) return true;
            if (current instanceof VariableDeclarator && ((VariableDeclarator) current).getNameAsString().equals(name)) return true;
            pending.addAll(current.getChildNodes());
        }
        return false;
    }

    private boolean condition(Expression expression, List<NameExpr> reads, int depth) {
        if (!step(depth)) return false;
        if (expression.isNameExpr()) { if (reads.size() >= 16) { limited = true; return false; } reads.add(expression.asNameExpr()); return true; }
        if (expression.isLiteralExpr()) return true;
        if (expression.isEnclosedExpr()) return condition(expression.asEnclosedExpr().getInner(), reads, depth + 1);
        if (expression.isUnaryExpr() && expression.asUnaryExpr().getOperator() == UnaryExpr.Operator.LOGICAL_COMPLEMENT)
            return condition(expression.asUnaryExpr().getExpression(), reads, depth + 1);
        if (expression.isBinaryExpr()) {
            boolean first = condition(expression.asBinaryExpr().getLeft(), reads, depth + 1);
            boolean second = condition(expression.asBinaryExpr().getRight(), reads, depth + 1); return first && second;
        }
        return false;
    }

    private boolean exits(Statement statement, int depth) {
        if (!step(depth)) return false;
        if (statement.isReturnStmt() || statement.isThrowStmt()) return true;
        return statement.isBlockStmt() && statement.asBlockStmt().getStatements().size() == 1
                && exits(statement.asBlockStmt().getStatement(0), depth + 1);
    }

    private boolean step(int depth) {
        if (depth > 64) { limited = true; return false; }
        return work.getAsBoolean();
    }

    private static final class Definition {
        final Node node; final String kind; final int version; final Definition input;
        final BranchTrace branch; final String reason;
        Definition(Node node, String kind, int version, Definition input) { this(node, kind, version, input, null, null); }
        Definition(Node node, String kind, int version, Definition input, BranchTrace branch, String reason) {
            this.node = node; this.kind = kind; this.version = version; this.input = input; this.branch = branch; this.reason = reason;
        }
    }
    static final class OriginTrace {
        final Node source; final List<Node> definitions = new ArrayList<Node>(); String subject; BranchTrace branch; String reason;
        OriginTrace(Node source, String subject) { this.source = source; this.subject = subject; }
    }
    static final class BranchTrace {
        final IfStmt statement; final String symbol; final BranchValue whenTrue; final BranchValue whenFalse;
        BranchTrace(IfStmt statement, String symbol, BranchValue whenTrue, BranchValue whenFalse) {
            this.statement = statement; this.symbol = symbol; this.whenTrue = whenTrue; this.whenFalse = whenFalse;
        }
    }
    static final class BranchValue {
        private final Definition definition; final String outcome; final Node exit; final boolean opaque;
        BranchValue(Definition definition, String outcome, Node exit, boolean opaque) { this.definition = definition; this.outcome = outcome; this.exit = exit; this.opaque = opaque; }
    }
    private static final class Probe {
        static final Probe CONTINUE = new Probe(false, null); static final Probe BLOCKED = new Probe(true, null);
        final boolean stop; final Definition definition;
        Probe(Definition definition) { this(true, definition); }
        Probe(boolean stop, Definition definition) { this.stop = stop; this.definition = definition; }
    }
}
