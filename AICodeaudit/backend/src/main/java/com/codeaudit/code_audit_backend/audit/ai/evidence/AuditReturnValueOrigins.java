package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.ReturnStmt;
import java.util.*;

final class AuditReturnValueOrigins {
    static final String VERSION = "source-return-origins/3";
    private final AuditInterproceduralBindings methods;
    private final AuditScopeDefinition scope;
    private final Map<String, AuditValueOrigin> origins = new LinkedHashMap<String, AuditValueOrigin>();
    private final Map<String, AuditCallBinding> calls = new HashMap<String, AuditCallBinding>();
    private final Set<String> debts;
    private int reservations;

    AuditReturnValueOrigins(AuditInterproceduralBindings methods, AuditScopeDefinition scope, Set<String> debts) {
        this.methods = methods; this.scope = scope; this.debts = debts;
        scope.setValueOrigins(new ArrayList<AuditValueOrigin>());
    }

    void attach(Map<String, Object> observation, EntryVariant entry, BusinessRelationFacts.Operation operation,
            List<BusinessRelationFacts.Predicate> predicates, List<Map<String, Object>> path) {
        List<String> argumentRefs = new ArrayList<String>(); Map<String, List<String>> predicateRefs = new LinkedHashMap<String, List<String>>();
        observation.put("operationOriginRefs", argumentRefs); observation.put("predicateOriginRefs", predicateRefs);
        if (methods == null) { debt("METHOD_INDEX_UNAVAILABLE"); return; }
        for (AuditCallBinding binding : scope.getCallBindings()) calls.put(binding.getBindingId(), binding);
        AuditInterproceduralBindings.MethodAst method = methods.locate(operation.getSource().getFile(), operation.getMethodName(), operation.getMethodLine());
        Expression target = method == null ? null : method.expressions.get(operation.getSource());
        Frame frame = frame(entry, method, path);
        boolean contextValid = method != null && (path == null || path.isEmpty() ? isEntry(entry, method.target) : frame != null && frame.binding.getCallee().equals(method.target));
        if (!(target instanceof MethodCallExpr) || !contextValid) { debt("USE_OR_ENTRY_CONTEXT_UNRESOLVED"); return; }
        for (Expression argument : ((MethodCallExpr) target).getArguments()) {
            String origin = origin(entry.getEntryKey(), method, argument, frame, 0, new HashSet<String>());
            if (origin != null) argumentRefs.add(origin);
        }
        for (BusinessRelationFacts.Predicate predicate : predicates) {
            List<String> refs = new ArrayList<String>(); predicateRefs.put(predicate.getPredicateId(), refs);
            if (predicate.getInputs() != null) for (BusinessRelationFacts.PredicateInput input : predicate.getInputs()) {
                Expression use = method.expressions.get(input.getSource());
                if (use == null) { debt("PREDICATE_USE_UNRESOLVED"); continue; }
                String origin = origin(entry.getEntryKey(), method, use, frame, 0, new HashSet<String>());
                if (origin != null) refs.add(origin);
            }
        }
        if (!argumentRefs.isEmpty() || !predicateRefs.isEmpty()) debt("NOT_RUNTIME_EQUALITY_DISPATCH_BRANCH_OR_POLICY_PROOF");
    }

    private Frame frame(EntryVariant entry, AuditInterproceduralBindings.MethodAst method, List<Map<String, Object>> path) {
        if (path == null || path.isEmpty()) return null;
        if (path.size() > 6) { debt("ENTRY_PATH_LIMIT"); return null; }
        Frame frame = null;
        for (Map<String, Object> hop : path) {
            AuditCallBinding binding = hop == null ? null : calls.get(AuditInterproceduralBindings.identity(entry.getEntryKey(), hop));
            if (binding == null || frame == null && !isEntry(entry, binding.getCaller())
                    || frame != null && !frame.binding.getCallee().equals(binding.getCaller())) return null;
            AuditInterproceduralBindings.MethodAst caller = methods.locate(binding.getCaller());
            Expression call = caller == null ? null : caller.expressions.get(binding.getCallSource());
            if (!(call instanceof MethodCallExpr)) return null;
            frame = new Frame(binding, caller, (MethodCallExpr) call, frame);
        }
        return frame;
    }

    private String origin(String entryKey, AuditInterproceduralBindings.MethodAst method, Expression use, Frame frame, int depth, Set<String> active) {
        return origin(entryKey, method, method.origins.originTrace(use), frame, depth, active);
    }

    private String origin(String entryKey, AuditInterproceduralBindings.MethodAst method, AuditJavaLexicalBindings.OriginTrace trace, Frame frame, int depth, Set<String> active) {
        BusinessRelationFacts.Source source = method.source(trace.source);
        String identity = "origin:" + AuditRunContext.digest(Arrays.asList(VERSION, entryKey, source, trace.subject, trace.reason, frame == null ? null : frame.identity));
        if (origins.containsKey(identity)) return identity;
        if (reservations >= 512) { debt("NODE_LIMIT"); return null; }
        reservations++;
        AuditValueOrigin origin = new AuditValueOrigin(); origin.setOriginId(identity); origin.setEntryKey(entryKey); origin.setMethod(method.target); origin.setSource(source);
        String key = AuditRunContext.digest(Arrays.asList(entryKey, source, trace.subject, trace.reason)); boolean entered = active.add(key);
        if (depth >= 24 || !entered || !method.step()) {
            unknown(origin, !entered ? "RECURSION_UNRESOLVED" : "TRAVERSAL_LIMIT");
        } else {
            List<Node> definitions = trace.definitions;
            if (trace.reason != null || definitions.isEmpty()) unknown(origin, trace.reason == null ? "LOCAL_DEFINITION_UNRESOLVED" : trace.reason);
            else {
                for (Node definition : definitions) origin.getDefinitions().add(method.source(definition));
                Node terminal = definitions.get(definitions.size() - 1);
                if (trace.branch != null) branch(origin, method, trace.branch, frame, depth, active);
                else if (terminal instanceof Parameter && frame != null) {
                    int index = method.method.getParameters().indexOf(terminal);
                    if (index < 0 || !frame.binding.getCallee().equals(method.target) || index >= frame.call.getArguments().size()) unknown(origin, "PARAMETER_FRAME_UNRESOLVED");
                    else {
                        origin.setKind("PARAMETER_SUBSTITUTION");
                        String actual = origin(entryKey, frame.caller, frame.call.getArgument(index), frame.parent, depth + 1, active);
                        edge(origin, actual, frame.binding, "ACTUAL_ARGUMENT", index);
                    }
                } else if (terminal instanceof Parameter || terminal instanceof LiteralExpr) origin.setKind("LOCAL_ROOT");
                else if (terminal instanceof MethodCallExpr) returns(origin, method, (MethodCallExpr) terminal, frame, depth, active);
                else if (terminal instanceof Expression) expression(origin, method, (Expression) terminal, frame, depth, active);
                else unknown(origin, "TERMINAL_UNRESOLVED");
            }
        }
        if (entered) active.remove(key);
        if (!origin.valid(origins, calls)) { origin.getInputs().clear(); unknown(origin, "INCOMPLETE_OR_INVALID_ORIGIN"); }
        origins.put(identity, origin); scope.getValueOrigins().add(origin); return identity;
    }

    private void branch(AuditValueOrigin origin, AuditInterproceduralBindings.MethodAst method, AuditJavaLexicalBindings.BranchTrace trace, Frame frame, int depth, Set<String> active) {
        origin.setKind("BRANCH_MERGE"); AuditValueOrigin.Branch branch = new AuditValueOrigin.Branch(); origin.setBranch(branch);
        branch.setSymbol(trace.symbol); branch.setConditionSource(method.source(trace.statement.getCondition())); branch.setThenSource(method.source(trace.statement.getThenStmt()));
        if (trace.statement.getElseStmt().isPresent()) branch.setElseSource(method.source(trace.statement.getElseStmt().get()));
        branch.setThenOutcome(trace.whenTrue.outcome); branch.setElseOutcome(trace.whenFalse.outcome);
        if (trace.whenTrue.exit != null) branch.setThenExitSource(method.source(trace.whenTrue.exit));
        if (trace.whenFalse.exit != null) branch.setElseExitSource(method.source(trace.whenFalse.exit));
        String condition = origin(origin.getEntryKey(), method, trace.statement.getCondition(), frame, depth + 1, active);
        if (!localInput(origin, condition, "CONDITION")) return;
        for (boolean whenTrue : new boolean[] {true, false}) {
            if ("EXITED".equals(whenTrue ? trace.whenTrue.outcome : trace.whenFalse.outcome)) continue;
            String value = origin(origin.getEntryKey(), method, method.origins.branchValue(trace, whenTrue), frame, depth + 1, active);
            if (!localInput(origin, value, whenTrue ? "WHEN_TRUE" : "WHEN_FALSE")) return;
        }
        origin.setReasonCode("IF_BRANCH_CANDIDATES_NOT_PATH_OR_POLICY_PROOF"); debt("IF_BRANCH_EXECUTION_PATH_POLICY_AND_EXCEPTION_UNRESOLVED");
    }

    private boolean localInput(AuditValueOrigin origin, String child, String role) {
        if (child == null) { unknown(origin, "BRANCH_INPUT_UNAVAILABLE"); return false; }
        AuditValueOrigin.Input input = new AuditValueOrigin.Input(); input.setOriginId(child); input.setKind(role); origin.getInputs().add(input); return true;
    }

    private void expression(AuditValueOrigin origin, AuditInterproceduralBindings.MethodAst method, Expression expression, Frame frame, int depth, Set<String> active) {
        List<Expression> operands = new ArrayList<Expression>(); List<String> roles = new ArrayList<String>();
        if (expression.isBinaryExpr()) {
            BinaryExpr binary = expression.asBinaryExpr(); origin.setExpressionOperator("BINARY_" + binary.getOperator().name());
            operands.add(binary.getLeft()); operands.add(binary.getRight()); roles.add("LEFT_OPERAND");
            roles.add(Arrays.asList(BinaryExpr.Operator.AND, BinaryExpr.Operator.OR).contains(binary.getOperator()) ? "RIGHT_IF_REQUIRED" : "RIGHT_OPERAND");
        } else if (expression.isUnaryExpr()) {
            origin.setExpressionOperator("UNARY_" + expression.asUnaryExpr().getOperator().name()); operands.add(expression.asUnaryExpr().getExpression()); roles.add("OPERAND");
        } else if (expression.isCastExpr()) {
            origin.setExpressionOperator("CAST"); origin.setDeclaredType(expression.asCastExpr().getType().asString()); operands.add(expression.asCastExpr().getExpression()); roles.add("OPERAND");
        } else if (expression.isConditionalExpr()) {
            ConditionalExpr conditional = expression.asConditionalExpr(); origin.setExpressionOperator("CONDITIONAL");
            operands.add(conditional.getCondition()); operands.add(conditional.getThenExpr()); operands.add(conditional.getElseExpr()); roles.addAll(Arrays.asList("CONDITION", "WHEN_TRUE", "WHEN_FALSE"));
        } else { unknown(origin, "EXPRESSION_UNSUPPORTED"); return; }
        origin.setKind("EXPRESSION");
        for (int index = 0; index < operands.size(); index++) {
            String child = origin(origin.getEntryKey(), method, operands.get(index), frame, depth + 1, active);
            if (child == null) { unknown(origin, "EXPRESSION_INPUT_UNAVAILABLE"); return; }
            AuditValueOrigin.Input input = new AuditValueOrigin.Input(); input.setOriginId(child); input.setKind(roles.get(index)); origin.getInputs().add(input);
        }
        origin.setReasonCode("JAVA_EXPRESSION_NOT_EVALUATED"); debt("JAVA_EXPRESSION_VALUE_TYPE_EXCEPTION_AND_BRANCH_UNRESOLVED");
    }

    private void returns(AuditValueOrigin origin, AuditInterproceduralBindings.MethodAst caller, MethodCallExpr call, Frame parent, int depth, Set<String> active) {
        origin.setKind("CALL_RETURNS");
        List<AuditCallBinding> candidates = methods.candidates(origin.getEntryKey(), caller, call, debts);
        if (candidates.size() > 1) { origin.setReasonCode("MULTIPLE_DECLARED_TARGETS"); debt("MULTIPLE_DECLARED_TARGETS"); }
        for (AuditCallBinding binding : candidates) {
            if (!add(binding)) continue;
            AuditInterproceduralBindings.MethodAst callee = methods.locate(binding.getCallee());
            if (callee == null) { debt("RETURN_METHOD_UNRESOLVED"); continue; }
            Frame frame = new Frame(binding, caller, call, parent); int count = 0;
            if (callee.returns.size() > 1) { origin.setReasonCode("RETURN_BRANCHES_NOT_EXECUTION_PROOF"); debt("RETURN_BRANCHES_UNRESOLVED"); }
            for (ReturnStmt statement : callee.returns) {
                if (!statement.getExpression().isPresent()) continue;
                if (++count > 16 || origin.getInputs().size() >= 16) { origin.setReasonCode("RETURN_OR_EDGE_LIMIT"); debt("RETURN_OR_EDGE_LIMIT"); break; }
                String returned = origin(origin.getEntryKey(), callee, statement.getExpression().get(), frame, depth + 1, active);
                edge(origin, returned, binding, "RETURN_SOURCE", null);
            }
        }
        if (origin.getInputs().isEmpty()) unknown(origin, "CALL_RETURN_UNRESOLVED");
    }

    private void edge(AuditValueOrigin origin, String child, AuditCallBinding binding, String kind, Integer index) {
        if (child == null) { debt("INPUT_NODE_UNAVAILABLE"); return; }
        AuditValueOrigin.Input input = new AuditValueOrigin.Input(); input.setOriginId(child); input.setBindingId(binding.getBindingId()); input.setKind(kind); input.setArgumentIndex(index);
        origin.getInputs().add(input);
    }
    private boolean add(AuditCallBinding binding) {
        if (calls.containsKey(binding.getBindingId())) return true;
        if (scope.getCallBindings().size() >= 128) { debt("CALL_BINDING_SCOPE_LIMIT"); return false; }
        calls.put(binding.getBindingId(), binding); scope.getCallBindings().add(binding); return true;
    }
    private void unknown(AuditValueOrigin origin, String reason) {
        origin.setKind("UNRESOLVED"); origin.setReasonCode(reason); origin.setExpressionOperator(null); origin.setDeclaredType(null); origin.setBranch(null); origin.getInputs().clear(); debt(reason);
    }
    private void debt(String reason) { debts.add("BUSINESS_RESOURCE_VALUE_ORIGIN_" + reason); }
    private static boolean isEntry(EntryVariant entry, AuditCallBinding.MethodTarget target) {
        return entry.getLegacyEntry() != null && target != null && Objects.equals(entry.getSourceFile(), target.getSource().getFile())
                && Objects.equals(entry.getLegacyEntry().getMethodName(), target.getMethodName()) && Objects.equals(entry.getStartLine(), target.getMethodLine());
    }
    private static final class Frame {
        final AuditCallBinding binding; final AuditInterproceduralBindings.MethodAst caller; final MethodCallExpr call; final Frame parent; final String identity;
        Frame(AuditCallBinding binding, AuditInterproceduralBindings.MethodAst caller, MethodCallExpr call, Frame parent) {
            this.binding = binding; this.caller = caller; this.call = call; this.parent = parent;
            this.identity = AuditRunContext.digest(Arrays.asList(binding.getBindingId(), parent == null ? null : parent.identity));
        }
    }
}
