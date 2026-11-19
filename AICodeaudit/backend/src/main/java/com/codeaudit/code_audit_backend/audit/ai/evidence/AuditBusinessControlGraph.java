package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.*;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditBusinessControlGraph {
    private AuditBusinessControlGraph() { }

    static void assemble(BusinessRelationFacts facts, AuditBusinessRelationGraph.Result result, ProjectArchiveSession session,
            Map<String, Boolean> sources, Set<String> failures, long[] remaining, Map<String, SourceEvidenceBundle> methods) {
        boolean inputGraph = BusinessRelationFacts.INPUT_VERSION.equals(facts.getSchemaVersion());
        Map<String, ParsedMethod> parsed = new HashMap<String, ParsedMethod>();
        Map<String, IfStmt> conditions = new HashMap<String, IfStmt>();
        Map<String, String> methodKeys = new HashMap<String, String>();
        Set<String> duplicates = duplicates(facts.getPredicates(), false);
        int remainingRelationNodes = 4096;
        for (BusinessRelationFacts.Predicate predicate : facts.getPredicates()) {
            if (predicate == null || !text(predicate.getPredicateId()) || duplicates.contains(predicate.getPredicateId())
                    || !text(predicate.getMethodRef()) || !text(predicate.getMethodName()) || predicate.getMethodLine() == null
                    || !inputContract(predicate, inputGraph)
                    || !AuditBusinessRelationGraph.validSource(predicate.getSource(), session, sources, failures, remaining)
                    || !AuditBusinessRelationGraph.validSource(predicate.getStatementSource(), session, sources, failures, remaining)
                    || !sameFile(predicate.getSource(), predicate.getStatementSource())) {
                result.debts.add("BUSINESS_RESOURCE_PREDICATE_SOURCE_INVALID"); continue;
            }
            String key = AuditRunContext.digest(Arrays.asList(predicate.getSource().getFile(), predicate.getMethodName(), predicate.getMethodLine()));
            SourceEvidenceBundle located = methods.get(key);
            if (!parsed.containsKey(key)) parsed.put(key, parse(predicate, located, session, remaining, parsed.size(), result.debts));
            ParsedMethod method = parsed.get(key);
            IfStmt condition = null;
            if (method != null && predicate.getMethodRef().equals(methodRef(predicate, located))) {
                for (IfStmt candidate : method.conditions) {
                    if (!method.step()) break;
                    if (matches(method, candidate.getCondition(), predicate.getSource()) && matches(method, candidate, predicate.getStatementSource())
                            && candidate.getCondition().getClass().getSimpleName().equals(predicate.getOperator()) && immediate(candidate, method)) {
                        condition = candidate; break;
                    }
                }
            }
            if (method != null && method.exhausted) result.debts.add("BUSINESS_RESOURCE_CONTROL_RECHECK_LIMIT");
            if (condition == null) { result.debts.add("BUSINESS_RESOURCE_PREDICATE_AST_UNRESOLVED"); continue; }
            if (inputGraph) {
                boolean verified = "WORKER_REPORTED_LEXICAL".equals(predicate.getInputResolution());
                List<NameExpr> reads = method.lexical.reads(condition.getCondition());
                verified &= reads != null && reads.size() == predicate.getInputs().size();
                for (int index = 0; index < predicate.getInputs().size(); index++) {
                    BusinessRelationFacts.PredicateInput input = predicate.getInputs().get(index);
                    boolean sourceValid = AuditBusinessRelationGraph.validSource(input.getSource(), session, sources, failures, remaining)
                            && sameFile(input.getSource(), predicate.getSource());
                    if (!sourceValid || reads == null || index >= reads.size() || !matches(method, reads.get(index), input.getSource())
                            || !method.lexical.binds(reads.get(index), input.getValueId(), result.values)) verified = false;
                }
                predicate = new com.fasterxml.jackson.databind.ObjectMapper().convertValue(predicate, BusinessRelationFacts.Predicate.class);
                predicate.setInputResolution(verified ? "AST_RECHECKED_LEXICAL" : "UNRESOLVED");
                predicate.setInputReasonCode(verified ? null : "PREDICATE_INPUT_AST_UNRESOLVED");
                if (!verified) result.debts.add("BUSINESS_RESOURCE_PREDICATE_INPUT_AST_UNRESOLVED");
                final ParsedMethod checkedMethod = method;
                AuditJavaPredicateRelations.Relation relation = verified ? AuditJavaPredicateRelations.analyze(condition.getCondition(), predicate,
                        (node, anchor) -> matches(checkedMethod, node, anchor), checkedMethod::step) : null;
                if (relation == null) result.debts.add("BUSINESS_RESOURCE_PREDICATE_RELATION_UNRESOLVED");
                else if (relation.size() > remainingRelationNodes) result.debts.add("BUSINESS_RESOURCE_PREDICATE_RELATION_NODE_LIMIT");
                else {
                    remainingRelationNodes -= relation.size(); result.predicateRelations.put(predicate.getPredicateId(), relation);
                }
            }
            result.predicates.put(predicate.getPredicateId(), predicate); conditions.put(predicate.getPredicateId(), condition);
            methodKeys.put(predicate.getPredicateId(), key);
        }
        Map<String, BusinessRelationFacts.Operation> operations = new HashMap<String, BusinessRelationFacts.Operation>();
        for (Map.Entry<String, List<BusinessRelationFacts.Operation>> group : result.byMethod.entrySet()) {
            for (int index = 0; index < group.getValue().size(); index++) {
                BusinessRelationFacts.Operation operation = group.getValue().get(index);
                if (inputGraph) {
                    String key = group.getKey();
                    if (!parsed.containsKey(key)) {
                        BusinessRelationFacts.Predicate location = new BusinessRelationFacts.Predicate();
                        location.setSource(operation.getSource()); location.setMethodName(operation.getMethodName()); location.setMethodLine(operation.getMethodLine());
                        parsed.put(key, parse(location, methods.get(key), session, remaining, parsed.size(), result.debts));
                    }
                    ParsedMethod method = parsed.get(key); MethodCallExpr call = locate(method, operation);
                    boolean verified = "WORKER_REPORTED_LEXICAL".equals(operation.getArgumentBindingResolution()) && call != null
                            && call.getArguments().size() <= 1 && call.getArguments().size() == operation.getArgumentValueRefs().size();
                    if (verified) for (int argument = 0; argument < call.getArguments().size(); argument++)
                        if (!method.lexical.binds(call.getArgument(argument), operation.getArgumentValueRefs().get(argument), result.values)) verified = false;
                    operation = new com.fasterxml.jackson.databind.ObjectMapper().convertValue(operation, BusinessRelationFacts.Operation.class);
                    operation.setArgumentBindingResolution(verified ? "AST_RECHECKED_LEXICAL" : "UNRESOLVED");
                    group.getValue().set(index, operation);
                    if (!verified) result.debts.add("BUSINESS_RESOURCE_OPERATION_VALUE_BINDING_UNRESOLVED");
                }
                operations.put(operation.getOperationId(), operation);
            }
        }
        duplicates = duplicates(facts.getControlBindings(), true);
        Map<String, Integer> perOperation = new HashMap<String, Integer>();
        int remainingConstraintUnits = 4096;
        for (BusinessRelationFacts.ControlBinding binding : facts.getControlBindings()) {
            BusinessRelationFacts.Operation operation = binding == null ? null : operations.get(binding.getOperationId());
            BusinessRelationFacts.Predicate predicate = binding == null ? null : result.predicates.get(binding.getPredicateId());
            String key = binding == null ? null : methodKeys.get(binding.getPredicateId());
            if (binding == null || !text(binding.getBindingId()) || duplicates.contains(binding.getBindingId()) || operation == null || predicate == null
                    || !Arrays.asList("BRANCH_CONTAINMENT", "GUARD_FALLTHROUGH").contains(binding.getKind())
                    || !Arrays.asList("TRUE", "FALSE").contains(binding.getRequiredOutcome())
                    || !"WORKER_REPORTED_STRUCTURAL".equals(binding.getResolution())
                    || !Objects.equals(operation.getMethodName(), predicate.getMethodName()) || !Objects.equals(operation.getMethodLine(), predicate.getMethodLine())
                    || !sameFile(operation.getSource(), predicate.getSource())
                    || !AuditBusinessRelationGraph.validSource(binding.getSource(), session, sources, failures, remaining)
                    || !Objects.equals(operation.getSource(), binding.getSource())
                    || perOperation.merge(operation.getOperationId(), 1, Integer::sum) > 16
                    || !recheck(parsed.get(key), conditions.get(binding.getPredicateId()), operation, binding)) {
                result.debts.add("BUSINESS_RESOURCE_CONTROL_AST_UNRESOLVED"); continue;
            }
            BusinessRelationFacts.ControlBinding verified = new com.fasterxml.jackson.databind.ObjectMapper().convertValue(binding, BusinessRelationFacts.ControlBinding.class);
            verified.setResolution("AST_RECHECKED_STRUCTURAL");
            result.controls.computeIfAbsent(operation.getOperationId(), ignored -> new ArrayList<BusinessRelationFacts.ControlBinding>()).add(verified);
            AuditJavaPredicateRelations.Relation relation = result.predicateRelations.get(predicate.getPredicateId());
            ParsedMethod method = parsed.get(key);
            Map<String, Object> constraint = relation == null ? null : AuditJavaOperationConstraints.analyze(operation, verified,
                    relation.observation(verified), result.values, method.method, (node, anchor) -> matches(method, node, anchor), method::step);
            if (constraint == null) result.debts.add("BUSINESS_RESOURCE_OPERATION_CONSTRAINTS_UNRESOLVED");
            else if (((Number) constraint.get("workUnits")).intValue() > remainingConstraintUnits)
                result.debts.add("BUSINESS_RESOURCE_OPERATION_CONSTRAINTS_LIMIT");
            else {
                remainingConstraintUnits -= ((Number) constraint.get("workUnits")).intValue();
                result.operationConstraints.put(verified.getBindingId(), constraint);
            }
        }
        for (ParsedMethod method : parsed.values()) if (method != null && method.exhausted)
            result.debts.add("BUSINESS_RESOURCE_CONTROL_RECHECK_LIMIT");
        for (ParsedMethod method : parsed.values()) if (method != null && method.lexical.isLimited())
            result.debts.add("BUSINESS_RESOURCE_LEXICAL_BINDING_TRAVERSAL_LIMIT");
        result.debts.add(inputGraph ? "BUSINESS_RESOURCE_PREDICATE_VALUE_SEMANTICS_POLICY_AND_EXECUTION_UNRESOLVED"
                : "BUSINESS_RESOURCE_PREDICATE_INPUT_POLICY_AND_EXECUTION_UNRESOLVED");
        if (inputGraph) result.debts.add("BUSINESS_RESOURCE_LEXICAL_BINDINGS_NOT_POLICY_KEY_OR_RUNTIME_VALUE_EQUALITY_PROOF");
    }

    static Map<String, Object> recheckOperationConstraint(BusinessRelationFacts.Predicate predicate,
            BusinessRelationFacts.ControlBinding binding, BusinessRelationFacts.Operation operation,
            Map<String, BusinessRelationFacts.Value> values, ProjectArchiveSession session, long[] remaining) {
        if (predicate == null || binding == null || operation == null || predicate.getSource() == null || predicate.getStatementSource() == null
                || operation.getSource() == null || operation.getArgumentValueRefs() == null || predicate.getInputs() == null
                || values == null || session == null || remaining == null || remaining.length != 1 || remaining[0] < 0
                || predicate.getMethodRef() == null || predicate.getMethodName() == null || predicate.getMethodLine() == null
                || operation.getArgumentValueRefs().size() > 1 || operation.getArgumentValueRefs().contains(null)
                || !"AST_RECHECKED_LEXICAL".equals(predicate.getInputResolution()) || predicate.getInputs().size() > 16
                || !"AST_RECHECKED_LEXICAL".equals(operation.getArgumentBindingResolution())
                || !"AST_RECHECKED_STRUCTURAL".equals(binding.getResolution())
                || !Arrays.asList("BRANCH_CONTAINMENT", "GUARD_FALLTHROUGH").contains(binding.getKind())
                || !Arrays.asList("TRUE", "FALSE").contains(binding.getRequiredOutcome())
                || !Objects.equals(binding.getOperationId(), operation.getOperationId()) || !Objects.equals(binding.getPredicateId(), predicate.getPredicateId())
                || !Objects.equals(binding.getSource(), operation.getSource())
                || !Objects.equals(predicate.getMethodName(), operation.getMethodName()) || !Objects.equals(predicate.getMethodLine(), operation.getMethodLine())
                || !sameFile(predicate.getSource(), operation.getSource()) || !sameFile(predicate.getSource(), predicate.getStatementSource())) return null;
        Map<String, Boolean> sources = new HashMap<String, Boolean>(); Set<String> failures = new HashSet<String>();
        if (!AuditBusinessRelationGraph.validSource(predicate.getSource(), session, sources, failures, remaining)
                || !AuditBusinessRelationGraph.validSource(predicate.getStatementSource(), session, sources, failures, remaining)
                || !AuditBusinessRelationGraph.validSource(operation.getSource(), session, sources, failures, remaining)) return null;
        long size = session.sourceEntrySize(predicate.getSource().getFile());
        if (size < 0 || size > 16L * 1024 * 1024 || size > remaining[0]) return null;
        remaining[0] -= size;
        SourceEvidenceBundle located = session.readEntryMethod(predicate.getSource().getFile(), predicate.getMethodName(), predicate.getMethodLine(), 1);
        ParsedMethod method = parse(predicate, located, session, remaining, 0, new HashSet<String>());
        if (method == null || !predicate.getMethodRef().equals(methodRef(predicate, located))) return null;
        IfStmt condition = null;
        for (IfStmt candidate : method.conditions) {
            if (!method.step()) return null;
            if (matches(method, candidate.getCondition(), predicate.getSource()) && matches(method, candidate, predicate.getStatementSource())
                    && immediate(candidate, method)) { condition = candidate; break; }
        }
        MethodCallExpr call = locate(method, operation);
        if (condition == null || call == null || call.getArguments().size() > 1 || call.getArguments().size() != operation.getArgumentValueRefs().size()
                || !recheck(method, condition, operation, binding)) return null;
        Deque<String> pending = new ArrayDeque<String>(operation.getArgumentValueRefs());
        for (BusinessRelationFacts.PredicateInput input : predicate.getInputs()) {
            if (input == null || input.getValueId() == null || !sameFile(input.getSource(), predicate.getSource())
                    || !AuditBusinessRelationGraph.validSource(input.getSource(), session, sources, failures, remaining)) return null;
            pending.add(input.getValueId());
        }
        Set<String> visited = new HashSet<String>();
        while (!pending.isEmpty()) {
            String identity = pending.removeFirst(); if (!visited.add(identity)) continue;
            BusinessRelationFacts.Value value = values.get(identity);
            if (!method.step() || visited.size() > 128 || value == null || value.getInputs() == null || value.getInputs().size() > 1
                    || value.getInputs().contains(null) || !identity.equals(value.getValueId())
                    || !Objects.equals(value.getMethodRef(), predicate.getMethodRef()) || !sameFile(value.getSource(), predicate.getSource())
                    || !AuditBusinessRelationGraph.validSource(value.getSource(), session, sources, failures, remaining)) return null;
            pending.addAll(value.getInputs());
        }
        List<NameExpr> reads = method.lexical.reads(condition.getCondition());
        if (reads == null || reads.size() != predicate.getInputs().size()) return null;
        for (int index = 0; index < reads.size(); index++) {
            BusinessRelationFacts.PredicateInput input = predicate.getInputs().get(index);
            if (!matches(method, reads.get(index), input.getSource()) || !method.lexical.binds(reads.get(index), input.getValueId(), values)) return null;
        }
        for (int index = 0; index < call.getArguments().size(); index++)
            if (!method.lexical.binds(call.getArgument(index), operation.getArgumentValueRefs().get(index), values)) return null;
        AuditJavaPredicateRelations.Relation relation = AuditJavaPredicateRelations.analyze(condition.getCondition(), predicate,
                (node, anchor) -> matches(method, node, anchor), method::step);
        return relation == null ? null : AuditJavaOperationConstraints.analyze(operation, binding, relation.observation(binding), values,
                method.method, (node, anchor) -> matches(method, node, anchor), method::step);
    }

    private static boolean inputContract(BusinessRelationFacts.Predicate predicate, boolean inputGraph) {
        if (!inputGraph) return "UNRESOLVED".equals(predicate.getInputResolution()) && predicate.getInputs() == null && predicate.getInputReasonCode() == null;
        return Arrays.asList("WORKER_REPORTED_LEXICAL", "UNRESOLVED").contains(predicate.getInputResolution())
                && predicate.getInputs() != null && predicate.getInputs().size() <= 16
                && predicate.getInputs().stream().allMatch(input -> input != null && text(input.getValueId()) && input.getSource() != null)
                && ("UNRESOLVED".equals(predicate.getInputResolution()) ? text(predicate.getInputReasonCode()) : predicate.getInputReasonCode() == null);
    }

    private static ParsedMethod parse(BusinessRelationFacts.Predicate predicate, SourceEvidenceBundle located,
            ProjectArchiveSession session, long[] remaining, int count, Set<String> debts) {
        if (count >= 256) { debts.add("BUSINESS_RESOURCE_CONTROL_METHOD_LIMIT"); return null; }
        if (located == null || located.getResolvedMethodRange() == null || !"METHOD_COMPLETE".equals(located.getExtent())) return null;
        long size = session.sourceEntrySize(predicate.getSource().getFile());
        if (size < 0 || size > 16L * 1024 * 1024 || size > remaining[0]) {
            debts.add("BUSINESS_RESOURCE_CONTROL_SOURCE_READ_LIMIT"); return null;
        }
        remaining[0] -= size;
        SourceEvidenceBundle source = session.readEntryMethod(predicate.getSource().getFile(), predicate.getMethodName(), predicate.getMethodLine(), 24000);
        if (!"FOUND".equals(source.getResolution()) || source.isTruncated() || !Objects.equals(source.getSourceSha256(), predicate.getSource().getSourceSha256())
                || !Objects.equals(located.getResolvedMethodRange(), source.getDeliveredRange())) {
            debts.add("BUSINESS_RESOURCE_CONTROL_METHOD_INCOMPLETE"); return null;
        }
        ParseResult<MethodDeclaration> parsed = new JavaParser(new ParserConfiguration()
                .setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17).setTabSize(1)).parseMethodDeclaration(source.getContent());
        if (!parsed.isSuccessful() || !parsed.getResult().isPresent()) return null;
        ParsedMethod method = new ParsedMethod(parsed.getResult().get(), source.getResolvedMethodRange());
        method.lexical = new AuditJavaLexicalBindings(method.method, method::step, (node, anchor) -> matches(method, node, anchor));
        Deque<Node> pending = new ArrayDeque<Node>(); pending.push(method.method); int work = 0;
        while (!pending.isEmpty()) {
            Node node = pending.pop(); if (++work > 20000) { debts.add("BUSINESS_RESOURCE_CONTROL_AST_PARSE_LIMIT"); return null; }
            if (node != method.method && (node instanceof TypeDeclaration || node instanceof MethodDeclaration || node instanceof LambdaExpr
                    || node instanceof ObjectCreationExpr && ((ObjectCreationExpr) node).getAnonymousClassBody().isPresent())) continue;
            if (node instanceof IfStmt) {
                if (method.conditions.size() >= 128) { debts.add("BUSINESS_RESOURCE_CONTROL_AST_PARSE_LIMIT"); return null; }
                method.conditions.add((IfStmt) node);
            }
            if (node instanceof MethodCallExpr) method.calls.add((MethodCallExpr) node);
            pending.addAll(node.getChildNodes());
        }
        return method;
    }

    private static boolean recheck(ParsedMethod method, IfStmt predicate, BusinessRelationFacts.Operation operation, BusinessRelationFacts.ControlBinding binding) {
        if (method == null || predicate == null) return false;
        MethodCallExpr call = locate(method, operation);
        if (call == null) return false;
        if ("BRANCH_CONTAINMENT".equals(binding.getKind())) {
            Statement branch = "TRUE".equals(binding.getRequiredOutcome()) ? predicate.getThenStmt() : predicate.getElseStmt().orElse(null);
            return branch != null && descendant(call, branch, method);
        }
        if (!"FALSE".equals(binding.getRequiredOutcome()) || predicate.getElseStmt().isPresent() || !exits(predicate.getThenStmt(), method)
                || !predicate.getParentNode().isPresent() || !(predicate.getParentNode().get() instanceof BlockStmt)) return false;
        BlockStmt block = (BlockStmt) predicate.getParentNode().get();
        Node current = call;
        for (int depth = 0; depth < 64 && current != method.method && current.getParentNode().isPresent(); depth++) {
            if (!method.step()) return false;
            Node parent = current.getParentNode().get();
            if (parent == block && current instanceof Statement) {
                boolean foundGuard = false;
                for (Statement statement : block.getStatements()) {
                    if (!method.step()) return false;
                    if (statement == current) return foundGuard;
                    if (statement == predicate) foundGuard = true;
                }
                return false;
            }
            current = parent;
        }
        return false;
    }

    private static MethodCallExpr locate(ParsedMethod method, BusinessRelationFacts.Operation operation) {
        if (method == null) return null;
        for (MethodCallExpr candidate : method.calls) {
            if (!method.step()) return null;
            if (matches(method, candidate, operation.getSource()) && immediate(candidate, method)) return candidate;
        }
        return null;
    }

    private static boolean descendant(Node node, Node branch, ParsedMethod method) {
        for (int depth = 0; depth < 64 && node != method.method; depth++) {
            if (!method.step()) return false;
            if (node == branch) return true;
            if (!node.getParentNode().isPresent()) break;
            node = node.getParentNode().get();
        }
        return false;
    }
    private static boolean immediate(Node node, ParsedMethod method) {
        for (int depth = 0; depth < 64; depth++) {
            if (!method.step()) return false;
            if (node == method.method) return true;
            if (node instanceof LambdaExpr || node instanceof TypeDeclaration || node instanceof MethodDeclaration
                    || node instanceof ObjectCreationExpr && ((ObjectCreationExpr) node).getAnonymousClassBody().isPresent()) return false;
            if (!node.getParentNode().isPresent()) return false; node = node.getParentNode().get();
        }
        return false;
    }
    private static boolean exits(Statement statement, ParsedMethod method) {
        for (int depth = 0; depth < 64; depth++) {
            if (!method.step()) return false;
            if (statement instanceof ReturnStmt || statement instanceof ThrowStmt) return true;
            if (!(statement instanceof BlockStmt) || ((BlockStmt) statement).getStatements().size() != 1) return false;
            statement = ((BlockStmt) statement).getStatement(0);
        }
        return false;
    }
    private static boolean matches(ParsedMethod method, Node node, BusinessRelationFacts.Source source) {
        if (!node.getRange().isPresent() || source == null || !node.getClass().getSimpleName().equals(source.getNodeKind())) return false;
        com.github.javaparser.Range range = node.getRange().get();
        SourceEvidenceBundle.Range actual = new SourceEvidenceBundle.Range(method.start.getStartLine() + range.begin.line - 1,
                range.begin.column + (range.begin.line == 1 ? method.start.getStartColumn() - 1 : 0),
                method.start.getStartLine() + range.end.line - 1,
                range.end.column + 1 + (range.end.line == 1 ? method.start.getStartColumn() - 1 : 0));
        return actual.equals(AuditBusinessRelationGraph.range(source));
    }
    private static String methodRef(BusinessRelationFacts.Predicate predicate, SourceEvidenceBundle method) {
        return "method:" + SourceEvidenceBundle.sha256((method.getSourceSha256() + "\0" + predicate.getSource().getFile() + "\0"
                + predicate.getMethodName() + "\0" + method.getResolvedMethodRange().getStartLine() + "\0"
                + method.getResolvedMethodRange().getStartColumn()).getBytes(StandardCharsets.UTF_8));
    }
    private static boolean sameFile(BusinessRelationFacts.Source first, BusinessRelationFacts.Source second) {
        return first != null && second != null && Objects.equals(first.getFile(), second.getFile()) && Objects.equals(first.getSourceSha256(), second.getSourceSha256());
    }
    private static boolean text(String value) { return value != null && !value.trim().isEmpty() && value.length() <= 256; }
    private static Set<String> duplicates(List<?> rows, boolean bindings) {
        Set<String> seen = new HashSet<String>(); Set<String> duplicates = new HashSet<String>();
        for (Object row : rows) if (row != null) {
            String identity = bindings ? ((BusinessRelationFacts.ControlBinding) row).getBindingId() : ((BusinessRelationFacts.Predicate) row).getPredicateId();
            if (!seen.add(identity)) duplicates.add(identity);
        }
        return duplicates;
    }
    private static final class ParsedMethod {
        final MethodDeclaration method; final SourceEvidenceBundle.Range start;
        final List<IfStmt> conditions = new ArrayList<IfStmt>(); final List<MethodCallExpr> calls = new ArrayList<MethodCallExpr>();
        AuditJavaLexicalBindings lexical;
        int remainingWork = 20000;
        boolean exhausted;
        ParsedMethod(MethodDeclaration method, SourceEvidenceBundle.Range start) { this.method = method; this.start = start; }
        boolean step() {
            if (remainingWork > 0) { remainingWork--; return true; }
            exhausted = true; return false;
        }
    }
}
