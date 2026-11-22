package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditJavaAuthorizationSemantics {
    private final Map<String, Object> packet;
    private final Map<?, ?> rule;
    private final Map<?, ?> subject;
    private final Map<?, ?> object;
    private final Map<?, ?> operationRule;
    private final String source;
    private final CompilationUnit unit;
    private final MethodDeclaration method;
    private final Node operation;
    private final List<State> reached = new ArrayList<State>();
    private final List<Map<String, Object>> sources = new ArrayList<Map<String, Object>>();
    private final Set<String> parameters = new HashSet<String>();
    private int steps;
    private boolean hasCandidate;

    static Map<String, Object> verify(Map<String, Object> packet) {
        try { return new AuditJavaAuthorizationSemantics(packet).analyze(); }
        catch (Unsupported | IllegalArgumentException invalid) {
            return map("version", AuditAuthorizationSemanticVerifier.VERSION, "status", "UNRESOLVED",
                    "reasonCode", invalid.getMessage(), "relations", Collections.emptyList());
        }
    }

    private AuditJavaAuthorizationSemantics(Map<String, Object> packet) {
        this.packet = packet;
        rule = (Map<?, ?>) packet.get("rule");
        subject = (Map<?, ?>) rule.get("subject");
        object = (Map<?, ?>) rule.get("object");
        operationRule = (Map<?, ?>) rule.get("operation");
        source = (String) packet.get("source");
        com.github.javaparser.ParseResult<CompilationUnit> parsed = new JavaParser(new ParserConfiguration().setTabSize(1)).parse(source);
        require(parsed.isSuccessful() && parsed.getResult().isPresent(), "JAVA_SOURCE_PARSE_FAILED");
        unit = parsed.getResult().get();
        require(unit.findAll(Node.class).size() <= 12000, "JAVA_AST_NODE_BUDGET");
        require("OWNER_TENANT_ALLOW_CONJUNCTION".equals(rule.get("policyContract")), "JAVA_COMPLETE_POLICY_CONTRACT_REQUIRED");
        require("SPRING_AUTHENTICATED_PRINCIPAL".equals(subject.get("contract")), "JAVA_EXPLICIT_FRAMEWORK_TRUST_CONTRACT_REQUIRED");
        require("APPROVED_EXTERNAL_IDENTITY_CONTRACT".equals(subject.get("trustOrigin"))
                && "EXTERNALLY_ATTESTED".equals(subject.get("credentialValidation")), "JAVA_EXTERNAL_CREDENTIAL_TRUST_PREMISE_REQUIRED");
        require(Objects.equals(rule.get("entryKey"), packet.get("entryKey"))
                && Objects.equals(rule.get("artifactSha256"), packet.get("artifactSha256")), "JAVA_EXTERNAL_TRUST_ENTRY_OR_APPLICATION_MISMATCH");
        require(Objects.equals(subject.get("providerSha256"), SourceEvidenceBundle.sha256(
                ((String) packet.get("providerSource")).getBytes(StandardCharsets.UTF_8))), "JAVA_EXTERNAL_TRUST_PROVIDER_SHA_MISMATCH");
        require("IMMUTABLE_PRIMITIVE_RECORD_FIELDS".equals(object.get("fieldContract")), "JAVA_PRIMITIVE_IMMUTABLE_RECORD_CONTRACT_REQUIRED");
        require("SINGLE_OBJECT_OPERATION".equals(operationRule.get("contract"))
                && Objects.equals(packet.get("action"), operationRule.get("action"))
                && !"UNKNOWN".equals(packet.get("action")), "JAVA_OPERATION_ACTION_CONTRACT_UNRESOLVED");
        require(Arrays.asList("CALL", "RETURN").contains(operationRule.get("kind")), "JAVA_OPERATION_FORM_UNSUPPORTED");
        int line = ((Number) packet.get("operationLine")).intValue();
        List<MethodDeclaration> methods = unit.findAll(MethodDeclaration.class, candidate ->
                candidate.getNameAsString().equals(packet.get("function")) && candidate.getRange().isPresent()
                        && candidate.getRange().get().begin.line <= line && candidate.getRange().get().end.line >= line);
        require(methods.size() == 1 && methods.get(0).getBody().isPresent(), "JAVA_UNIQUE_METHOD_BODY_REQUIRED");
        method = methods.get(0);
        require(method.findAll(LambdaExpr.class).isEmpty() && method.findAll(ObjectCreationExpr.class,
                creation -> creation.getAnonymousClassBody().isPresent()).isEmpty(), "JAVA_NESTED_EXECUTION_UNSUPPORTED");
        for (Parameter parameter : method.getParameters()) {
            require(!parameter.isVarArgs(), "JAVA_VARARGS_UNSUPPORTED");
            parameters.add(parameter.getNameAsString());
        }
        Parameter principal = method.getParameterByName(String.valueOf(subject.get("parameter")))
                .orElseThrow(() -> new Unsupported("JAVA_SUBJECT_PARAMETER_UNAVAILABLE"));
        boolean trustedAnnotation = principal.getAnnotations().stream().anyMatch(annotation -> {
            String name = annotation.getNameAsString();
            return annotation.getChildNodes().size() == 1 && ("org.springframework.security.core.annotation.AuthenticationPrincipal".equals(name)
                    || "AuthenticationPrincipal".equals(name) && unit.getImports().stream().anyMatch(imported ->
                        !imported.isAsterisk() && !imported.isStatic()
                        && "org.springframework.security.core.annotation.AuthenticationPrincipal".equals(imported.getNameAsString())));
        });
        require(trustedAnnotation, "JAVA_SUBJECT_NOT_BOUND_TO_EXPLICIT_SPRING_PRINCIPAL_ANNOTATION");
        require(unit.findAll(com.github.javaparser.ast.body.TypeDeclaration.class).stream().noneMatch(declaration ->
                "AuthenticationPrincipal".equals(declaration.getNameAsString())), "JAVA_FRAMEWORK_ANNOTATION_SHADOWED");
        operation = selectOperation();
        sources.add(evidence(method, "handler"));
        sources.add(evidence(principal, "subject-source"));
        sources.add(evidence(operation, "operation"));
        String provider = (String) packet.get("providerSource");
        sources.add(map("file", subject.get("providerFile"), "sourceSha256", subject.get("providerSha256"),
                "byteStart", 0, "byteEndExclusive", provider.getBytes(StandardCharsets.UTF_8).length,
                "startLine", 1, "endLine", provider.split("\\n", -1).length,
                "role", "externally-attested-provider-not-credential-implementation-proof"));
    }

    private Node selectOperation() {
        List<Node> matches = new ArrayList<Node>();
        if ("CALL".equals(operationRule.get("kind"))) {
            for (MethodCallExpr call : method.findAll(MethodCallExpr.class)) {
                String callee = call.getScope().map(scope -> scope.toString() + ".").orElse("") + call.getNameAsString();
                if (callee.equals(operationRule.get("callee")) && matchesRange(call)) matches.add(call);
            }
        } else {
            for (ReturnStmt returned : method.findAll(ReturnStmt.class)) if (matchesRange(returned)) matches.add(returned);
        }
        require(matches.size() == 1, "JAVA_EXACT_UNIQUE_OPERATION_SOURCE_RANGE_REQUIRED");
        return matches.get(0);
    }

    private boolean matchesRange(Node node) {
        Object raw = packet.get("operationRange");
        if (!(raw instanceof Map)) return false;
        Map<?, ?> range = (Map<?, ?>) raw;
        Map<String, Object> actual = evidence(node, "operation");
        return range.get("byteStart") instanceof Number && range.get("byteEndExclusive") instanceof Number
                && ((Number) range.get("byteStart")).intValue() == ((Number) actual.get("byteStart")).intValue()
                && ((Number) range.get("byteEndExclusive")).intValue() == ((Number) actual.get("byteEndExclusive")).intValue();
    }

    private Map<String, Object> evidence(Node node, String role) {
        com.github.javaparser.Range range = node.getRange().orElseThrow(() -> new Unsupported("JAVA_NODE_RANGE_UNAVAILABLE"));
        return map("file", packet.get("file"), "sourceSha256", packet.get("sourceSha256"), "role", role,
                "startLine", range.begin.line, "endLine", range.end.line,
                "byteStart", byteOffset(range.begin.line, range.begin.column - 1),
                "byteEndExclusive", byteOffset(range.end.line, range.end.column));
    }

    private int byteOffset(int line, int column) {
        int offset = 0;
        for (int index = 1; index < line; index++) {
            offset = source.indexOf('\n', offset);
            require(offset >= 0, "JAVA_SOURCE_LINE_RANGE_INVALID");
            offset++;
        }
        require(offset + column <= source.length(), "JAVA_SOURCE_COLUMN_RANGE_INVALID");
        return source.substring(0, offset + column).getBytes(StandardCharsets.UTF_8).length;
    }

    private List<State> block(List<Statement> statements, List<State> states) {
        for (Statement statement : statements) {
            List<State> next = new ArrayList<State>();
            for (State state : states) {
                if (!state.live) { next.add(state); continue; }
                try { next.addAll(statement(statement, state)); }
                catch (Unsupported unsupported) {
                    State child = state.copy(); child.unknown.add(unsupported.getMessage()); next.add(child);
                    if (statement == operation || statement.findAll(Node.class).contains(operation)) reached.add(child.copy());
                }
            }
            states = next;
            require(states.size() <= 64 && reached.size() <= 64 && ++steps <= 2000, "JAVA_FINITE_PATH_BUDGET_EXHAUSTED");
        }
        return states;
    }

    private List<State> statement(Statement statement, State state) {
        if (statement == operation || statement instanceof ExpressionStmt && ((ExpressionStmt) statement).getExpression() == operation
                || statement instanceof ReturnStmt && ((ReturnStmt) statement).getExpression().orElse(null) == operation) {
            State child = state.copy();
            if (operation instanceof MethodCallExpr) {
                MethodCallExpr call = (MethodCallExpr) operation;
                require(call.getScope().isPresent() && call.getScope().get().isNameExpr(), "JAVA_OPERATION_RECEIVER_DOMAIN_UNRESOLVED");
                String receiver = call.getScope().get().asNameExpr().getNameAsString();
                require(("parameter:" + receiver).equals(child.env.get(receiver)), "JAVA_OPERATION_RECEIVER_REPLACED_OR_UNBOUND");
                Object rawIndex = operationRule.get("targetArgument");
                require(rawIndex instanceof Integer, "JAVA_OPERATION_TARGET_ARGUMENT_UNRESOLVED");
                int index = (Integer) rawIndex;
                require(index >= 0 && index < call.getArguments().size(), "JAVA_OPERATION_TARGET_ARGUMENT_UNRESOLVED");
                for (Expression argument : call.getArguments()) value(argument, child);
                child.target = value(call.getArgument(index), child);
            } else {
                child.target = value(((ReturnStmt) operation).getExpression()
                        .orElseThrow(() -> new Unsupported("JAVA_RETURN_TARGET_UNAVAILABLE")), child);
            }
            require(!child.target.startsWith("literal:"), "JAVA_OPERATION_TARGET_NOT_A_RECORD");
            reached.add(child.copy()); child.live = false;
            return Collections.singletonList(child);
        }
        if (statement.isBlockStmt()) return block(statement.asBlockStmt().getStatements(), Collections.singletonList(state));
        if (statement.isIfStmt()) {
            IfStmt branch = statement.asIfStmt();
            List<State> result = new ArrayList<State>();
            result.addAll(block(Collections.singletonList(branch.getThenStmt()), condition(branch.getCondition(), state, true)));
            List<State> negative = condition(branch.getCondition(), state, false);
            result.addAll(branch.getElseStmt().isPresent() ? block(Collections.singletonList(branch.getElseStmt().get()), negative) : negative);
            return result;
        }
        if (statement.isThrowStmt()) {
            Expression thrown = statement.asThrowStmt().getExpression();
            require(thrown.isObjectCreationExpr(), "JAVA_THROW_CONSTRUCTION_UNRESOLVED");
            ObjectCreationExpr creation = thrown.asObjectCreationExpr();
            String type = creation.getType().asString();
            require(("SecurityException".equals(type) || "java.lang.SecurityException".equals(type))
                    && creation.getArguments().isEmpty() && !creation.getAnonymousClassBody().isPresent(), "JAVA_THROW_CONSTRUCTION_UNRESOLVED");
            require(unit.getImports().stream().noneMatch(imported -> imported.isAsterisk()
                    || imported.getNameAsString().endsWith(".SecurityException") && !"java.lang.SecurityException".equals(imported.getNameAsString()))
                    && unit.findAll(com.github.javaparser.ast.body.TypeDeclaration.class).stream().noneMatch(declaration ->
                        "SecurityException".equals(declaration.getNameAsString())), "JAVA_EXCEPTION_TYPE_SHADOWED");
            State child = state.copy(); child.live = false; return Collections.singletonList(child);
        }
        if (statement.isReturnStmt()) {
            if (statement.asReturnStmt().getExpression().isPresent()) value(statement.asReturnStmt().getExpression().get(), state);
            State child = state.copy(); child.live = false; return Collections.singletonList(child);
        }
        if (statement.isExpressionStmt()) {
            Expression expression = statement.asExpressionStmt().getExpression();
            State child = state.copy();
            if (expression.isVariableDeclarationExpr()) {
                require(expression.asVariableDeclarationExpr().getVariables().size() == 1, "JAVA_MULTI_DECLARATION_UNRESOLVED");
                VariableDeclarator variable = expression.asVariableDeclarationExpr().getVariable(0);
                child.env.put(variable.getNameAsString(), value(variable.getInitializer()
                        .orElseThrow(() -> new Unsupported("JAVA_UNINITIALIZED_ALIAS")), child));
            } else if (expression.isAssignExpr()) {
                AssignExpr assignment = expression.asAssignExpr();
                require(assignment.getOperator() == AssignExpr.Operator.ASSIGN && assignment.getTarget().isNameExpr(), "JAVA_FIELD_MUTATION_UNRESOLVED");
                child.env.put(assignment.getTarget().asNameExpr().getNameAsString(), value(assignment.getValue(), child));
            } else {
                throw new Unsupported("JAVA_CALL_RESULT_OR_SIDE_EFFECT_UNRESOLVED");
            }
            return Collections.singletonList(child);
        }
        if (statement.isEmptyStmt()) return Collections.singletonList(state.copy());
        throw new Unsupported("JAVA_STATEMENT_OUTSIDE_FINITE_SUPPORT_DOMAIN:" + statement.getClass().getSimpleName());
    }

    private String value(Expression expression, State state) {
        if (expression.isEnclosedExpr()) return value(expression.asEnclosedExpr().getInner(), state);
        if (expression.isNameExpr()) {
            String name = expression.asNameExpr().getNameAsString();
            require(state.env.containsKey(name), "JAVA_VALUE_NOT_A_PARAMETER_OR_FINITE_ALIAS:" + name);
            return state.env.get(name);
        }
        if (expression.isFieldAccessExpr()) {
            FieldAccessExpr field = expression.asFieldAccessExpr();
            String base = value(field.getScope(), state);
            require(!base.startsWith("literal:"), "JAVA_LITERAL_OR_NULL_FIELD_ACCESS_MAY_ABORT_PATH");
            return field(base, field.getNameAsString());
        }
        if (expression.isIntegerLiteralExpr()) return "literal:number:" + expression.asIntegerLiteralExpr().asNumber().longValue();
        if (expression.isLongLiteralExpr()) return "literal:number:" + expression.asLongLiteralExpr().asNumber().longValue();
        if (expression.isBooleanLiteralExpr()) return "literal:boolean:" + expression.asBooleanLiteralExpr().getValue();
        if (expression.isNullLiteralExpr()) return "literal:null";
        throw new Unsupported("JAVA_VALUE_EXPRESSION_UNSUPPORTED:" + expression.getClass().getSimpleName());
    }

    private List<State> condition(Expression expression, State state, boolean outcome) {
        if (expression.isEnclosedExpr()) return condition(expression.asEnclosedExpr().getInner(), state, outcome);
        if (expression.isBooleanLiteralExpr()) return expression.asBooleanLiteralExpr().getValue() == outcome
                ? Collections.singletonList(state.copy()) : Collections.emptyList();
        if (expression.isUnaryExpr() && expression.asUnaryExpr().getOperator() == UnaryExpr.Operator.LOGICAL_COMPLEMENT) {
            return condition(expression.asUnaryExpr().getExpression(), state, !outcome);
        }
        require(expression.isBinaryExpr(), "JAVA_PREDICATE_NOT_IN_FINITE_EQUALITY_DOMAIN");
        BinaryExpr binary = expression.asBinaryExpr();
        if (binary.getOperator() == BinaryExpr.Operator.AND || binary.getOperator() == BinaryExpr.Operator.OR) {
            boolean conjunction = binary.getOperator() == BinaryExpr.Operator.AND;
            List<State> result = new ArrayList<State>();
            if (outcome == conjunction) {
                for (State child : condition(binary.getLeft(), state, outcome)) result.addAll(condition(binary.getRight(), child, outcome));
            } else {
                result.addAll(condition(binary.getLeft(), state, outcome));
                for (State child : condition(binary.getLeft(), state, !outcome)) result.addAll(condition(binary.getRight(), child, outcome));
            }
            require(result.size() <= 64, "JAVA_FINITE_PATH_BUDGET_EXHAUSTED");
            return result;
        }
        require(binary.getOperator() == BinaryExpr.Operator.EQUALS || binary.getOperator() == BinaryExpr.Operator.NOT_EQUALS,
                "JAVA_PREDICATE_OPERATOR_UNSUPPORTED");
        String leftType = expressionType(binary.getLeft());
        String rightType = expressionType(binary.getRight());
        require(Arrays.asList("byte", "short", "int", "long", "char").contains(leftType)
                && leftType.equals(rightType), "JAVA_EQUALITY_REQUIRES_SOURCE_VERIFIED_SAME_INTEGER_TYPE");
        State child = state.copy();
        child.constraints.add(new Equality(value(binary.getLeft(), child), value(binary.getRight(), child),
                outcome == (binary.getOperator() == BinaryExpr.Operator.EQUALS)));
        hasCandidate = true;
        Map<String, Object> source = evidence(expression, "path-condition");
        if (!sources.contains(source)) sources.add(source);
        return consistent(child.constraints) ? Collections.singletonList(child) : Collections.emptyList();
    }

    private String expressionType(Expression expression) {
        if (expression.isEnclosedExpr()) return expressionType(expression.asEnclosedExpr().getInner());
        if (expression.isIntegerLiteralExpr()) return "int";
        if (expression.isLongLiteralExpr()) return "long";
        if (expression.isNameExpr()) {
            String name = expression.asNameExpr().getNameAsString();
            Optional<Parameter> parameter = method.getParameterByName(name);
            if (parameter.isPresent()) return parameter.get().getType().asString();
            List<VariableDeclarator> declarations = method.findAll(VariableDeclarator.class,
                    variable -> name.equals(variable.getNameAsString()));
            require(declarations.size() == 1, "JAVA_LOCAL_VALUE_TYPE_UNRESOLVED");
            return declarations.get(0).getType().asString();
        }
        if (expression.isFieldAccessExpr()) {
            FieldAccessExpr field = expression.asFieldAccessExpr();
            String ownerType = expressionType(field.getScope());
            List<com.github.javaparser.ast.body.TypeDeclaration> declarations = unit.findAll(
                    com.github.javaparser.ast.body.TypeDeclaration.class,
                    declaration -> ownerType.equals(declaration.getNameAsString()));
            require(declarations.size() == 1, "JAVA_RECORD_FIELD_TYPE_SOURCE_UNAVAILABLE");
            List<VariableDeclarator> fields = new ArrayList<VariableDeclarator>();
            com.github.javaparser.ast.body.TypeDeclaration<?> owner = declarations.get(0);
            for (com.github.javaparser.ast.body.FieldDeclaration declaration : owner.getFields()) {
                for (VariableDeclarator variable : declaration.getVariables()) {
                    if (field.getNameAsString().equals(variable.getNameAsString())) fields.add(variable);
                }
            }
            require(fields.size() == 1 && !((com.github.javaparser.ast.body.FieldDeclaration) fields.get(0).getParentNode().get())
                    .isStatic(), "JAVA_RECORD_FIELD_TYPE_UNRESOLVED");
            return fields.get(0).getType().asString();
        }
        throw new Unsupported("JAVA_EQUALITY_OPERAND_TYPE_UNRESOLVED");
    }

    private Map<String, Object> analyze() {
        State initial = new State();
        for (String name : parameters) initial.env.put(name, "parameter:" + name);
        block(method.getBody().get().getStatements(), Collections.singletonList(initial));
        List<String> refs = new ArrayList<String>();
        for (Map<String, Object> binding : sources) refs.add("source:" + binding.get("file") + ":" + binding.get("sourceSha256")
                + ":" + binding.get("byteStart") + ":" + binding.get("byteEndExclusive"));
        List<String> conditions = Arrays.asList("policy:" + rule.get("policyStatementId"), "rule:" + rule.get("version"),
                "trust-origin:APPROVED_EXTERNAL_IDENTITY_CONTRACT", "credential-validation:EXTERNALLY_ATTESTED_NOT_IMPLEMENTATION_VERIFIED",
                "entry:" + rule.get("entryKey"), "artifact:" + rule.get("artifactSha256"),
                "assumption:SPRING_AUTHENTICATED_PRINCIPAL", "assumption:IMMUTABLE_PRIMITIVE_RECORD_FIELDS",
                "assumption:SINGLE_OBJECT_OPERATION", "boundary:FINITE_SOURCE_SEMANTICS_NOT_RUNTIME_COMPLETENESS");
        Map<String, Object> guards = new LinkedHashMap<String, Object>();
        guards.put("IDENTITY", guard("SUPPORTED", "UNRESOLVED", true, "SOURCE_BOUND_APPROVED_EXTERNAL_IDENTITY_PREMISE", refs, conditions));
        boolean complete = !reached.isEmpty() && reached.stream().allMatch(path -> path.unknown.isEmpty() && path.target != null);
        boolean effective = true;
        boolean violated = false;
        boolean obligation = false;
        for (String dimension : Arrays.asList("OBJECT", "TENANT")) {
            String objectField = (String) object.get("OBJECT".equals(dimension) ? "ownerField" : "tenantField");
            String subjectField = (String) subject.get("OBJECT".equals(dimension) ? "idField" : "tenantField");
            if (objectField == null || subjectField == null) {
                guards.put(dimension, guard("UNRESOLVED", "UNRESOLVED", false, "EXPLICIT_DIMENSION_FIELD_RULE_UNAVAILABLE", refs, conditions));
                continue;
            }
            obligation = true;
            boolean mismatch = false;
            for (State path : reached) {
                if (!path.unknown.isEmpty() || path.target == null) continue;
                List<Equality> constraints = new ArrayList<Equality>(path.constraints);
                constraints.add(new Equality(field(path.target, objectField), field("parameter:" + subject.get("parameter"), subjectField), false));
                mismatch |= consistent(constraints);
            }
            String status = mismatch ? "REFUTED" : complete ? "SUPPORTED" : "UNRESOLVED";
            effective &= "SUPPORTED".equals(status);
            violated |= mismatch;
            guards.put(dimension, guard(status, mismatch ? "SUPPORTED" : complete ? "REFUTED" : "UNRESOLVED", true,
                    mismatch ? "JAVA_FEASIBLE_SAME_OPERATION_FIELD_MISMATCH_PATH" : complete
                            ? "JAVA_ALL_FINITE_PATHS_ENFORCE_SAME_RECORD_FIELD_EQUALITY" : "JAVA_PATH_OR_CALL_SEMANTICS_UNRESOLVED", refs, conditions));
        }
        effective &= obligation;
        guards.put("ACTION", guard(effective ? "SUPPORTED" : "UNRESOLVED", "UNRESOLVED", true,
                effective ? "JAVA_ACTUAL_ACTION_AND_OBJECT_CONDITIONS_VERIFIED" : "JAVA_ACTION_ENTITLEMENT_UNRESOLVED", refs, conditions));
        for (String dimension : Arrays.asList("FIELD", "STATE")) guards.put(dimension, guard("UNRESOLVED", "UNRESOLVED", false,
                "JAVA_DIMENSION_NOT_IN_SUPPORT_DOMAIN", refs, conditions));
        List<Map<String, Object>> relations = new ArrayList<Map<String, Object>>();
        for (String[] entry : new String[][]{{"IDENTITY_BINDING", "IDENTITY"}, {"OBJECT_BINDING", "OBJECT"},
                {"OBJECT_INSTANCE_IDENTITY", "OBJECT"}, {"ACTION_FIELD_BINDING", "ACTION"}}) {
            Map<?, ?> dimension = (Map<?, ?>) guards.get(entry[1]);
            relations.add(relation(entry[0], (String) dimension.get("relation"), (String) dimension.get("reasonCode"), refs, conditions));
        }
        relations.add(relation("CONTROL_EFFECT_CANDIDATE_PRESENCE", hasCandidate ? "SUPPORTED" : "REFUTED", "JAVA_FINITE_CONTROL_CANDIDATE_PRESENCE", refs, conditions));
        relations.add(relation("CONTROL_EFFECT_ON_OPERATION", effective ? "SUPPORTED" : violated ? "REFUTED" : "UNRESOLVED", "JAVA_SAME_OPERATION_PATH_FIELD_RELATION", refs, conditions));
        relations.add(relation("COUNTEREXAMPLE_CANDIDATE", violated ? "SUPPORTED" : effective ? "REFUTED" : "UNRESOLVED", "JAVA_SOURCE_BOUND_FIELD_MISMATCH_WITNESS_RELATION", refs, conditions));
        Set<String> unresolved = new TreeSet<String>();
        for (State path : reached) unresolved.addAll(path.unknown);
        return map("version", AuditAuthorizationSemanticVerifier.VERSION, "status", "VERIFIED", "reasonCode", "JAVA_FINITE_SOURCE_RELATIONS_VERIFIED",
                "sourceBindings", sources, "dimensionGuards", guards, "relations", relations, "pathCount", reached.size(), "unresolvedReasons", new ArrayList<String>(unresolved));
    }

    private static String field(String base, String name) { return "field(" + base + ")." + name; }

    private static Map<String, Object> guard(String status, String counterexample, boolean applicable, String reason,
            List<String> refs, List<String> conditions) {
        return map("relation", status, "counterexampleRelation", counterexample, "policyApplicable", applicable,
                "reasonCode", reason, "sourceRefs", refs, "conditionRefs", conditions);
    }

    private static Map<String, Object> relation(String kind, String status, String reason, List<String> refs, List<String> conditions) {
        return map("kind", kind, "relation", status, "reasonCode", reason, "sourceRefs", refs, "conditionRefs", conditions);
    }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        for (int index = 0; index < pairs.length; index += 2) result.put((String) pairs[index], pairs[index + 1]);
        return result;
    }

    private static void require(boolean condition, String reason) { if (!condition) throw new Unsupported(reason); }

    private static final class Unsupported extends RuntimeException {
        Unsupported(String reason) { super(reason); }
    }

    private static final class State {
        final Map<String, String> env = new LinkedHashMap<String, String>();
        final List<Equality> constraints = new ArrayList<Equality>();
        final List<String> unknown = new ArrayList<String>();
        boolean live = true;
        String target;
        State copy() {
            State copy = new State(); copy.env.putAll(env); copy.constraints.addAll(constraints); copy.unknown.addAll(unknown);
            copy.live = live; copy.target = target; return copy;
        }
    }

    private static final class Equality {
        final String left;
        final String right;
        final boolean equal;
        Equality(String left, String right, boolean equal) { this.left = left; this.right = right; this.equal = equal; }
    }

    private static boolean consistent(List<Equality> constraints) {
        Map<String, String> parents = new HashMap<String, String>();
        for (Equality constraint : constraints) {
            if (constraint.equal) parents.put(root(parents, constraint.left), root(parents, constraint.right));
        }
        Map<String, String> literals = new HashMap<String, String>();
        for (String token : new ArrayList<String>(parents.keySet())) {
            if (token.startsWith("literal:")) {
                String previous = literals.put(root(parents, token), token);
                if (previous != null && !previous.equals(token)) return false;
            }
        }
        for (Equality constraint : constraints) if (!constraint.equal
                && root(parents, constraint.left).equals(root(parents, constraint.right))) return false;
        return true;
    }

    private static String root(Map<String, String> parents, String token) {
        parents.putIfAbsent(token, token);
        while (!parents.get(token).equals(token)) token = parents.get(token);
        return token;
    }
}
