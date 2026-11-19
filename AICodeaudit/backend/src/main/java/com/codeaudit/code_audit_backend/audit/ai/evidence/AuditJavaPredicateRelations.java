package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.expr.*;
import java.util.*;
import java.util.function.BiPredicate;
import java.util.function.BooleanSupplier;

final class AuditJavaPredicateRelations {
    static final String VERSION = "java-predicate-relations/1";
    private final BusinessRelationFacts.Predicate predicate;
    private final BiPredicate<Node, BusinessRelationFacts.Source> matches;
    private final BooleanSupplier work;
    private final List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>();
    private int inputIndex;

    private AuditJavaPredicateRelations(BusinessRelationFacts.Predicate predicate,
            BiPredicate<Node, BusinessRelationFacts.Source> matches, BooleanSupplier work) {
        this.predicate = predicate; this.matches = matches; this.work = work;
    }

    static Relation analyze(Expression condition, BusinessRelationFacts.Predicate predicate,
            BiPredicate<Node, BusinessRelationFacts.Source> matches, BooleanSupplier work) {
        if (predicate == null || !"AST_RECHECKED_LEXICAL".equals(predicate.getInputResolution())
                || predicate.getInputs() == null || predicate.getInputs().size() > 16) return null;
        if (predicate.getSource() != null && predicate.getSource().getByteStart() != null && predicate.getSource().getByteEndExclusive() != null
                && predicate.getSource().getByteEndExclusive() - predicate.getSource().getByteStart() > 4096) return null;
        AuditJavaPredicateRelations builder = new AuditJavaPredicateRelations(predicate, matches, work);
        String root = builder.expression(condition, 0);
        if (root == null || builder.inputIndex != predicate.getInputs().size()) return null;
        return new Relation(predicate.getPredicateId(), root, builder.nodes);
    }

    private String expression(Expression expression, int depth) {
        if (depth > 32 || nodes.size() >= 64 || !work.getAsBoolean()) return null;
        if (expression.isEnclosedExpr()) return expression(expression.asEnclosedExpr().getInner(), depth + 1);
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        String identity = "node:" + nodes.size(); node.put("nodeId", identity); nodes.add(node);
        if (expression.isNameExpr()) {
            if (inputIndex >= predicate.getInputs().size()) return null;
            BusinessRelationFacts.PredicateInput input = predicate.getInputs().get(inputIndex++);
            if (input == null || input.getValueId() == null || !matches.test(expression, input.getSource())) return null;
            node.put("kind", "VALUE_REF"); node.put("valueRef", input.getValueId());
        } else if (expression.isLiteralExpr()) {
            String token = expression.toString();
            if (token.length() > 256 || expression.isTextBlockLiteralExpr()) return null;
            node.put("kind", "LITERAL"); node.put("literalKind", expression.getClass().getSimpleName()); node.put("token", token);
        } else if (expression.isUnaryExpr() && expression.asUnaryExpr().getOperator() == UnaryExpr.Operator.LOGICAL_COMPLEMENT) {
            String child = expression(expression.asUnaryExpr().getExpression(), depth + 1);
            if (child == null) return null;
            node.put("kind", "BOOLEAN_NOT"); node.put("operandRef", child);
        } else if (expression.isBinaryExpr()) {
            BinaryExpr binary = expression.asBinaryExpr(); BinaryExpr.Operator operator = binary.getOperator();
            if (!Arrays.asList(BinaryExpr.Operator.AND, BinaryExpr.Operator.OR, BinaryExpr.Operator.EQUALS,
                    BinaryExpr.Operator.NOT_EQUALS, BinaryExpr.Operator.LESS, BinaryExpr.Operator.LESS_EQUALS,
                    BinaryExpr.Operator.GREATER, BinaryExpr.Operator.GREATER_EQUALS).contains(operator)) return null;
            String left = expression(binary.getLeft(), depth + 1); String right = expression(binary.getRight(), depth + 1);
            if (left == null || right == null) return null;
            node.put("kind", operator == BinaryExpr.Operator.AND ? "BOOLEAN_AND" : operator == BinaryExpr.Operator.OR ? "BOOLEAN_OR" : "COMPARISON");
            node.put("operator", operator.name()); node.put("leftRef", left); node.put("rightRef", right);
            node.put("shortCircuit", operator == BinaryExpr.Operator.AND || operator == BinaryExpr.Operator.OR);
        } else return null;
        return identity;
    }

    static final class Relation {
        private final String predicateId;
        private final String root;
        private final List<Map<String, Object>> nodes;

        private Relation(String predicateId, String root, List<Map<String, Object>> nodes) {
            this.predicateId = predicateId; this.root = root; this.nodes = nodes;
        }

        int size() { return nodes.size(); }

        Map<String, Object> observation(BusinessRelationFacts.ControlBinding binding) {
            if (binding == null || !predicateId.equals(binding.getPredicateId())
                    || !"AST_RECHECKED_STRUCTURAL".equals(binding.getResolution())
                    || !Arrays.asList("TRUE", "FALSE").contains(binding.getRequiredOutcome())) return null;
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            result.put("schemaVersion", VERSION); result.put("predicateId", predicateId); result.put("controlBindingId", binding.getBindingId());
            result.put("resolution", "AST_RECHECKED_BOOLEAN_TOPOLOGY_NOT_TYPED_EQUALITY_OR_POLICY_PROOF");
            result.put("rootRef", root); result.put("nodes", nodes); result.put("requiredOutcome", binding.getRequiredOutcome());
            List<Map<String, Object>> atoms = new ArrayList<Map<String, Object>>();
            necessary(root, "TRUE".equals(binding.getRequiredOutcome()), atoms, 0);
            result.put("necessaryAtomOutcomes", atoms);
            result.put("reachability", "NOT_EVALUATED"); result.put("equalityInterpretation", "UNRESOLVED_WITHOUT_TYPES_AND_RUNTIME_VALUES");
            return result;
        }

        private void necessary(String reference, boolean outcome, List<Map<String, Object>> atoms, int depth) {
            if (depth > 32) return;
            Map<String, Object> node = nodes.get(Integer.parseInt(reference.substring(5)));
            String kind = (String) node.get("kind");
            if ("BOOLEAN_NOT".equals(kind)) necessary((String) node.get("operandRef"), !outcome, atoms, depth + 1);
            else if ("BOOLEAN_AND".equals(kind) && outcome || "BOOLEAN_OR".equals(kind) && !outcome) {
                necessary((String) node.get("leftRef"), outcome, atoms, depth + 1);
                necessary((String) node.get("rightRef"), outcome, atoms, depth + 1);
            } else if ("VALUE_REF".equals(kind) || "COMPARISON".equals(kind)) {
                Map<String, Object> atom = new LinkedHashMap<String, Object>();
                atom.put("nodeRef", reference); atom.put("requiredOutcome", outcome ? "TRUE" : "FALSE"); atoms.add(atom);
            }
        }
    }
}
