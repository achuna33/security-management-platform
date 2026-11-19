package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import java.util.*;
import java.util.function.BiPredicate;
import java.util.function.BooleanSupplier;

final class AuditJavaOperationConstraints {
    static final String VERSION = "java-operation-constraints/1";
    private static final Set<String> INTEGRAL = new HashSet<String>(Arrays.asList("byte", "short", "char", "int", "long"));

    private AuditJavaOperationConstraints() { }

    @SuppressWarnings("unchecked")
    static Map<String, Object> analyze(BusinessRelationFacts.Operation operation, BusinessRelationFacts.ControlBinding binding,
            Map<String, Object> relation, Map<String, BusinessRelationFacts.Value> values, MethodDeclaration method,
            BiPredicate<Node, BusinessRelationFacts.Source> matches, BooleanSupplier work) {
        if (operation == null || binding == null || relation == null || method == null || values == null
                || !"AST_RECHECKED_LEXICAL".equals(operation.getArgumentBindingResolution())
                || !"AST_RECHECKED_STRUCTURAL".equals(binding.getResolution())
                || !Objects.equals(binding.getOperationId(), operation.getOperationId())
                || !Objects.equals(binding.getBindingId(), relation.get("controlBindingId"))
                || !Objects.equals(binding.getPredicateId(), relation.get("predicateId"))
                || !AuditJavaPredicateRelations.VERSION.equals(relation.get("schemaVersion"))
                || operation.getArgumentValueRefs() == null || operation.getArgumentValueRefs().size() > 1
                || !(relation.get("nodes") instanceof List) || ((List<?>) relation.get("nodes")).size() > 64
                || !(relation.get("necessaryAtomOutcomes") instanceof List) || ((List<?>) relation.get("necessaryAtomOutcomes")).size() > 64) return null;
        List<Map<String, Object>> nodes = (List<Map<String, Object>>) relation.get("nodes");
        Map<String, String> necessary = new HashMap<String, String>();
        for (Map<String, Object> atom : (List<Map<String, Object>>) relation.get("necessaryAtomOutcomes")) {
            if (!work.getAsBoolean()) return null;
            necessary.put((String) atom.get("nodeRef"), (String) atom.get("requiredOutcome"));
        }
        Map<String, Map<String, Object>> indexed = new LinkedHashMap<String, Map<String, Object>>();
        LinkedHashSet<String> references = new LinkedHashSet<String>(operation.getArgumentValueRefs());
        for (Map<String, Object> node : nodes) {
            if (!work.getAsBoolean()) return null;
            indexed.put((String) node.get("nodeId"), node);
            if ("VALUE_REF".equals(node.get("kind"))) references.add((String) node.get("valueRef"));
        }
        if (references.size() > 17) return null;
        Map<String, Map<String, Object>> facts = new LinkedHashMap<String, Map<String, Object>>();
        int units = nodes.size();
        for (String reference : references) {
            Map<String, Object> fact = value(reference, values, method, matches, work);
            if (fact == null) return null;
            units += 1 + ((List<?>) fact.get("lineage")).size();
            facts.put(reference, fact);
        }
        List<Map<String, Object>> comparisons = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> node : nodes) {
            if (!work.getAsBoolean()) return null;
            if (!"COMPARISON".equals(node.get("kind"))) continue;
            Map<String, Object> left = indexed.get(node.get("leftRef")), right = indexed.get(node.get("rightRef"));
            String leftReference = left != null && "VALUE_REF".equals(left.get("kind")) ? (String) left.get("valueRef") : null;
            String rightReference = right != null && "VALUE_REF".equals(right.get("kind")) ? (String) right.get("valueRef") : null;
            Map<String, Object> leftFact = facts.get(leftReference), rightFact = facts.get(rightReference);
            String operator = (String) node.get("operator"); String outcome = necessary.get(node.get("nodeId"));
            String semantic = comparisonType(leftFact, rightFact, operator);
            String effective = outcome == null ? "NOT_NECESSARY_FOR_SELECTED_OUTCOME" : semantic.startsWith("UNRESOLVED")
                    ? "UNRESOLVED_TYPED_COMPARISON" : "TRUE".equals(outcome) ? operator : invert(operator);
            Map<String, Object> comparison = new LinkedHashMap<String, Object>();
            comparison.put("nodeRef", node.get("nodeId")); comparison.put("operator", operator);
            comparison.put("leftValueRef", leftReference); comparison.put("rightValueRef", rightReference);
            comparison.put("necessaryOutcome", outcome == null ? "NOT_REQUIRED_BY_BOOLEAN_STRUCTURE" : outcome);
            comparison.put("valueSemantics", semantic); comparison.put("effectiveOperator", effective);
            List<Map<String, Object>> links = new ArrayList<Map<String, Object>>();
            for (int argument = 0; argument < operation.getArgumentValueRefs().size(); argument++) {
                if (!work.getAsBoolean()) return null;
                String argumentReference = operation.getArgumentValueRefs().get(argument);
                Map<String, Object> argumentFact = facts.get(argumentReference);
                Map<String, Object> link = new LinkedHashMap<String, Object>(); link.put("argumentIndex", argument); link.put("valueRef", argumentReference);
                link.put("leftRelationship", relationship(argumentReference, argumentFact, leftReference, leftFact));
                link.put("rightRelationship", relationship(argumentReference, argumentFact, rightReference, rightFact));
                boolean direct = argumentFact != null && "PARAMETER".equals(argumentFact.get("valueKind"));
                if (direct && outcome != null && !semantic.startsWith("UNRESOLVED")
                        && (argumentReference.equals(leftReference) || argumentReference.equals(rightReference))) {
                    boolean leftSide = argumentReference.equals(leftReference);
                    link.put("constraint", "CALL_ARGUMENT_EXPRESSION_PRIMITIVE_RELATION_ON_SELECTED_STRUCTURAL_PATH");
                    link.put("effectiveOperator", leftSide ? effective : reverse(effective));
                    link.put("counterpartValueRef", leftSide ? rightReference : leftReference);
                } else link.put("constraint", "NO_TYPED_ARGUMENT_CONSEQUENCE_ESTABLISHED");
                links.add(link); units++;
            }
            comparison.put("argumentLinks", links); comparisons.add(comparison); units++;
        }
        if (units > 256 || !work.getAsBoolean()) return null;
        Map<String, Object> result = new LinkedHashMap<String, Object>(); result.put("schemaVersion", VERSION);
        result.put("operationId", operation.getOperationId()); result.put("predicateId", binding.getPredicateId()); result.put("controlBindingId", binding.getBindingId());
        result.put("resolution", "AST_RECHECKED_CHECK_USE_LINEAGE_AND_LIMITED_PRIMITIVE_RELATIONS");
        result.put("argumentValueRefs", new ArrayList<String>(operation.getArgumentValueRefs()));
        result.put("valueFacts", new ArrayList<Map<String, Object>>(facts.values())); result.put("comparisons", comparisons); result.put("workUnits", units);
        result.put("reachability", "NOT_EVALUATED"); result.put("policyAndPrincipalTrust", "UNRESOLVED");
        result.put("resourceKeyAndRuntimeDispatch", "UNRESOLVED"); return result;
    }

    private static Map<String, Object> value(String identity, Map<String, BusinessRelationFacts.Value> values, MethodDeclaration method,
            BiPredicate<Node, BusinessRelationFacts.Source> matches, BooleanSupplier work) {
        BusinessRelationFacts.Value current = values.get(identity);
        if (current == null || current.getSource() == null) return null;
        List<String> lineage = new ArrayList<String>(); Set<String> seen = new HashSet<String>();
        BusinessRelationFacts.Value origin = current;
        while (origin != null) {
            if (!work.getAsBoolean() || lineage.size() >= 64 || !seen.add(origin.getValueId()) || !"TRACKED".equals(origin.getResolution())
                    || !Objects.equals(current.getMethodRef(), origin.getMethodRef()) || origin.getInputs() == null) return null;
            lineage.add(origin.getValueId());
            if (!"COPY".equals(origin.getKind())) break;
            if (origin.getInputs().size() != 1) return null;
            origin = values.get(origin.getInputs().get(0));
        }
        if (origin == null || !Arrays.asList("PARAMETER", "LITERAL").contains(origin.getKind()) || !origin.getInputs().isEmpty()) return null;
        String declared = "UNRESOLVED_NON_DIRECT_PARAMETER"; String semantic = "UNRESOLVED_COPY_LITERAL_OR_CONVERSION";
        if ("PARAMETER".equals(current.getKind())) {
            Parameter parameter = null;
            for (Parameter candidate : method.getParameters()) {
                if (!work.getAsBoolean()) return null;
                if (matches.test(candidate, current.getSource())) {
                    if (parameter != null) return null;
                    parameter = candidate;
                }
            }
            if (parameter == null) return null;
            declared = parameter.getType().asString();
            if (declared.length() > 512) return null;
            semantic = parameter.isVarArgs() ? "UNRESOLVED_VARARGS" : parameter.getType().isPrimitiveType()
                    ? INTEGRAL.contains(declared) ? "INTEGRAL_PRIMITIVE" : "boolean".equals(declared) ? "BOOLEAN_PRIMITIVE"
                    : "UNRESOLVED_FLOATING_POINT_PRIMITIVE" : "UNRESOLVED_REFERENCE_ARRAY_OR_TYPE_VARIABLE";
        }
        Map<String, Object> result = new LinkedHashMap<String, Object>(); result.put("valueRef", identity); result.put("valueKind", current.getKind());
        result.put("lineage", lineage); result.put("originRef", origin.getValueId()); result.put("originKind", origin.getKind());
        result.put("declaredType", declared); result.put("semanticType", semantic);
        result.put("originMeaning", "SOURCE_DEFINITION_LINEAGE_NOT_RUNTIME_VALUE_EQUALITY"); return result;
    }

    private static String relationship(String argument, Map<String, Object> argumentFact, String operand, Map<String, Object> operandFact) {
        if (operandFact == null || argumentFact == null) return "UNRESOLVED_OPERAND_LINEAGE";
        if (argument.equals(operand)) return "SAME_DEFINITION_VERSION";
        return Objects.equals(argumentFact.get("originRef"), operandFact.get("originRef"))
                ? "SAME_ORIGIN_DIFFERENT_DEFINITION_NOT_VALUE_EQUALITY_PROOF" : "DIFFERENT_ORIGIN_NOT_VALUE_INEQUALITY_PROOF";
    }

    private static String comparisonType(Map<String, Object> left, Map<String, Object> right, String operator) {
        if (left == null || right == null) return "UNRESOLVED_NON_PARAMETER_OPERAND";
        if ("INTEGRAL_PRIMITIVE".equals(left.get("semanticType")) && "INTEGRAL_PRIMITIVE".equals(right.get("semanticType")))
            return "JAVA_INTEGRAL_PRIMITIVE_VALUE_COMPARISON";
        if ("BOOLEAN_PRIMITIVE".equals(left.get("semanticType")) && "BOOLEAN_PRIMITIVE".equals(right.get("semanticType"))
                && Arrays.asList("EQUALS", "NOT_EQUALS").contains(operator)) return "JAVA_BOOLEAN_PRIMITIVE_VALUE_COMPARISON";
        return "UNRESOLVED_REFERENCE_CONVERSION_OR_INCOMPATIBLE_TYPES";
    }

    static String invert(String operator) {
        switch (operator) {
            case "EQUALS": return "NOT_EQUALS";
            case "NOT_EQUALS": return "EQUALS";
            case "LESS": return "GREATER_EQUALS";
            case "LESS_EQUALS": return "GREATER";
            case "GREATER": return "LESS_EQUALS";
            case "GREATER_EQUALS": return "LESS";
            default: return "UNRESOLVED_OPERATOR";
        }
    }

    static String reverse(String operator) {
        switch (operator) {
            case "LESS": return "GREATER";
            case "LESS_EQUALS": return "GREATER_EQUALS";
            case "GREATER": return "LESS";
            case "GREATER_EQUALS": return "LESS_EQUALS";
            default: return operator;
        }
    }
}
