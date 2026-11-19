package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ast.expr.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class AuditJavaPredicateRelationsTest {
    @Test
    void conjunctionAndDisjunctionKeepTheirDifferentNecessaryOutcomes() {
        assertEquals(2, atoms(observation("tenant == expected && object == selected", "TRUE")).size());
        assertEquals(0, atoms(observation("tenant == expected || object == selected", "TRUE")).size());
        assertEquals(0, atoms(observation("tenant == expected && object == selected", "FALSE")).size());
        Map<String, Object> disjunction = observation("tenant == expected || object == selected", "FALSE");
        assertEquals(2, atoms(disjunction).size());
        assertTrue(atoms(disjunction).stream().allMatch(atom -> "FALSE".equals(atom.get("requiredOutcome"))));
        assertEquals("BOOLEAN_OR", nodes(disjunction).get(0).get("kind"));
        assertEquals(true, nodes(disjunction).get(0).get("shortCircuit"));
    }

    @Test
    void negationAndNestedAlternativesDoNotInventMandatoryEquality() {
        Map<String, Object> relation = observation("!(tenant != expected || !allowed)", "TRUE");
        assertEquals(2, atoms(relation).size());
        assertEquals("FALSE", atoms(relation).get(0).get("requiredOutcome"));
        assertEquals("TRUE", atoms(relation).get(1).get("requiredOutcome"));
        Map<String, Object> nested = observation("tenant == expected && (object == selected || allowed)", "TRUE");
        assertEquals(1, atoms(nested).size());
        assertEquals("NOT_EVALUATED", nested.get("reachability"));
        assertEquals("UNRESOLVED_WITHOUT_TYPES_AND_RUNTIME_VALUES", nested.get("equalityInterpretation"));
    }

    @Test
    void comparisonOperatorsAndRepeatedNamesRetainActualInputIdentities() {
        for (String operator : Arrays.asList("==", "!=", "<", "<=", ">", ">=")) {
            Map<String, Object> relation = observation("checked " + operator + " used", "TRUE");
            assertEquals("COMPARISON", nodes(relation).get(0).get("kind"));
            assertEquals(1, atoms(relation).size());
            assertNotEquals(nodes(relation).get(1).get("valueRef"), nodes(relation).get(2).get("valueRef"));
        }
        Map<String, Object> repeated = observation("selected == selected", "TRUE");
        assertNotEquals(nodes(repeated).get(1).get("valueRef"), nodes(repeated).get(2).get("valueRef"));
    }

    @Test
    void constantsNullStringsAndCrLfCoordinatesRemainSyntaxNotReachabilityProof() throws Exception {
        for (String expression : Arrays.asList("false", "true", "selected == null", "selected == \"订单😀\"", "selected == 'x'",
                "selected >= 0x10", "selected != 1.5", "(\r\n\tselected == null\r\n)")) {
            Map<String, Object> relation = observation(expression, "TRUE");
            assertEquals("AST_RECHECKED_BOOLEAN_TOPOLOGY_NOT_TYPED_EQUALITY_OR_POLICY_PROOF", relation.get("resolution"));
            assertEquals(relation, new ObjectMapper().readValue(new ObjectMapper().writeValueAsBytes(relation), Map.class));
        }
        assertTrue(atoms(observation("false", "TRUE")).isEmpty());
    }

    @Test
    void sideEffectsCallsFieldsArithmeticAndBitwiseOperatorsStayUnresolved() {
        for (String expression : Arrays.asList("check(selected)", "selected.equals(expected)", "selected.tenant == expected",
                "(selected = used) == null", "++selected > 0", "(selected + 1) == expected", "first & second", "first | second",
                "first ^ second", "selected instanceof Object", "first ? second : third")) {
            Fixture fixture = fixture(expression);
            assertNull(analyze(fixture), expression);
        }
    }

    @Test
    void missingForgedOrWorkerReportedInputsCannotAcquireIndependentRelations() {
        Fixture fixture = fixture("checked == used");
        fixture.predicate.getInputs().get(0).getSource().setColumn(99); assertNull(analyze(fixture));
        fixture = fixture("checked == used"); fixture.predicate.getInputs().remove(0); assertNull(analyze(fixture));
        fixture = fixture("checked == used"); fixture.predicate.setInputResolution("WORKER_REPORTED_LEXICAL"); assertNull(analyze(fixture));
        fixture = fixture("checked == used"); fixture.predicate.getInputs().get(0).setValueId(null); assertNull(analyze(fixture));
    }

    @Test
    void depthNodeInputLiteralAndWorkBudgetsFailClosed() {
        assertNull(analyze(fixture(String.join(" && ", Collections.nCopies(17, "allowed")))));
        assertNull(analyze(fixture(String.join("", Collections.nCopies(34, "!")) + "true")));
        assertNull(analyze(fixture("selected == \"" + String.join("", Collections.nCopies(257, "x")) + "\"")));
        String balanced = "true";
        for (int level = 0; level < 6; level++) balanced = "(" + balanced + " && " + balanced + ")";
        assertNull(analyze(fixture(balanced)));
        Fixture fixture = fixture("first && second"); AtomicInteger work = new AtomicInteger(1);
        assertNull(AuditJavaPredicateRelations.analyze(fixture.expression, fixture.predicate,
                AuditJavaPredicateRelationsTest::matches, () -> work.getAndDecrement() > 0));
    }

    @Test
    void structuralBindingAndOutcomeAreRequiredEvenAfterSyntaxRecheck() {
        AuditJavaPredicateRelations.Relation relation = analyze(fixture("allowed"));
        BusinessRelationFacts.ControlBinding binding = binding("TRUE");
        binding.setResolution("WORKER_REPORTED_STRUCTURAL"); assertNull(relation.observation(binding));
        binding = binding("TRUE"); binding.setPredicateId("other"); assertNull(relation.observation(binding));
        assertNull(relation.observation(binding("UNKNOWN")));
    }

    @Test
    void exhaustiveTruthAssignmentsNeverViolateAReportedNecessaryAtom() {
        for (String expression : Arrays.asList("first", "!first", "first && second", "first || second", "!(first || second)",
                "!(first && second)", "first && (second || third)", "first || (second && third)",
                "!first && (!second || third)", "first && false", "first || true", "!true", "!false")) {
            for (String outcome : Arrays.asList("TRUE", "FALSE")) {
                Map<String, Object> relation = observation(expression, outcome);
                int inputs = (int) nodes(relation).stream().filter(node -> "VALUE_REF".equals(node.get("kind"))).count();
                for (int assignment = 0; assignment < (1 << inputs); assignment++) {
                    if (evaluate(relation, (String) relation.get("rootRef"), assignment) != "TRUE".equals(outcome)) continue;
                    for (Map<String, Object> atom : atoms(relation))
                        assertEquals("TRUE".equals(atom.get("requiredOutcome")), evaluate(relation, (String) atom.get("nodeRef"), assignment), expression + outcome + assignment);
                }
            }
        }
    }

    private boolean evaluate(Map<String, Object> relation, String reference, int assignment) {
        Map<String, Object> node = nodes(relation).stream().filter(candidate -> reference.equals(candidate.get("nodeId"))).findFirst().get();
        String kind = (String) node.get("kind");
        if ("VALUE_REF".equals(kind)) return (assignment & (1 << Integer.parseInt(((String) node.get("valueRef")).substring(6)))) != 0;
        if ("LITERAL".equals(kind)) return "true".equals(node.get("token"));
        if ("BOOLEAN_NOT".equals(kind)) return !evaluate(relation, (String) node.get("operandRef"), assignment);
        if ("BOOLEAN_AND".equals(kind)) return evaluate(relation, (String) node.get("leftRef"), assignment) && evaluate(relation, (String) node.get("rightRef"), assignment);
        if ("BOOLEAN_OR".equals(kind)) return evaluate(relation, (String) node.get("leftRef"), assignment) || evaluate(relation, (String) node.get("rightRef"), assignment);
        throw new IllegalStateException(kind);
    }

    private Map<String, Object> observation(String expression, String outcome) {
        AuditJavaPredicateRelations.Relation relation = analyze(fixture(expression)); assertNotNull(relation, expression);
        return relation.observation(binding(outcome));
    }

    private static AuditJavaPredicateRelations.Relation analyze(Fixture fixture) {
        return AuditJavaPredicateRelations.analyze(fixture.expression, fixture.predicate, AuditJavaPredicateRelationsTest::matches, () -> true);
    }

    private static Fixture fixture(String expression) {
        Fixture fixture = new Fixture();
        fixture.expression = new JavaParser(new com.github.javaparser.ParserConfiguration().setTabSize(1)).parseExpression(expression).getResult().get();
        fixture.predicate = new BusinessRelationFacts.Predicate(); fixture.predicate.setPredicateId("predicate");
        fixture.predicate.setInputResolution("AST_RECHECKED_LEXICAL"); fixture.predicate.setInputs(new ArrayList<BusinessRelationFacts.PredicateInput>());
        for (NameExpr name : fixture.expression.findAll(NameExpr.class)) {
            BusinessRelationFacts.PredicateInput input = new BusinessRelationFacts.PredicateInput();
            input.setValueId("value:" + fixture.predicate.getInputs().size()); BusinessRelationFacts.Source source = new BusinessRelationFacts.Source();
            source.setLine(name.getRange().get().begin.line); source.setColumn(name.getRange().get().begin.column);
            source.setEndLine(name.getRange().get().end.line); source.setEndColumnExclusive(name.getRange().get().end.column + 1);
            source.setNodeKind("NameExpr"); input.setSource(source); fixture.predicate.getInputs().add(input);
        }
        return fixture;
    }

    private static boolean matches(com.github.javaparser.ast.Node node, BusinessRelationFacts.Source source) {
        return source != null && node.getRange().isPresent() && node.getClass().getSimpleName().equals(source.getNodeKind())
                && node.getRange().get().begin.line == source.getLine() && node.getRange().get().begin.column == source.getColumn()
                && node.getRange().get().end.line == source.getEndLine() && node.getRange().get().end.column + 1 == source.getEndColumnExclusive();
    }

    private static BusinessRelationFacts.ControlBinding binding(String outcome) {
        BusinessRelationFacts.ControlBinding binding = new BusinessRelationFacts.ControlBinding(); binding.setBindingId("control");
        binding.setPredicateId("predicate"); binding.setRequiredOutcome(outcome); binding.setResolution("AST_RECHECKED_STRUCTURAL"); return binding;
    }

    @SuppressWarnings("unchecked") private static List<Map<String, Object>> atoms(Map<String, Object> relation) { return (List<Map<String, Object>>) relation.get("necessaryAtomOutcomes"); }
    @SuppressWarnings("unchecked") private static List<Map<String, Object>> nodes(Map<String, Object> relation) { return (List<Map<String, Object>>) relation.get("nodes"); }
    private static final class Fixture { Expression expression; BusinessRelationFacts.Predicate predicate; }
}
