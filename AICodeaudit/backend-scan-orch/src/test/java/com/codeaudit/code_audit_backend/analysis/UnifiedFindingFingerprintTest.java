package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class UnifiedFindingFingerprintTest {

    @Test
    void keepsDifferentSinkFamiliesAtTheSameLocation() {
        UnifiedFinding sql = finding("SQL_INJECTION", "SQLI_USER", "id", "jdbcTemplate.query", 40);
        UnifiedFinding command = finding("COMMAND_INJECTION", "CMD_USER", "id", "runtime.exec", 40);

        assertNotEquals(UnifiedFindingFingerprint.compute(sql),
                UnifiedFindingFingerprint.compute(command));
    }

    @Test
    void keepsDifferentVariablesAndSinksInOneMethod() {
        UnifiedFinding firstVariable = finding("SQL_INJECTION", "SQLI_USER", "userId", "query", 40);
        UnifiedFinding secondVariable = finding("SQL_INJECTION", "SQLI_USER", "orderId", "query", 40);
        UnifiedFinding secondSink = finding("SQL_INJECTION", "SQLI_USER", "userId", "update", 40);

        assertNotEquals(UnifiedFindingFingerprint.compute(firstVariable),
                UnifiedFindingFingerprint.compute(secondVariable));
        assertNotEquals(UnifiedFindingFingerprint.compute(firstVariable),
                UnifiedFindingFingerprint.compute(secondSink));
    }

    @Test
    void ignoresLineMovementAndProseChangesWhenLogicalSinkIsStable() {
        UnifiedFinding first = finding("SQL_INJECTION", "SQLI_USER", "userId", "query", 40);
        UnifiedFinding moved = finding("SQL_INJECTION", "SQLI_USER", "userId", "query", 140);
        moved.getEvidence().get(0).setDescription("The tainted identifier reaches the database query.");

        assertEquals(UnifiedFindingFingerprint.compute(first),
                UnifiedFindingFingerprint.compute(moved));
    }

    @Test
    void usesLineAsAStableFallbackForSparseFindings() {
        UnifiedFinding first = UnifiedFinding.builder()
                .type("SQL_INJECTION")
                .ruleCode("SQLI_USER")
                .file("src/UserDao.java")
                .line(40)
                .methodName("")
                .evidence(Collections.<EvidenceStep>emptyList())
                .build();
        UnifiedFinding second = UnifiedFinding.builder()
                .type("SQL_INJECTION")
                .ruleCode("SQLI_USER")
                .file("src/UserDao.java")
                .line(41)
                .methodName("")
                .evidence(Collections.<EvidenceStep>emptyList())
                .build();

        assertNotEquals(UnifiedFindingFingerprint.compute(first),
                UnifiedFindingFingerprint.compute(second));
    }

    private static UnifiedFinding finding(String type,
                                          String ruleCode,
                                          String variable,
                                          String sink,
                                          int line) {
        Map<String, Object> attributes = new HashMap<String, Object>();
        attributes.put("sinkPattern", sink);
        EvidenceStep source = EvidenceStep.builder()
                .sequence(1)
                .kind("source")
                .role("source")
                .file("src/UserController.java")
                .line(line - 5)
                .methodName("update")
                .methodSignature("src.UserController.update()")
                .logicalId("src.UserController.update()")
                .variable(variable)
                .description("request parameter " + variable)
                .build();
        EvidenceStep sinkStep = EvidenceStep.builder()
                .sequence(2)
                .kind("sink")
                .role("sink")
                .file("src/UserDao.java")
                .line(line)
                .methodName(sink)
                .methodSignature("src.UserDao." + sink + "(String)")
                .logicalId("src.UserDao." + sink + "(String)")
                .variable(variable)
                .description("tainted " + variable + " reaches " + sink)
                .attributes(attributes)
                .build();
        return UnifiedFinding.builder()
                .type(type)
                .ruleCode(ruleCode)
                .rulePattern(sink)
                .file("src/UserDao.java")
                .line(line)
                .methodName(sink)
                .evidence(Arrays.asList(source, sinkStep))
                .build();
    }
}
