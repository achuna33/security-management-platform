package com.codeaudit.code_audit_backend.neo4j;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MethodLogicalIdNormalizerTest {

    @Test
    void paramDescriptorPart_extractsParamsOnly() {
        String id = "com.foo.Bar.run(Ljava/lang/String;)V";
        assertEquals("(Ljava/lang/String;)", MethodLogicalIdNormalizer.paramDescriptorPart(id));
    }

    @Test
    void findMatchingLogicalIds_ignoresReturnType() {
        Set<String> candidates = new HashSet<String>(Arrays.asList(
                "com.foo.Bar.run(Ljava/lang/String;)V",
                "com.foo.Bar.run(Ljava/lang/String;)Ljava/lang/Void;",
                "com.foo.Bar.other()V"));
        Set<String> matches = MethodLogicalIdNormalizer.findMatchingLogicalIds(
                "com.foo.Bar", "run", "(Ljava/lang/String;)", candidates);
        assertEquals(2, matches.size());
        assertTrue(matches.contains("com.foo.Bar.run(Ljava/lang/String;)V"));
    }

    @Test
    void sameMethodIdentity_matchesArgCountOnlyWhenParamsNull() {
        assertTrue(MethodLogicalIdNormalizer.sameMethodIdentity(
                "com.foo.Bar", "run", null, "com.foo.Bar.run(Ljava/lang/String;)V"));
        assertTrue(MethodLogicalIdNormalizer.sameMethodIdentity(
                "com.foo.Bar", "run", null, "com.foo.Bar.run(Ljava/lang/Integer;)V"));
    }
}
