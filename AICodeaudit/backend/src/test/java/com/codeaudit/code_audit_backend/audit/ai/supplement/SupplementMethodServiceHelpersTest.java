package com.codeaudit.code_audit_backend.audit.ai.supplement;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SupplementMethodServiceHelpersTest {

    @Test
    void collectHints_prefersListOverLegacy() {
        SupplementMethodRequest req = SupplementMethodRequest.builder()
                .requestedMethods(Arrays.asList(" a.A.m()V ", "", null, "b.B.n()V"))
                .legacyMethod("legacy.Only()V")
                .build();
        assertEquals(Arrays.asList("a.A.m()V", "b.B.n()V"),
                SupplementMethodService.collectHints(req));
    }

    @Test
    void collectHints_fallsBackToLegacy() {
        SupplementMethodRequest req = SupplementMethodRequest.builder()
                .requestedMethods(Collections.emptyList())
                .legacyMethod("  legacy.Only()V  ")
                .build();
        assertEquals(Collections.singletonList("legacy.Only()V"),
                SupplementMethodService.collectHints(req));
    }

    @Test
    void appendSupplementLine_joinsWithBlankLine() {
        StringBuilder sb = new StringBuilder("first");
        SupplementMethodService.appendSupplementLine(sb, "second");
        assertEquals("first\n\nsecond", sb.toString());
    }

    @Test
    void classFqnFromSignature_parsesOwner() {
        assertEquals("org.example.Foo",
                SupplementMethodService.classFqnFromSignature(
                        "org.example.Foo.bar(Ljava/lang/String;)V"));
        assertEquals("org.example.Outer$Inner",
                SupplementMethodService.classFqnFromSignature(
                        "org.example.Outer$Inner.m()V"));
    }
}
