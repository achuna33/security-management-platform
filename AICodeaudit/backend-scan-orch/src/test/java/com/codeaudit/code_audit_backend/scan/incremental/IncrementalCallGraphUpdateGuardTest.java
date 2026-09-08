package com.codeaudit.code_audit_backend.scan.incremental;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class IncrementalCallGraphUpdateGuardTest {

    @Test
    void parseWhenSubsetNonEmpty() {
        Map<String, byte[]> subset = new HashMap<String, byte[]>();
        subset.put("com/Foo.java", new byte[] {1});
        assertEquals(IncrementalCallGraphUpdateGuard.SubsetDecision.PARSE,
                IncrementalCallGraphUpdateGuard.decide(Arrays.asList("Foo.java"), subset));
    }

    @Test
    void rejectWhenChangedButSubsetEmpty() {
        assertEquals(IncrementalCallGraphUpdateGuard.SubsetDecision.REJECT,
                IncrementalCallGraphUpdateGuard.decide(
                        Collections.singletonList("com/Foo.java"),
                        Collections.<String, byte[]>emptyMap()));
    }

    @Test
    void deleteOnlyWhenNoChangedFiles() {
        assertEquals(IncrementalCallGraphUpdateGuard.SubsetDecision.DELETE_ONLY,
                IncrementalCallGraphUpdateGuard.decide(
                        Collections.<String>emptyList(),
                        Collections.<String, byte[]>emptyMap()));
    }
}
