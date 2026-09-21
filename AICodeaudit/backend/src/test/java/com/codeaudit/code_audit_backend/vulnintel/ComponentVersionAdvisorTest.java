package com.codeaudit.code_audit_backend.vulnintel;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ComponentVersionAdvisorTest {

    @Test
    void computeSafeVersion_picksHighestFixed() {
        String safe = ComponentVersionAdvisor.computeSafeVersion(Arrays.asList(
                "< 4.17.20",
                "[0, 4.17.21)",
                "< 1.0.0"
        ));
        assertEquals("4.17.21", safe);
    }

    @Test
    void isAtLeastSafe_whenLatestCoversSafe() {
        assertTrue(ComponentVersionAdvisor.isAtLeastSafe("4.17.21", "4.17.21"));
        assertTrue(ComponentVersionAdvisor.isAtLeastSafe("4.18.0", "4.17.21"));
    }

    @Test
    void isVersionAffected_rangeAndExact() {
        assertTrue(ComponentVersionAdvisor.isVersionAffected("2.14.1", Arrays.asList("< 2.15.0")));
        assertFalse(ComponentVersionAdvisor.isVersionAffected("2.15.0", Arrays.asList("< 2.15.0")));
        assertTrue(ComponentVersionAdvisor.isVersionAffected("2.14.1", Arrays.asList("2.14.1")));
        assertTrue(ComponentVersionAdvisor.isVersionAffected("1.5.0", Arrays.asList("[1.0, 2.0)")));
        assertFalse(ComponentVersionAdvisor.isVersionAffected("2.0.0", Arrays.asList("[1.0, 2.0)")));
        assertTrue(ComponentVersionAdvisor.isVersionAffected("2.0.0", Arrays.asList(">= 2.0")));
    }

    @Test
    void isVersionAffected_thinkPhpCve201820062Range() {
        List<String> affected = ThinkPhpFrameworkCveIntel.affectedVersionLabels();
        assertTrue(ComponentVersionAdvisor.isVersionAffected("5.0.0", affected));
        assertTrue(ComponentVersionAdvisor.isVersionAffected("5.0.23", affected));
        assertFalse(ComponentVersionAdvisor.isVersionAffected("5.0.24", affected));
        assertFalse(ComponentVersionAdvisor.isVersionAffected("5.1.0", affected));
    }

    @Test
    void assessCurrentVersionSafety_usesSafeVersionWhenPresent() {
        assertEquals(Boolean.TRUE, ComponentVersionAdvisor.assessCurrentVersionSafety(
                "2.17.2", "2.17.1", Collections.<List<String>>emptyList()));
        assertEquals(Boolean.FALSE, ComponentVersionAdvisor.assessCurrentVersionSafety(
                "2.16.0", "2.17.1", Collections.<List<String>>emptyList()));
    }

    @Test
    void assessCurrentVersionSafety_whenNotInAffectedRanges() {
        assertEquals(Boolean.TRUE, ComponentVersionAdvisor.assessCurrentVersionSafety(
                "2.15.0",
                null,
                Arrays.asList(Arrays.asList("< 2.15.0"))));
    }

    @Test
    void assessCurrentVersionSafety_whenInAffectedRange() {
        assertEquals(Boolean.FALSE, ComponentVersionAdvisor.assessCurrentVersionSafety(
                "2.14.1",
                null,
                Arrays.asList(Arrays.asList("< 2.15.0"))));
    }

    @Test
    void assessCurrentVersionSafety_whenNoFindings() {
        assertEquals(null, ComponentVersionAdvisor.assessCurrentVersionSafety(
                "1.0.0", null, Collections.<List<String>>emptyList()));
    }
}
