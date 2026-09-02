package com.audit.integration.sast;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VulnNumberGeneratorTest {

    @Test
    void formatsManualNumbers() {
        assertEquals("AVUL-MANUAL-00000123", VulnNumberGenerator.format("manual", 123L));
    }

    @Test
    void acceptsKnownPlatformKindsOnly() {
        assertTrue(VulnNumberGenerator.isValid("AVUL-SAST-00000001"));
        assertTrue(VulnNumberGenerator.isValid("AVUL-SCA-00000002"));
        assertTrue(VulnNumberGenerator.isValid("AVUL-MANUAL-00000003"));
        assertFalse(VulnNumberGenerator.isValid("VUL-001"));
    }
}
