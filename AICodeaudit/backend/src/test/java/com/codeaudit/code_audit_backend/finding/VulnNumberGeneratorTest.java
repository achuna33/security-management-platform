package com.codeaudit.code_audit_backend.finding;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class VulnNumberGeneratorTest {

    @Test
    void formatSastFinding() {
        assertEquals("AVUL-SAST-00001042", VulnNumberGenerator.format("sast", 1042L));
    }

    @Test
    void formatScaFinding() {
        assertEquals("AVUL-SCA-00000017", VulnNumberGenerator.format("sca", 17L));
    }

    @Test
    void validatesPattern() {
        assertTrue(VulnNumberGenerator.isValid("AVUL-SAST-00001042"));
        assertFalse(VulnNumberGenerator.isValid("SAST-F-1042"));
    }
}
