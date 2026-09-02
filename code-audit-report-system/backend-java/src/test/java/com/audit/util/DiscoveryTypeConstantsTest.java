package com.audit.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DiscoveryTypeConstantsTest {

    @Test
    void supportsConfiguredDiscoveryTypes() {
        assertTrue(DiscoveryTypeConstants.isValid(DiscoveryTypeConstants.CODE_AUDIT));
        assertTrue(DiscoveryTypeConstants.isValid(DiscoveryTypeConstants.PENETRATION_TEST));
        assertTrue(DiscoveryTypeConstants.isValid(DiscoveryTypeConstants.MONITORING_ANALYSIS));
        assertTrue(DiscoveryTypeConstants.isValid(DiscoveryTypeConstants.VULNERABILITY_SCAN));
        assertTrue(DiscoveryTypeConstants.isValid(DiscoveryTypeConstants.SCA_COMPONENT));
        assertTrue(DiscoveryTypeConstants.isValid(DiscoveryTypeConstants.OTHER));
    }

    @Test
    void defaultsBlankValueToCodeAudit() {
        assertEquals(DiscoveryTypeConstants.CODE_AUDIT,
                DiscoveryTypeConstants.resolveOrDefault(" "));
    }

    @Test
    void rejectsUnsupportedDiscoveryType() {
        assertThrows(IllegalArgumentException.class,
                () -> DiscoveryTypeConstants.requireValid("自动化扫描"));
    }
}
