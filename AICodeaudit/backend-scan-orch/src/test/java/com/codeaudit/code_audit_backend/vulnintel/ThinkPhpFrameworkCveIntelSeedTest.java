package com.codeaudit.code_audit_backend.vulnintel;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ThinkPhpFrameworkCveIntelSeedTest {

    @Test
    void constantsLockPackagistFrameworkOnly() {
        assertEquals("Packagist", ThinkPhpFrameworkCveIntel.ECOSYSTEM);
        assertEquals("topthink/framework", ThinkPhpFrameworkCveIntel.PACKAGE_NAME);
        assertEquals("CVE-2018-20062", ThinkPhpFrameworkCveIntel.CVE_ID);
        assertFalse(ThinkPhpFrameworkCveIntelSeed.isThinkSkeletonPackage(
                ThinkPhpFrameworkCveIntel.PACKAGE_NAME));
        assertTrue(ThinkPhpFrameworkCveIntelSeed.isThinkSkeletonPackage("topthink/think"));
    }

    @Test
    void applyFieldsWritesClosedRangeAndCveIds() {
        VulnIntelEntry entry = new VulnIntelEntry();
        ThinkPhpFrameworkCveIntelSeed.applyFields(entry);
        assertEquals("CVE-2018-20062", entry.getCveIds());
        assertEquals("CVE-2018-20062", entry.getPrimaryCve());
        assertEquals("CRITICAL", entry.getSeverity());
        assertEquals("[\"[5.0.0, 5.0.23]\"]", entry.getAffectedVersions());
        assertTrue(ThinkPhpFrameworkCveIntelSeed.isTargetPackage(targetEntry()));
        VulnIntelEntry skeleton = targetEntry();
        skeleton.setPackageName("topthink/think");
        assertFalse(ThinkPhpFrameworkCveIntelSeed.isTargetPackage(skeleton));
    }

    private static VulnIntelEntry targetEntry() {
        VulnIntelEntry entry = new VulnIntelEntry();
        entry.setEcosystem("Packagist");
        entry.setPackageName("topthink/framework");
        return entry;
    }
}
