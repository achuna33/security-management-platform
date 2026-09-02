package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DependencyScanPolicyTest {

    @Test
    void componentSwitchOverridesLegacyDependencySwitch() {
        ProjectConfig config = new ProjectConfig();
        config.setScanDependencies(true);
        config.setScanComponentVulnerabilities(false);

        ScanOptions disabled = new ScanOptions();
        disabled.setScanDependencies(true);
        disabled.setScanComponentVulnerabilities(false);
        assertFalse(DependencyScanPolicy.includesDependencyCode(disabled, config));

        ScanOptions enabled = new ScanOptions();
        enabled.setScanDependencies(false);
        enabled.setScanComponentVulnerabilities(true);
        assertTrue(DependencyScanPolicy.includesDependencyCode(enabled, config));
    }

    @Test
    void disabledComponentScanLimitsReaderToOuterArchive() {
        assertEquals(1, DependencyScanPolicy.effectiveArchiveDepth(3, false));
        assertEquals(3, DependencyScanPolicy.effectiveArchiveDepth(3, true));
    }
}
