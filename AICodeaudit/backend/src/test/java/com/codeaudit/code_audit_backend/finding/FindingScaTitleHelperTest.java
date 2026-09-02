package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class FindingScaTitleHelperTest {

    @Test
    void buildTitle_usesPackageAndVulnId() {
        ProjectComponent component = new ProjectComponent();
        component.setPackageName("org.apache.logging.log4j:log4j-core");
        component.setEcosystem("maven");

        ComponentVulnerability row = new ComponentVulnerability();
        row.setComponent(component);
        row.setVulnId("CVE-2021-44228");

        assertEquals("org.apache.logging.log4j:log4j-core · CVE-2021-44228", FindingScaTitleHelper.buildTitle(row));
    }

    @Test
    void vulnIdFromFingerprint_parsesScaFingerprint() {
        assertEquals("CVE-2021-44228",
                FindingScaTitleHelper.vulnIdFromFingerprint("sca|1|maven|log4j-core|CVE-2021-44228"));
        assertEquals("log4j-core",
                FindingScaTitleHelper.packageNameFromFingerprint("sca|1|maven|log4j-core|CVE-2021-44228"));
    }
}
