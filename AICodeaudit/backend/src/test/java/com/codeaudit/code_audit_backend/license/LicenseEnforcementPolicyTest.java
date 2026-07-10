package com.codeaudit.code_audit_backend.license;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LicenseEnforcementPolicyTest {

    @Test
    void dockerProfileAlwaysEnforcesEvenWhenPropertyDisabled() {
        LicenseProperties props = new LicenseProperties();
        props.setEnforcementEnabled(false);
        props.setAllowDisableInDev(true);
        props.setBootstrapSecret("bootstrap-secret-long-enough");

        MockEnvironment env = new MockEnvironment();
        env.setActiveProfiles("docker");

        LicenseEnforcementPolicy policy = new LicenseEnforcementPolicy(props, env);
        assertThrows(IllegalStateException.class, policy::validateConfiguration);
        assertTrue(policy.mustEnforceLicense());
    }

    @Test
    void dockerProfileAllowsMissingBootstrapSecret() {
        LicenseProperties props = new LicenseProperties();
        props.setEnforcementEnabled(true);

        MockEnvironment env = new MockEnvironment();
        env.setActiveProfiles("docker");

        LicenseEnforcementPolicy policy = new LicenseEnforcementPolicy(props, env);
        policy.validateConfiguration();
        assertTrue(policy.mustEnforceLicense());
    }

    @Test
    void devBypassRequiresAllowDisableFlag() {
        LicenseProperties props = new LicenseProperties();
        props.setEnforcementEnabled(false);
        props.setAllowDisableInDev(false);

        LicenseEnforcementPolicy policy = new LicenseEnforcementPolicy(props, new MockEnvironment());
        policy.validateConfiguration();
        assertTrue(policy.isEnforcementActive());
    }

    @Test
    void devBypassWhenExplicitlyAllowed() {
        LicenseProperties props = new LicenseProperties();
        props.setEnforcementEnabled(false);
        props.setAllowDisableInDev(true);

        LicenseEnforcementPolicy policy = new LicenseEnforcementPolicy(props, new MockEnvironment());
        policy.validateConfiguration();
        assertFalse(policy.isEnforcementActive());
    }

    @Test
    void prodProfileMustEnforce() {
        LicenseProperties props = new LicenseProperties();
        props.setEnforcementEnabled(true);

        MockEnvironment env = new MockEnvironment();
        env.setActiveProfiles("prod");

        LicenseEnforcementPolicy policy = new LicenseEnforcementPolicy(props, env);
        policy.validateConfiguration();
        assertTrue(policy.mustEnforceLicense());
        assertTrue(policy.isEnforcementActive());
    }
}
