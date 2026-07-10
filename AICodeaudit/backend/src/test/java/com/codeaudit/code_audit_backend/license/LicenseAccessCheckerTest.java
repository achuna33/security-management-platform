package com.codeaudit.code_audit_backend.license;

import com.codeaudit.code_audit_backend.license.core.LicensePayload;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LicenseAccessCheckerTest {

    @Test
    void blocksExpiredLicenseOnApiAccess() {
        LicenseProperties props = new LicenseProperties();
        props.setBootstrapSecret("bootstrap-secret-long-enough");
        LicenseStateHolder holder = new LicenseStateHolder();
        LicensePayload payload = new LicensePayload();
        payload.setLicenseId("L-1");
        payload.setProduct("AICodeaudit");
        payload.setExpiresAt(Instant.now().minus(1, ChronoUnit.HOURS).toString());
        holder.updateFromVerification(LicenseVerifyResult.ok(payload), "hash", Instant.now());

        MockEnvironment env = new MockEnvironment();
        env.setActiveProfiles("docker");
        LicenseEnforcementPolicy policy = new LicenseEnforcementPolicy(props, env);
        policy.validateConfiguration();

        LicenseAccessChecker checker = new LicenseAccessChecker(policy, holder, props, null);
        assertFalse(checker.isApiAccessAllowed());
    }

    @Test
    void allowsValidLicenseOnApiAccess() {
        LicenseProperties props = new LicenseProperties();
        props.setBootstrapSecret("bootstrap-secret-long-enough");
        LicenseStateHolder holder = new LicenseStateHolder();
        LicensePayload payload = new LicensePayload();
        payload.setLicenseId("L-2");
        payload.setProduct("AICodeaudit");
        payload.setExpiresAt(Instant.now().plus(30, ChronoUnit.DAYS).toString());
        holder.updateFromVerification(LicenseVerifyResult.ok(payload), "hash", Instant.now());

        MockEnvironment env = new MockEnvironment();
        env.setActiveProfiles("docker");
        LicenseEnforcementPolicy policy = new LicenseEnforcementPolicy(props, env);
        policy.validateConfiguration();

        LicenseAccessChecker checker = new LicenseAccessChecker(policy, holder, props, null);
        assertTrue(checker.isApiAccessAllowed());
    }
}
