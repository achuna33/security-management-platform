package com.codeaudit.code_audit_backend.audit.ai.supplement;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SupplementInDifyPolicyTest {

    @Test
    void defaultGlobalOff_emptyAllowlist_disabled() {
        SupplementInDifyPolicy policy = policy(false, "");
        assertFalse(policy.isGloballyEnabled());
        assertFalse(policy.hasProjectAllowlist());
        assertFalse(policy.isEnabled(12L));
        assertFalse(policy.isEnabled(null));
    }

    @Test
    void globalOn_enablesAllProjects() {
        SupplementInDifyPolicy policy = policy(true, "12");
        assertTrue(policy.isEnabled(12L));
        assertTrue(policy.isEnabled(999L));
        assertTrue(policy.isEnabled(null));
    }

    @Test
    void globalOff_allowlistGraysOnlyListedProjects() {
        SupplementInDifyPolicy policy = policy(false, "12, 34, bad,");
        assertTrue(policy.hasProjectAllowlist());
        assertTrue(policy.isEnabled(12L));
        assertTrue(policy.isEnabled(34L));
        assertFalse(policy.isEnabled(99L));
        assertEquals(2, policy.parseAllowlist().size());
    }

    private static SupplementInDifyPolicy policy(boolean global, String ids) {
        SupplementInDifyPolicy policy = new SupplementInDifyPolicy();
        policy.setGlobalEnabledForTests(global);
        policy.setProjectIdsRawForTests(ids);
        return policy;
    }
}
