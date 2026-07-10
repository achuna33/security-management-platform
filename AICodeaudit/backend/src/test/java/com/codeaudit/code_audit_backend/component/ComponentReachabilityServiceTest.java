package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class ComponentReachabilityServiceTest {

    @Test
    void packagePrefix_extractsMavenGroupId() {
        assertEquals("org.apache.logging.log4j",
                ComponentReachabilityService.packagePrefix("Maven", "org.apache.logging.log4j:log4j-core"));
    }

    @Test
    void packagePrefix_returnsNullForNpm() {
        assertNull(ComponentReachabilityService.packagePrefix("npm", "lodash"));
    }
}
