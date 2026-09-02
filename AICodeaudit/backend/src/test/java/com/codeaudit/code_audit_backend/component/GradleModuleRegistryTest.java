package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class GradleModuleRegistryTest {

    private final GradleModuleRegistry registry = new GradleModuleRegistry();

    @Test
    void ingest_parsesIncludeList() {
        String settings = "rootProject.name = 'demo'\n"
                + "include('api', ':service')\n"
                + "include ':nested:core'\n";
        registry.ingest(settings.getBytes());
        assertEquals("api", registry.resolveDirectory(":api"));
        assertEquals("service", registry.resolveDirectory(":service"));
        assertEquals("nested/core", registry.resolveDirectory(":nested:core"));
    }

    @Test
    void resolveDirectory_fallsBackToPathConvention() {
        assertEquals("modules/util", registry.resolveDirectory(":modules:util"));
    }

    @Test
    void normalizeProjectPath_addsLeadingColon() {
        assertEquals(":api", GradleModuleRegistry.normalizeProjectPath("api"));
    }
}
