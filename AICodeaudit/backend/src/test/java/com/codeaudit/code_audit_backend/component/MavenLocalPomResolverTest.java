package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class MavenLocalPomResolverTest {

    @Test
    void toRepositoryPath_buildsMavenLayout() {
        assertEquals(
                "org/springframework/boot/spring-boot-dependencies/2.7.0/spring-boot-dependencies-2.7.0.pom",
                MavenLocalPomResolver.toRepositoryPath(
                        "org.springframework.boot", "spring-boot-dependencies", "2.7.0"));
    }

    @Test
    void resolve_returnsNullWhenMissing() {
        assertNull(MavenLocalPomResolver.resolve("com.none", "missing", "9.9.9", null));
    }
}
