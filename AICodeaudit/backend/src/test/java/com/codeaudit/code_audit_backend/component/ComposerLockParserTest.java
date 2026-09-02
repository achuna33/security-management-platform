package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ComposerLockParserTest {

    private final ComposerLockParser parser = new ComposerLockParser();

    @Test
    void parse_extractsRuntimeAndDevPackages() {
        String lock = "{"
                + "\"packages\":[{\"name\":\"symfony/http-foundation\",\"version\":\"v6.3.0\"}],"
                + "\"packages-dev\":[{\"name\":\"phpunit/phpunit\",\"version\":\"9.6.0\"}]"
                + "}";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "composer.lock");
        assertEquals(2, deps.size());
        assertTrue(deps.stream().anyMatch(d ->
                "symfony/http-foundation".equals(d.getPackageName()) && "6.3.0".equals(d.getVersion())));
        assertTrue(deps.stream().anyMatch(d -> "test".equals(d.getScope())));
    }

    @Test
    void normalizeVersion_stripsLeadingV() {
        assertEquals("6.3.0", ComposerLockParser.normalizeVersion("v6.3.0"));
    }
}
