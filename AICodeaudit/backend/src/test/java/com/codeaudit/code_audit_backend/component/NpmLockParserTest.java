package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NpmLockParserTest {

    private final NpmLockParser parser = new NpmLockParser();

    @Test
    void parseLockV2_extractsPackages() {
        String lock = "{"
                + "\"lockfileVersion\": 2,"
                + "\"packages\": {"
                + "\"\": { \"name\": \"demo-app\" },"
                + "\"node_modules/lodash\": { \"version\": \"4.17.21\" },"
                + "\"node_modules/@babel/core\": { \"version\": \"7.24.0\", \"name\": \"@babel/core\" }"
                + "}"
                + "}";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "package-lock.json");
        assertEquals(2, deps.size());
        assertTrue(deps.stream().anyMatch(d -> "lodash".equals(d.getPackageName()) && "4.17.21".equals(d.getVersion())));
        assertTrue(deps.stream().anyMatch(d -> "@babel/core".equals(d.getPackageName()) && "7.24.0".equals(d.getVersion())));
        assertTrue(deps.stream().allMatch(d -> "npm".equals(d.getEcosystem())));
        assertTrue(deps.stream().allMatch(d -> "lock".equals(d.getResolutionSource())));
    }

    @Test
    void pathToPackageName_handlesScopedPackage() {
        assertEquals("@babel/core", NpmLockParser.pathToPackageName("node_modules/@babel/core"));
        assertEquals("lodash", NpmLockParser.pathToPackageName("node_modules/lodash"));
    }

    @Test
    void parseLockV1_extractsNestedDependencies() {
        String lock = "{"
                + "\"dependencies\": {"
                + "\"express\": {"
                + "\"version\": \"4.18.2\","
                + "\"dependencies\": {"
                + "\"accepts\": { \"version\": \"1.3.8\" }"
                + "}"
                + "}"
                + "}"
                + "}";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "package-lock.json");
        assertEquals(2, deps.size());
        assertTrue(deps.stream().anyMatch(d -> "express".equals(d.getPackageName())));
        assertTrue(deps.stream().anyMatch(d -> "accepts".equals(d.getPackageName())));
    }
}
