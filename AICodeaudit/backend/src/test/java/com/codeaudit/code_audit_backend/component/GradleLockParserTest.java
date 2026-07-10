package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GradleLockParserTest {

    private final GradleLockParser parser = new GradleLockParser();

    @Test
    void parse_extractsMavenCoordinatesFromLockfile() {
        String lock = "# Gradle lock\n"
                + "org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\n"
                + "junit:junit:4.13.2=testCompileClasspath\n";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "gradle.lockfile");
        assertEquals(2, deps.size());
        assertTrue(deps.stream().anyMatch(d ->
                "org.apache.logging.log4j:log4j-core".equals(d.getPackageName())
                        && "2.14.1".equals(d.getVersion())
                        && "runtime".equals(d.getScope())));
        assertTrue(deps.stream().anyMatch(d ->
                "junit:junit".equals(d.getPackageName()) && "test".equals(d.getScope())));
    }

    @Test
    void mapScope_recognizesTestConfiguration() {
        assertEquals("test", GradleLockParser.mapScope("testCompileClasspath"));
        assertEquals("runtime", GradleLockParser.mapScope("compileClasspath"));
    }
}
