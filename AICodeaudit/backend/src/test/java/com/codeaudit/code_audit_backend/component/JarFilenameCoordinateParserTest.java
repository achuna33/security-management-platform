package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class JarFilenameCoordinateParserTest {

    @Test
    void tryParseFromFilename_extractsArtifactAndVersion() {
        ResolvedDependency dep = JarFilenameCoordinateParser.tryParseFromFilename(
                "WEB-INF/lib/log4j-core-2.14.1.jar");
        assertEquals("log4j-core", dep.getPackageName());
        assertEquals("2.14.1", dep.getVersion());
        assertEquals("low", dep.getResolutionConfidence());
    }

    @Test
    void tryParseFromFilename_handlesSpringArtifact() {
        ResolvedDependency dep = JarFilenameCoordinateParser.tryParseFromFilename(
                "lib/spring-core-5.3.21.jar");
        assertEquals("spring-core", dep.getPackageName());
        assertEquals("5.3.21", dep.getVersion());
    }

    @Test
    void tryParseFromFilename_keepsArtifactWhenVersionMissing() {
        ResolvedDependency dep = JarFilenameCoordinateParser.tryParseFromFilename(
                "WEB-INF/lib/activation.jar");
        assertEquals("activation", dep.getPackageName());
        assertEquals("", dep.getVersion());
        assertEquals(false, dep.isVersionResolved());
    }

    @Test
    void extractVersion_returnsNullForInvalidName() {
        assertNull(JarFilenameCoordinateParser.extractVersion("mylib"));
    }
}
