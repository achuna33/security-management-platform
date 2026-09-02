package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PoetryLockParserTest {

    private final PoetryLockParser parser = new PoetryLockParser();

    @Test
    void parse_extractsPackages() {
        String lock = "[[package]]\n"
                + "name = \"requests\"\n"
                + "version = \"2.28.1\"\n"
                + "description = \"HTTP library\"\n\n"
                + "[[package]]\n"
                + "name = \"urllib3\"\n"
                + "version = \"1.26.15\"\n";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "poetry.lock");
        assertEquals(2, deps.size());
        assertTrue(deps.stream().anyMatch(d -> "requests".equals(d.getPackageName()) && "2.28.1".equals(d.getVersion())));
        assertEquals(EcosystemNormalizer.PYPI, deps.get(0).getEcosystem());
    }
}
