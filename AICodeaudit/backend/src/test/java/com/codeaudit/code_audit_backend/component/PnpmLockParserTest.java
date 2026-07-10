package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PnpmLockParserTest {

    private final PnpmLockParser parser = new PnpmLockParser();

    @Test
    void parse_extractsPackageFromPackagesSection() {
        String lock = "lockfileVersion: '6.0'\n\n"
                + "packages:\n"
                + "  /lodash/4.17.21:\n"
                + "    resolution: {integrity: sha512-abc}\n";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "pnpm-lock.yaml");
        assertEquals(1, deps.size());
        assertEquals("lodash", deps.get(0).getPackageName());
        assertEquals("4.17.21", deps.get(0).getVersion());
        assertEquals(EcosystemNormalizer.NPM, deps.get(0).getEcosystem());
    }

    @Test
    void parse_extractsScopedPackage() {
        String lock = "packages:\n"
                + "  /@babel/core/7.22.0:\n"
                + "    resolution: {integrity: sha512-abc}\n";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "pnpm-lock.yaml");
        assertEquals(1, deps.size());
        assertEquals("@babel/core", deps.get(0).getPackageName());
    }

    @Test
    void stripPeer_removesPeerSuffix() {
        assertEquals("4.17.21", PnpmLockParser.stripPeer("4.17.21(peer)"));
    }
}
