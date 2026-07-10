package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class BunLockParserTest {

    private final BunLockParser parser = new BunLockParser();

    @Test
    void parse_extractsPackagesObjectFormat() {
        String lock = "{"
                + "  \"lockfileVersion\": 1,"
                + "  \"packages\": {"
                + "    \"lodash\": [\"lodash@4.17.21\", {}, \"sha512-abc\"]"
                + "  }"
                + "}";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "bun.lock");
        assertEquals(1, deps.size());
        assertEquals("lodash", deps.get(0).getPackageName());
        assertEquals("4.17.21", deps.get(0).getVersion());
    }

    @Test
    void parse_extractsPackagesArrayFormat() {
        String lock = "{"
                + "  \"packages\": ["
                + "    [\"express@4.21.2\", {}, \"sha512-def\"]"
                + "  ]"
                + "}";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "bun.lock");
        assertEquals(1, deps.size());
        assertEquals("express", deps.get(0).getPackageName());
    }

    @Test
    void parse_supportsJsoncComments() {
        String lock = "// bun.lock\n"
                + "{\n"
                + "  \"packages\": {\n"
                + "    \"axios\": [\"axios@1.6.0\", {}]\n"
                + "  },\n"
                + "}\n";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "bun.lock");
        assertEquals(1, deps.size());
        assertEquals("axios", deps.get(0).getPackageName());
    }

    @Test
    void parseAtRef_parsesScopedPackage() {
        BunLockParser.PackageRef ref = BunLockParser.parseAtRef("@babel/core@7.22.0");
        assertEquals("@babel/core", ref.name);
        assertEquals("7.22.0", ref.version);
    }

    @Test
    void parseAtRef_skipsGitHubSource() {
        assertNull(BunLockParser.parseAtRef("uWebSockets.js@github:uNetworking/uWebSockets.js#6609a88"));
    }
}
