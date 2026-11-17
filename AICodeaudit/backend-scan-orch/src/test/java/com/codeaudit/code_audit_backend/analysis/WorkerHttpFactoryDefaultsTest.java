package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * O-01：HTTP worker 出厂关闭；backend 与 scan-orch-app 对齐。
 */
class WorkerHttpFactoryDefaultsTest {

    @Test
    void httpWorkersStayOffInFactoryProperties() throws Exception {
        Map<String, String> backend = load(resolve("backend/src/main/resources/application.properties"));
        Map<String, String> orch = load(resolve(
                "backend-scan-orch-app/src/main/resources/application.properties"));

        assertFalse(defaultTrue(backend.get("analysis.php.worker.http-enabled")));
        assertFalse(defaultTrue(orch.get("analysis.php.worker.http-enabled")));
        assertFalse(defaultTrue(backend.get("analysis.node.worker.http-enabled")));
        assertFalse(defaultTrue(orch.get("analysis.node.worker.http-enabled")));
        assertFalse(defaultTrue(backend.get("analysis.csharp.worker.http-enabled")));
        assertFalse(defaultTrue(orch.get("analysis.csharp.worker.http-enabled")));
        assertFalse(defaultTrue(backend.get("analysis.python.worker.http-enabled")));
        assertFalse(defaultTrue(orch.get("analysis.python.worker.http-enabled")));
        assertFalse(defaultTrue(backend.get("analysis.cpp.worker.http-enabled")));
        assertFalse(defaultTrue(orch.get("analysis.cpp.worker.http-enabled")));
        assertFalse(defaultTrue(backend.get("analysis.java-deep.worker.enabled")));
        assertFalse(defaultTrue(orch.get("analysis.java-deep.worker.enabled")));
        assertTrue(defaultTrue(backend.get("analysis.go-deep.worker.enabled")),
                "Go 出厂外置（与单体一致）");
        assertTrue(defaultTrue(orch.get("analysis.go-deep.worker.enabled")));
    }

    private static Path resolve(String relativeFromAicodeaudit) {
        Path moduleDir = Paths.get("").toAbsolutePath().normalize();
        Path candidate = moduleDir.resolve("../" + relativeFromAicodeaudit).normalize();
        if (Files.isRegularFile(candidate)) {
            return candidate;
        }
        Path fromRepo = moduleDir.resolve("AICodeaudit/" + relativeFromAicodeaudit).normalize();
        if (Files.isRegularFile(fromRepo)) {
            return fromRepo;
        }
        throw new IllegalStateException("找不到配置文件: " + relativeFromAicodeaudit);
    }

    private static Map<String, String> load(Path file) throws Exception {
        Map<String, String> keys = new LinkedHashMap<String, String>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.indexOf('=') <= 0) {
                continue;
            }
            int eq = trimmed.indexOf('=');
            keys.put(trimmed.substring(0, eq).trim(), trimmed.substring(eq + 1).trim());
        }
        return keys;
    }

    private static boolean defaultTrue(String raw) {
        if (raw == null) {
            return false;
        }
        String value = raw;
        int colon = value.lastIndexOf(':');
        int brace = value.lastIndexOf('}');
        if (value.startsWith("${") && colon > 0 && brace > colon) {
            value = value.substring(colon + 1, brace);
        }
        return "true".equalsIgnoreCase(value);
    }
}
