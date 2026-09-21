package com.codeaudit.code_audit_backend.analysis.php;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * scan-orchestrator 出厂 PHP worker 键与单体 backend 对齐，避免微服务路径静默正则降级。
 */
class PhpWorkerSettingsParityTest {

    private static final List<String> REQUIRED_KEYS = Arrays.asList(
            "analysis.php.worker.enabled",
            "analysis.php.worker.command",
            "analysis.php.worker.script-path",
            "analysis.php.worker.http-enabled",
            "analysis.php.worker.facts-sharding",
            "analysis.php.worker.http-base-url",
            "analysis.php.worker.framework-cve-enabled"
    );

    @Test
    void scanOrchAppShipsPhpWorkerEnablementEquivalentToBackend() throws Exception {
        Map<String, String> backend = loadPhpWorkerKeys(resolve(
                "backend/src/main/resources/application.properties"));
        Map<String, String> orch = loadPhpWorkerKeys(resolve(
                "backend-scan-orch-app/src/main/resources/application.properties"));
        for (String key : REQUIRED_KEYS) {
            assertTrue(backend.containsKey(key), "backend 缺少 " + key);
            assertTrue(orch.containsKey(key), "scan-orch-app 缺少 " + key);
        }
        assertTrue(defaultTrue(backend.get("analysis.php.worker.enabled")),
                "backend PHP worker 出厂应启用");
        assertTrue(defaultTrue(orch.get("analysis.php.worker.enabled")),
                "scan-orch-app PHP worker 出厂应启用");
        assertFalse(defaultTrue(backend.get("analysis.php.worker.http-enabled")),
                "backend HTTP worker 全局默认应关闭");
        assertFalse(defaultTrue(orch.get("analysis.php.worker.http-enabled")),
                "scan-orch-app HTTP worker 全局默认应关闭");
        assertTrue(defaultTrue(backend.get("analysis.php.worker.framework-cve-enabled")),
                "backend ThinkPHP 调度器签名出厂应启用");
        assertTrue(defaultTrue(orch.get("analysis.php.worker.framework-cve-enabled")),
                "scan-orch-app ThinkPHP 调度器签名出厂应启用");
        assertEquals(
                defaultTrue(backend.get("analysis.php.worker.enabled")),
                defaultTrue(orch.get("analysis.php.worker.enabled")));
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
        throw new IllegalStateException("找不到配置文件: " + relativeFromAicodeaudit
                + " cwd=" + moduleDir);
    }

    private static Map<String, String> loadPhpWorkerKeys(Path file) throws Exception {
        Map<String, String> keys = new LinkedHashMap<String, String>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            int eq = trimmed.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String key = trimmed.substring(0, eq).trim();
            if (key.startsWith("analysis.php.worker.")) {
                keys.put(key, trimmed.substring(eq + 1).trim());
            }
        }
        return keys;
    }

    /** true / ${ENV:true} → true；false / ${ENV:false} → false。 */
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
