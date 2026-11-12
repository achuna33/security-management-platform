package com.codeaudit.code_audit_backend.engine;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * O-02：动态路由与安装命令的出厂默认钉死。路由默认全 static（零行为变化），
 * 安装命令默认启用、包目录/保留期取安全默认。
 */
class EngineRoutingInstallFactoryDefaultsTest {

    @Test
    void routingDefaultsToAllStatic() throws Exception {
        Map<String, String> props = load(resolve("backend/src/main/resources/application.properties"));
        assertEquals("", defaultOf(props.get("engine.routing.modes")),
                "engine.routing.modes 出厂必须为空（全部走静态 endpoint）");
    }

    @Test
    void installDefaultsStaySafe() throws Exception {
        Map<String, String> props = load(resolve("backend/src/main/resources/application.properties"));
        assertTrue(defaultTrue(props.get("engine.install.enabled")));
        assertEquals("./engine-dist", defaultOf(props.get("engine.install.dist-dir")));
        assertEquals("1440", defaultOf(props.get("engine.install.token-ttl-minutes")));
        assertEquals("", defaultOf(props.get("engine.install.advertised-base-url")));
        assertEquals("0", defaultOf(props.get("engine.registry.instance-retention-days")),
                "离线实例默认永久保留，自动清理需显式开启");
    }

    private static String defaultOf(String value) {
        // 形如 ${ENGINE_ROUTING_MODES:} → 取冒号后的默认；无占位则原样
        if (value == null) {
            return "";
        }
        String text = value.trim();
        if (text.startsWith("${") && text.endsWith("}")) {
            int colon = text.indexOf(':');
            return colon >= 0 ? text.substring(colon + 1, text.length() - 1) : "";
        }
        return text;
    }

    private static boolean defaultTrue(String value) {
        return "true".equalsIgnoreCase(defaultOf(value)) || "1".equals(defaultOf(value));
    }

    private static Map<String, String> load(Path file) throws IOException {
        Map<String, String> map = new LinkedHashMap<String, String>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            String text = line.trim();
            if (text.isEmpty() || text.startsWith("#")) {
                continue;
            }
            int eq = text.indexOf('=');
            if (eq > 0) {
                map.put(text.substring(0, eq).trim(), text.substring(eq + 1).trim());
            }
        }
        return map;
    }

    private static Path resolve(String relative) {
        Path working = Paths.get("").toAbsolutePath();
        Path candidate = working.resolve(relative);
        if (Files.exists(candidate)) {
            return candidate;
        }
        return working.getParent() == null ? candidate : working.getParent().resolve(relative);
    }
}
