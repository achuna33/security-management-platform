package com.codeaudit.code_audit_backend.security;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * actuator 暴露面收敛回归（2026-10）：
 * exposure 仅 health/info/prometheus；health 详情（db/neo4j 组件状态等内部信息）
 * 仅授权可见（show-details=when-authorized），匿名探活只见总状态。
 */
class ActuatorExposureConfigTest {

    @Test
    void healthDetailsAreGatedBehindAuthorization() throws Exception {
        Path props = Paths.get("src/main/resources/application.properties");
        String text = new String(Files.readAllBytes(props), StandardCharsets.UTF_8);
        assertTrue(text.contains("management.endpoints.web.exposure.include=health,info,prometheus"),
                "暴露面必须收敛在 health/info/prometheus");
        assertTrue(text.contains("management.endpoint.health.show-details=when-authorized"),
                "健康详情必须仅授权可见");
        assertFalse(text.contains("management.endpoint.health.show-details=always"),
                "匿名可见全部组件详情的配置不得回归");
    }
}
