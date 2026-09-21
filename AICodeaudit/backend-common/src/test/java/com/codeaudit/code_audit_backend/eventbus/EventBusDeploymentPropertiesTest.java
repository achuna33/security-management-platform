package com.codeaudit.code_audit_backend.eventbus;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.mock.env.MockEnvironment;
import org.yaml.snakeyaml.Yaml;

class EventBusDeploymentPropertiesTest {

    @Test
    @SuppressWarnings("unchecked")
    void redisOverlayShouldEnableAllConfiguredPublishers() throws Exception {
        Path overlay = Paths.get(System.getProperty("basedir", "."), "..", "docker-compose.redis.yml");
        Map<String, Object> document;
        try (Reader reader = Files.newBufferedReader(overlay, StandardCharsets.UTF_8)) {
            document = new Yaml().load(reader);
        }
        Map<String, Object> services = (Map<String, Object>) document.get("services");
        Map<String, Object> backend = (Map<String, Object>) services.get("backend");
        Map<String, Object> variables = (Map<String, Object>) backend.get("environment");
        MockEnvironment environment = new MockEnvironment();
        environment.getPropertySources().addFirst(new SystemEnvironmentPropertySource("redis-overlay", variables));

        EventBusProperties properties = Binder.get(environment)
                .bind("audit.eventbus", Bindable.of(EventBusProperties.class)).get();

        assertTrue(properties.isEnabled());
        assertTrue(properties.isScanRequestedDualPublish(), "overlay 应启用扫描请求事件");
        assertTrue(properties.isScanCompletedDualPublish());
        assertTrue(properties.isFindingConfirmedDualPublish());
        assertTrue(properties.isAuditCompletedDualPublish());
        assertTrue(properties.isScaCompletedDualPublish());
        assertTrue(properties.isArtifactStoredDualPublish());
    }
}
