package com.codeaudit.code_audit_backend.engine;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Component
public class EngineRegistryStartupValidator implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(EngineRegistryStartupValidator.class);

    public static final String EMPTY_TOKEN_FAIL_FAST =
            "engine.registry.enabled=true requires a non-empty engine.registry.heartbeat-token";

    private final EngineRegistryProperties properties;

    public EngineRegistryStartupValidator(EngineRegistryProperties properties) {
        this.properties = properties;
    }

    @Override
    public void run(ApplicationArguments args) {
        validate(properties);
    }

    /**
     * Shipped startup check. Empty token never admits traffic (filter 401).
     * When enabled and fail-fast is on, refuse to boot.
     */
    public static void validate(EngineRegistryProperties properties) {
        boolean tokenPresent = StringUtils.hasText(properties.getHeartbeatToken());
        if (!tokenPresent) {
            log.warn("engine.registry.heartbeat-token is empty; POST /internal/engine-heartbeat will return 401");
        }
        if (properties.isEnabled() && !tokenPresent && properties.isFailFastOnEmptyToken()) {
            throw new IllegalStateException(EMPTY_TOKEN_FAIL_FAST);
        }
        if (!properties.isEnabled()) {
            log.warn("engine.registry.enabled=false; heartbeat ingest returns 503");
        }
    }
}
