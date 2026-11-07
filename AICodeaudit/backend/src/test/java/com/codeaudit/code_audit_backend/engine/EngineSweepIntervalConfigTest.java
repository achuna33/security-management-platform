package com.codeaudit.code_audit_backend.engine;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * sweep 周期单源配置回归：EngineRegistrySweeper 的 @Scheduled 读
 * engine.registry.sweep-interval-ms，该键必须由 sweep-interval-seconds
 * 派生，否则 ENGINE_REGISTRY_SWEEP_INTERVAL_SECONDS 形同虚设（配置漂移，
 * 同 JAVA_DEEP_WORKER_ENABLED 教训）。
 */
class EngineSweepIntervalConfigTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withInitializer(new ConfigDataApplicationContextInitializer());

    @Test
    void sweepIntervalMsDerivesFromSecondsKey() {
        runner.withPropertyValues("ENGINE_REGISTRY_SWEEP_INTERVAL_SECONDS=7")
                .run(context -> {
                    assertThat(context.getEnvironment()
                            .getProperty("engine.registry.sweep-interval-seconds"))
                            .isEqualTo("7");
                    assertThat(context.getEnvironment()
                            .getProperty("engine.registry.sweep-interval-ms"))
                            .isEqualTo("7000");
                });
    }

    @Test
    void sweepIntervalDefaultsStayConsistent() {
        runner.run(context -> {
            assertThat(context.getEnvironment()
                    .getProperty("engine.registry.sweep-interval-seconds"))
                    .isEqualTo("30");
            assertThat(context.getEnvironment()
                    .getProperty("engine.registry.sweep-interval-ms"))
                    .isEqualTo("30000");
        });
    }
}
