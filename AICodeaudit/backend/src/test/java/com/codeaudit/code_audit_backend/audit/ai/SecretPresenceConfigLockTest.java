package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-222：秘密存在性范式配置默认锁（EvidenceGuardTest.configDefaultsKeepGuardEnabled 手法）——
 * @Value 兜底 false（零漂移），主配置/docker profile 显式 true 启用；
 * 锁防止后续配置整理时误关。
 */
class SecretPresenceConfigLockTest {

    @Test
    void 主配置默认开启事实注入与工具面() throws Exception {
        Path mainProps = Paths.get("src/main/resources/application.properties");
        String main = new String(Files.readAllBytes(mainProps), StandardCharsets.UTF_8);
        assertTrue(main.contains("ai.audit.secret-presence.facts-injection-enabled=true"),
                "秘密真实度事实注入默认必须开启（@Value 兜底 false，主配置显式 true）");
        assertTrue(main.contains("ai.audit.secret-paradigm-tools.enabled=true"),
                "秘密范式工具面默认必须开启（@Value 兜底 false，主配置显式 true）");
    }

    @Test
    void dockerProfile默认与主配置对齐() throws Exception {
        Path dockerProps = Paths.get("src/main/resources/application-docker.properties");
        String docker = new String(Files.readAllBytes(dockerProps), StandardCharsets.UTF_8);
        assertTrue(docker.contains("${AI_AUDIT_SECRET_FACTS_INJECTION_ENABLED:true}"),
                "docker profile 事实注入默认必须开启（env 未设时）");
        assertTrue(docker.contains("${AI_AUDIT_SECRET_PARADIGM_TOOLS_ENABLED:true}"),
                "docker profile 工具面默认必须开启（env 未设时）");
    }
}
