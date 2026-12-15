package com.codeaudit.code_audit_backend;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 应用自己管账号与口令（users 表 + JWT），不使用 Spring Boot 的默认内存用户：
 * 那个用户与业务账号体系无关，却会在每次启动时往日志里打一行自动生成的口令。
 */
class DefaultUserNotAutoConfiguredTest {

    @Test
    void defaultInMemoryUserAutoConfigurationIsExcluded() {
        SpringBootApplication annotation =
                CodeAuditBackendApplication.class.getAnnotation(SpringBootApplication.class);

        assertNotNull(annotation);
        assertTrue(Arrays.asList(annotation.exclude()).contains(UserDetailsServiceAutoConfiguration.class),
                "应排除 UserDetailsServiceAutoConfiguration");
    }
}
