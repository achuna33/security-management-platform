package com.codeaudit.code_audit_backend.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.data.jpa.repository.config.EnableJpaAuditing;

/**
 * JPA审计配置类，用于启用Spring Data JPA的审计功能
 * 审计功能可以自动填充@CreatedDate、@LastModifiedDate等字段
 */
@Configuration
@EnableJpaAuditing
public class JpaAuditingConfig {
}
