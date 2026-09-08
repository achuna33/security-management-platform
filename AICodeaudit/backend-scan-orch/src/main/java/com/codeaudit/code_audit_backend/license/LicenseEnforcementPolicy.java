package com.codeaudit.code_audit_backend.license;

import com.codeaudit.code_audit_backend.config.BootstrapProfiles;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;

/**
 * 判定是否启用 License 拦截。生产部署（profile / 环境变量）下不可关闭。
 */
@Component
public class LicenseEnforcementPolicy {

    private static final Logger log = LoggerFactory.getLogger(LicenseEnforcementPolicy.class);
    private final LicenseProperties properties;
    private final Environment environment;

    public LicenseEnforcementPolicy(LicenseProperties properties, Environment environment) {
        this.properties = properties;
        this.environment = environment;
    }

    @PostConstruct
    public void validateConfiguration() {
        if (mustEnforceLicense() && !properties.isEnforcementEnabled()) {
            throw new IllegalStateException(
                    "生产环境禁止关闭 License 校验：请设置 license.enforcement.enabled=true，"
                            + "并移除 application-local 等文件中的禁用项；"
                            + "Docker 部署请使用 SPRING_PROFILES_ACTIVE=docker。");
        }
        if (mustEnforceLicense() && properties.isAllowDisableInDev()) {
            log.warn("license.enforcement.allow-disable-in-dev 在生产环境无效，License 仍将强制校验");
        }
        if (!properties.isEnforcementEnabled() && properties.isAllowDisableInDev() && !mustEnforceLicense()) {
            log.warn("License 校验已关闭（仅适用于本地开发，禁止用于生产/Docker）");
        }
    }

    /**
     * @return true 表示须校验 License（未激活时拦截 API）
     */
    public boolean isEnforcementActive() {
        if (mustEnforceLicense()) {
            return true;
        }
        if (properties.isEnforcementEnabled()) {
            return true;
        }
        return !properties.isAllowDisableInDev();
    }

    /**
     * 生产类部署：Spring profile、显式环境变量或部署模式标记。
     */
    boolean mustEnforceLicense() {
        if (BootstrapProfiles.isProductionLike(environment)) {
            return true;
        }
        if (isTruthyEnv(System.getenv("LICENSE_ENFORCEMENT"))) {
            return true;
        }
        String mode = System.getenv("AICODEAUDIT_DEPLOYMENT_MODE");
        if (!StringUtils.hasText(mode)) {
            return false;
        }
        String normalized = mode.trim().toLowerCase();
        return "production".equals(normalized)
                || "prod".equals(normalized)
                || "docker".equals(normalized);
    }

    private static boolean isTruthyEnv(String value) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        String v = value.trim().toLowerCase();
        return "true".equals(v) || "1".equals(v) || "yes".equals(v) || "on".equals(v);
    }
}
