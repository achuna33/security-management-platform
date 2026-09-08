package com.codeaudit.code_audit_backend.config;

import org.springframework.core.env.Environment;

import java.util.Arrays;

/** 区分本地开发 vs Docker/生产类 Spring profile。 */
public final class BootstrapProfiles {

    private BootstrapProfiles() {
    }

    public static boolean isProductionLike(Environment environment) {
        if (environment == null) {
            return false;
        }
        return Arrays.stream(environment.getActiveProfiles())
                .anyMatch(BootstrapProfiles::isProductionLikeProfileName);
    }

    public static boolean isProductionLikeProfileName(String profile) {
        if (profile == null) {
            return false;
        }
        String p = profile.trim().toLowerCase();
        return "docker".equals(p) || "prod".equals(p) || "production".equals(p);
    }
}
