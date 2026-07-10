package com.codeaudit.code_audit_backend.license;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "license")
public class LicenseProperties {

    private boolean enforcementEnabled = true;

    /**
     * 仅本地开发：须与 {@link #enforcementEnabled}=false 同时设置才能跳过 License。
     * Docker/生产 profile 或 LICENSE_ENFORCEMENT 下无效。
     */
    private boolean allowDisableInDev = false;

    private String publicKeyPath = "classpath:license/public.pem";
    private int warningDaysBeforeExpiry = 30;
    private long revalidateIntervalMs = 300000L;
    private long clockRollbackToleranceMs = 300000L;
    private int bootstrapUploadRateLimitPerHour = 10;
    private String bootstrapSecret = "";

    public boolean isEnforcementEnabled() {
        return enforcementEnabled;
    }

    public void setEnforcementEnabled(boolean enforcementEnabled) {
        this.enforcementEnabled = enforcementEnabled;
    }

    public boolean isAllowDisableInDev() {
        return allowDisableInDev;
    }

    public void setAllowDisableInDev(boolean allowDisableInDev) {
        this.allowDisableInDev = allowDisableInDev;
    }

    public String getPublicKeyPath() {
        return publicKeyPath;
    }

    public void setPublicKeyPath(String publicKeyPath) {
        this.publicKeyPath = publicKeyPath;
    }

    public int getWarningDaysBeforeExpiry() {
        return warningDaysBeforeExpiry;
    }

    public void setWarningDaysBeforeExpiry(int warningDaysBeforeExpiry) {
        this.warningDaysBeforeExpiry = warningDaysBeforeExpiry;
    }

    public long getRevalidateIntervalMs() {
        return revalidateIntervalMs;
    }

    public void setRevalidateIntervalMs(long revalidateIntervalMs) {
        this.revalidateIntervalMs = revalidateIntervalMs;
    }

    public long getClockRollbackToleranceMs() {
        return clockRollbackToleranceMs;
    }

    public void setClockRollbackToleranceMs(long clockRollbackToleranceMs) {
        this.clockRollbackToleranceMs = clockRollbackToleranceMs;
    }

    public int getBootstrapUploadRateLimitPerHour() {
        return bootstrapUploadRateLimitPerHour;
    }

    public void setBootstrapUploadRateLimitPerHour(int bootstrapUploadRateLimitPerHour) {
        this.bootstrapUploadRateLimitPerHour = bootstrapUploadRateLimitPerHour;
    }

    public String getBootstrapSecret() {
        return bootstrapSecret;
    }

    public void setBootstrapSecret(String bootstrapSecret) {
        this.bootstrapSecret = bootstrapSecret;
    }
}
