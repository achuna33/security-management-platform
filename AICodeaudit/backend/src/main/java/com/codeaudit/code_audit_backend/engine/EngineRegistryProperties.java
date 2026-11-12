package com.codeaudit.code_audit_backend.engine;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

@Component
@ConfigurationProperties(prefix = "engine.registry")
public class EngineRegistryProperties {

    /**
     * Default external engines plus AI family (go-audit-server reports AI_MEM).
     */
    public static final String DEFAULT_ALLOWED_CODES =
            "JAVA_DEEP,GO_DEEP,PHP_SAST,NODE_SAST,CSHARP_SAST,PYTHON_SAST,AI_MEM";

    private boolean enabled = true;
    private String heartbeatToken = "";
    private int offlineThresholdSeconds = 45;
    private int sweepIntervalSeconds = 30;
    private String allowedCodes = DEFAULT_ALLOWED_CODES;
    private boolean trustedProxy = false;
    private int eventRetentionDays = 90;
    private int heartbeatIntervalSeconds = 15;
    private int maxBodyBytes = 4096;
    private boolean healthProbeEnabled = true;
    private int healthProbeTimeoutMillis = 2000;
    /**
     * 离线实例记录自动清理保留天数（0=永久保留；>0 时 sweeper 删除
     * lastHeartbeatAt 早于阈值的 OFFLINE 实例及其事件，治理容器 IP 变化导致的堆积）。
     */
    private int instanceRetentionDays = 0;
    /**
     * When true, enabled=true with an empty token fails startup. Local default is
     * false so an unconfigured backend still boots (WARN + 401). Docker sets true.
     */
    private boolean failFastOnEmptyToken = false;

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getHeartbeatToken() {
        return heartbeatToken == null ? "" : heartbeatToken;
    }

    public void setHeartbeatToken(String heartbeatToken) {
        this.heartbeatToken = heartbeatToken;
    }

    public int getOfflineThresholdSeconds() {
        return offlineThresholdSeconds;
    }

    public void setOfflineThresholdSeconds(int offlineThresholdSeconds) {
        this.offlineThresholdSeconds = offlineThresholdSeconds;
    }

    public int getSweepIntervalSeconds() {
        return sweepIntervalSeconds;
    }

    public void setSweepIntervalSeconds(int sweepIntervalSeconds) {
        this.sweepIntervalSeconds = sweepIntervalSeconds;
    }

    public String getAllowedCodes() {
        return allowedCodes;
    }

    public void setAllowedCodes(String allowedCodes) {
        this.allowedCodes = allowedCodes;
    }

    public boolean isTrustedProxy() {
        return trustedProxy;
    }

    public void setTrustedProxy(boolean trustedProxy) {
        this.trustedProxy = trustedProxy;
    }

    public int getEventRetentionDays() {
        return eventRetentionDays;
    }

    public void setEventRetentionDays(int eventRetentionDays) {
        this.eventRetentionDays = eventRetentionDays;
    }

    public int getHeartbeatIntervalSeconds() {
        return heartbeatIntervalSeconds;
    }

    public void setHeartbeatIntervalSeconds(int heartbeatIntervalSeconds) {
        this.heartbeatIntervalSeconds = heartbeatIntervalSeconds;
    }

    public int getMaxBodyBytes() {
        return maxBodyBytes;
    }

    public void setMaxBodyBytes(int maxBodyBytes) {
        this.maxBodyBytes = maxBodyBytes;
    }

    public boolean isHealthProbeEnabled() {
        return healthProbeEnabled;
    }

    public void setHealthProbeEnabled(boolean healthProbeEnabled) {
        this.healthProbeEnabled = healthProbeEnabled;
    }

    public int getHealthProbeTimeoutMillis() {
        return healthProbeTimeoutMillis;
    }

    public void setHealthProbeTimeoutMillis(int healthProbeTimeoutMillis) {
        this.healthProbeTimeoutMillis = healthProbeTimeoutMillis;
    }

    public int getInstanceRetentionDays() {
        return instanceRetentionDays;
    }

    public void setInstanceRetentionDays(int instanceRetentionDays) {
        this.instanceRetentionDays = instanceRetentionDays;
    }

    public boolean isFailFastOnEmptyToken() {
        return failFastOnEmptyToken;
    }

    public void setFailFastOnEmptyToken(boolean failFastOnEmptyToken) {
        this.failFastOnEmptyToken = failFastOnEmptyToken;
    }

    public Set<String> allowedCodeSet() {
        String raw = StringUtils.hasText(allowedCodes) ? allowedCodes : DEFAULT_ALLOWED_CODES;
        Set<String> codes = new LinkedHashSet<String>();
        for (String part : raw.split(",")) {
            if (StringUtils.hasText(part)) {
                codes.add(part.trim().toUpperCase());
            }
        }
        if (codes.isEmpty()) {
            codes.addAll(Arrays.asList(DEFAULT_ALLOWED_CODES.split(",")));
        }
        return Collections.unmodifiableSet(codes);
    }

    public boolean isAllowedEngineCode(String engineCode) {
        return engineCode != null && allowedCodeSet().contains(engineCode.trim().toUpperCase());
    }
}
