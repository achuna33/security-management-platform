package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.dto.ScaSettingsDTO;
import com.codeaudit.code_audit_backend.dto.ScaSettingsUpdateDTO;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * SCA 运行时配置（可由系统设置页更新，无需重启）。
 */
@Component
public class ScaRuntimeConfig {

    private volatile boolean scanEnabled;
    private volatile boolean failSoft;
    private volatile int maxPackages;
    private volatile int jarUnpackMaxDepth;
    private volatile boolean includeTestScope;
    private volatile boolean requireResolvedVersion;
    private volatile boolean reachabilityEnabled;
    private volatile boolean syncToAiQueue;
    private volatile boolean vulnIntelEnabled;
    private volatile boolean localFirst;
    private volatile boolean onlineFallback;
    private volatile boolean syftEnabled;
    private volatile String syftBinary;
    private volatile int syftTimeoutSeconds;

    public ScaRuntimeConfig(
            @Value("${scan.component.enabled:" + ScaSettingsDefaults.STR_TRUE + "}") boolean scanEnabled,
            @Value("${scan.component.fail-soft:" + ScaSettingsDefaults.STR_TRUE + "}") boolean failSoft,
            @Value("${scan.component.max-packages:" + ScaSettingsDefaults.MAX_PACKAGES + "}") int maxPackages,
            @Value("${scan.component.jar-unpack-max-depth:" + ScaSettingsDefaults.JAR_UNPACK_MAX_DEPTH + "}") int jarUnpackMaxDepth,
            @Value("${scan.component.include-test-scope:" + ScaSettingsDefaults.STR_FALSE + "}") boolean includeTestScope,
            @Value("${scan.component.require-resolved-version:" + ScaSettingsDefaults.STR_TRUE + "}") boolean requireResolvedVersion,
            @Value("${scan.component.reachability.enabled:" + ScaSettingsDefaults.STR_TRUE + "}") boolean reachabilityEnabled,
            @Value("${scan.component.sync-to-ai-queue:" + ScaSettingsDefaults.STR_FALSE + "}") boolean syncToAiQueue,
            @Value("${vuln.intel.enabled:" + ScaSettingsDefaults.STR_TRUE + "}") boolean vulnIntelEnabled,
            @Value("${vuln.intel.local-first:" + ScaSettingsDefaults.STR_TRUE + "}") boolean localFirst,
            @Value("${vuln.intel.online-fallback:" + ScaSettingsDefaults.STR_FALSE + "}") boolean onlineFallback,
            @Value("${scan.component.syft.enabled:" + ScaSettingsDefaults.STR_FALSE + "}") boolean syftEnabled,
            @Value("${scan.component.syft.binary:" + ScaSettingsDefaults.SYFT_BINARY + "}") String syftBinary,
            @Value("${scan.component.syft.timeout-seconds:" + ScaSettingsDefaults.SYFT_TIMEOUT_SECONDS + "}") int syftTimeoutSeconds) {
        this.scanEnabled = scanEnabled;
        this.failSoft = failSoft;
        this.maxPackages = normalizeMaxPackages(maxPackages);
        this.jarUnpackMaxDepth = normalizeJarUnpackMaxDepth(jarUnpackMaxDepth);
        this.includeTestScope = includeTestScope;
        this.requireResolvedVersion = requireResolvedVersion;
        this.reachabilityEnabled = reachabilityEnabled;
        this.syncToAiQueue = syncToAiQueue;
        this.vulnIntelEnabled = vulnIntelEnabled;
        this.localFirst = localFirst;
        this.onlineFallback = onlineFallback;
        this.syftEnabled = syftEnabled;
        this.syftBinary = normalizeSyftBinary(syftBinary);
        this.syftTimeoutSeconds = normalizeSyftTimeoutSeconds(syftTimeoutSeconds);
    }

    public boolean isScanEnabled() {
        return scanEnabled;
    }

    public boolean isFailSoft() {
        return failSoft;
    }

    public int getMaxPackages() {
        return maxPackages;
    }

    public int getJarUnpackMaxDepth() {
        return jarUnpackMaxDepth;
    }

    public boolean isIncludeTestScope() {
        return includeTestScope;
    }

    public boolean isRequireResolvedVersion() {
        return requireResolvedVersion;
    }

    public boolean isReachabilityEnabled() {
        return reachabilityEnabled;
    }

    public boolean isSyncToAiQueue() {
        return syncToAiQueue;
    }

    public boolean isVulnIntelEnabled() {
        return vulnIntelEnabled;
    }

    public boolean isLocalFirst() {
        return localFirst;
    }

    public boolean isOnlineFallback() {
        return onlineFallback;
    }

    public boolean isSyftEnabled() {
        return syftEnabled;
    }

    public String getSyftBinary() {
        return syftBinary;
    }

    public int getSyftTimeoutSeconds() {
        return syftTimeoutSeconds;
    }

    public void apply(ScaSettingsUpdateDTO update) {
        if (update.getScanEnabled() != null) {
            scanEnabled = update.getScanEnabled();
        }
        if (update.getFailSoft() != null) {
            failSoft = update.getFailSoft();
        }
        if (update.getMaxPackages() != null) {
            maxPackages = normalizeMaxPackages(update.getMaxPackages());
        }
        if (update.getJarUnpackMaxDepth() != null) {
            jarUnpackMaxDepth = normalizeJarUnpackMaxDepth(update.getJarUnpackMaxDepth());
        }
        if (update.getIncludeTestScope() != null) {
            includeTestScope = update.getIncludeTestScope();
        }
        if (update.getRequireResolvedVersion() != null) {
            requireResolvedVersion = update.getRequireResolvedVersion();
        }
        if (update.getReachabilityEnabled() != null) {
            reachabilityEnabled = update.getReachabilityEnabled();
        }
        if (update.getSyncToAiQueue() != null) {
            syncToAiQueue = update.getSyncToAiQueue();
        }
        if (update.getVulnIntelEnabled() != null) {
            vulnIntelEnabled = update.getVulnIntelEnabled();
        }
        if (update.getLocalFirst() != null) {
            localFirst = update.getLocalFirst();
        }
        if (update.getOnlineFallback() != null) {
            onlineFallback = update.getOnlineFallback();
        }
        if (update.getSyftEnabled() != null) {
            syftEnabled = update.getSyftEnabled();
        }
        if (update.getSyftBinary() != null) {
            syftBinary = normalizeSyftBinary(update.getSyftBinary());
        }
        if (update.getSyftTimeoutSeconds() != null) {
            syftTimeoutSeconds = normalizeSyftTimeoutSeconds(update.getSyftTimeoutSeconds());
        }
    }

    public ScaSettingsDTO toDto() {
        ScaSettingsDTO dto = new ScaSettingsDTO();
        dto.setScanEnabled(scanEnabled);
        dto.setFailSoft(failSoft);
        dto.setMaxPackages(maxPackages);
        dto.setJarUnpackMaxDepth(jarUnpackMaxDepth);
        dto.setIncludeTestScope(includeTestScope);
        dto.setRequireResolvedVersion(requireResolvedVersion);
        dto.setReachabilityEnabled(reachabilityEnabled);
        dto.setSyncToAiQueue(syncToAiQueue);
        dto.setVulnIntelEnabled(vulnIntelEnabled);
        dto.setLocalFirst(localFirst);
        dto.setOnlineFallback(onlineFallback);
        dto.setSyftEnabled(syftEnabled);
        dto.setSyftBinary(syftBinary);
        dto.setSyftTimeoutSeconds(syftTimeoutSeconds);
        return dto;
    }

    public static int normalizeMaxPackages(int value) {
        if (value < 1) {
            return 1;
        }
        return Math.min(value, 5000);
    }

    public static int normalizeJarUnpackMaxDepth(int value) {
        if (value < 1) {
            return 1;
        }
        return Math.min(value, 10);
    }

    public static int normalizeSyftTimeoutSeconds(int value) {
        if (value < 30) {
            return 30;
        }
        return Math.min(value, 900);
    }

    public static String normalizeSyftBinary(String value) {
        if (!StringUtils.hasText(value)) {
            return ScaSettingsDefaults.SYFT_BINARY;
        }
        return value.trim();
    }
}
