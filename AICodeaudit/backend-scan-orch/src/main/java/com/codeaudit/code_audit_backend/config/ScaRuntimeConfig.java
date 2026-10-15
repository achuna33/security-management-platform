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

    private volatile boolean nexusEnabled;
    private volatile String nexusVersion;
    private volatile String nexusBaseUrl;
    private volatile String nexusRepository;
    private volatile String nexusUsername;
    private volatile String nexusPassword;
    private volatile int nexusTimeoutSeconds;
    /** 依赖拉取用各生态 Nexus 代理仓库名（可选；空=不接管该生态，走各生态默认源）。 */
    private volatile String nexusNpmRepository;
    private volatile String nexusGoRepository;
    private volatile String nexusComposerRepository;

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
        this.nexusEnabled = ScaSettingsDefaults.NEXUS_ENABLED;
        this.nexusVersion = ScaSettingsDefaults.NEXUS_VERSION;
        this.nexusBaseUrl = ScaSettingsDefaults.NEXUS_BASE_URL;
        this.nexusRepository = ScaSettingsDefaults.NEXUS_REPOSITORY;
        this.nexusUsername = ScaSettingsDefaults.NEXUS_USERNAME;
        this.nexusPassword = "";
        this.nexusTimeoutSeconds = ScaSettingsDefaults.NEXUS_TIMEOUT_SECONDS;
        this.nexusNpmRepository = ScaSettingsDefaults.NEXUS_NPM_REPOSITORY;
        this.nexusGoRepository = ScaSettingsDefaults.NEXUS_GO_REPOSITORY;
        this.nexusComposerRepository = ScaSettingsDefaults.NEXUS_COMPOSER_REPOSITORY;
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

    public boolean isNexusEnabled() {
        return nexusEnabled;
    }

    public String getNexusVersion() {
        return nexusVersion;
    }

    public String getNexusBaseUrl() {
        return nexusBaseUrl;
    }

    public String getNexusRepository() {
        return nexusRepository;
    }

    public String getNexusUsername() {
        return nexusUsername;
    }

    public String getNexusPassword() {
        return nexusPassword;
    }

    public boolean isNexusPasswordConfigured() {
        return StringUtils.hasText(nexusPassword);
    }

    public int getNexusTimeoutSeconds() {
        return nexusTimeoutSeconds;
    }

    public String getNexusNpmRepository() {
        return nexusNpmRepository;
    }

    public String getNexusGoRepository() {
        return nexusGoRepository;
    }

    public String getNexusComposerRepository() {
        return nexusComposerRepository;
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
        if (update.getNexusEnabled() != null) {
            nexusEnabled = update.getNexusEnabled();
        }
        if (update.getNexusVersion() != null) {
            nexusVersion = normalizeNexusVersion(update.getNexusVersion());
        }
        if (update.getNexusBaseUrl() != null) {
            nexusBaseUrl = normalizeBaseUrl(update.getNexusBaseUrl());
        }
        if (update.getNexusRepository() != null) {
            nexusRepository = update.getNexusRepository().trim();
        }
        if (update.getNexusUsername() != null) {
            nexusUsername = update.getNexusUsername().trim();
        }
        if (update.getNexusPassword() != null && StringUtils.hasText(update.getNexusPassword())) {
            nexusPassword = update.getNexusPassword();
        }
        if (update.getNexusTimeoutSeconds() != null) {
            nexusTimeoutSeconds = normalizeNexusTimeoutSeconds(update.getNexusTimeoutSeconds());
        }
        if (update.getNexusNpmRepository() != null) {
            nexusNpmRepository = update.getNexusNpmRepository().trim();
        }
        if (update.getNexusGoRepository() != null) {
            nexusGoRepository = update.getNexusGoRepository().trim();
        }
        if (update.getNexusComposerRepository() != null) {
            nexusComposerRepository = update.getNexusComposerRepository().trim();
        }
    }

    /** 启动加载持久化密码（仅内部调用）。 */
    public void setNexusPasswordInternal(String password) {
        this.nexusPassword = password != null ? password : "";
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
        dto.setNexusEnabled(nexusEnabled);
        dto.setNexusVersion(nexusVersion);
        dto.setNexusBaseUrl(nexusBaseUrl);
        dto.setNexusRepository(nexusRepository);
        dto.setNexusUsername(nexusUsername);
        dto.setNexusPasswordConfigured(isNexusPasswordConfigured());
        dto.setNexusTimeoutSeconds(nexusTimeoutSeconds);
        dto.setNexusNpmRepository(nexusNpmRepository);
        dto.setNexusGoRepository(nexusGoRepository);
        dto.setNexusComposerRepository(nexusComposerRepository);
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

    public static String normalizeNexusVersion(String value) {
        if (!StringUtils.hasText(value)) {
            return ScaSettingsDefaults.NEXUS_VERSION;
        }
        String upper = value.trim().toUpperCase();
        if ("NEXUS2".equals(upper) || "NEXUS3".equals(upper) || "AUTO".equals(upper)) {
            return upper;
        }
        return ScaSettingsDefaults.NEXUS_VERSION;
    }

    public static String normalizeBaseUrl(String value) {
        if (!StringUtils.hasText(value)) {
            return "";
        }
        String trimmed = value.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    public static int normalizeNexusTimeoutSeconds(int value) {
        if (value < 3) {
            return 3;
        }
        return Math.min(value, 120);
    }
}
