package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.component.nexus.NexusPomClient;
import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.config.ScaSettingsDefaults;
import com.codeaudit.code_audit_backend.dto.NexusConnectionTestRequest;
import com.codeaudit.code_audit_backend.dto.NexusConnectionTestResult;
import com.codeaudit.code_audit_backend.dto.ScaSettingsDTO;
import com.codeaudit.code_audit_backend.dto.ScaSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelAdminService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class ScaSettingsService {

    private static final String SETTING_TYPE = "sca";

    private final ScaRuntimeConfig runtimeConfig;
    private final SystemSettingRepository systemSettingRepository;
    private final VulnIntelAdminService vulnIntelAdminService;
    private final NexusPomClient nexusPomClient;

    @PostConstruct
    public void loadPersistedSettings() {
        ScaSettingsUpdateDTO overlay = new ScaSettingsUpdateDTO();
        overlay.setScanEnabled(readBoolean("sca.scan.enabled"));
        overlay.setFailSoft(readBoolean("sca.scan.fail-soft"));
        overlay.setMaxPackages(readInteger("sca.scan.max-packages"));
        overlay.setJarUnpackMaxDepth(readInteger("sca.scan.jar-unpack-max-depth"));
        overlay.setIncludeTestScope(readBoolean("sca.scan.include-test-scope"));
        overlay.setRequireResolvedVersion(readBoolean("sca.scan.require-resolved-version"));
        overlay.setReachabilityEnabled(readBoolean("sca.scan.reachability-enabled"));
        overlay.setSyncToAiQueue(readBoolean("sca.scan.sync-to-ai-queue"));
        overlay.setVulnIntelEnabled(readBoolean("sca.intel.enabled"));
        overlay.setLocalFirst(readBoolean("sca.intel.local-first"));
        overlay.setOnlineFallback(readBoolean("sca.intel.online-fallback"));
        overlay.setSyftEnabled(readBoolean("sca.syft.enabled"));
        overlay.setSyftBinary(readString("sca.syft.binary"));
        overlay.setSyftTimeoutSeconds(readInteger("sca.syft.timeout-seconds"));
        overlay.setNexusEnabled(readBoolean("sca.nexus.enabled"));
        overlay.setNexusVersion(readString("sca.nexus.version"));
        overlay.setNexusBaseUrl(readString("sca.nexus.base-url"));
        overlay.setNexusRepository(readString("sca.nexus.repository"));
        overlay.setNexusUsername(readString("sca.nexus.username"));
        overlay.setNexusTimeoutSeconds(readInteger("sca.nexus.timeout-seconds"));
        overlay.setNexusNpmRepository(readString("sca.nexus.npm-repository"));
        overlay.setNexusGoRepository(readString("sca.nexus.go-repository"));
        overlay.setNexusComposerRepository(readString("sca.nexus.composer-repository"));
        runtimeConfig.apply(overlay);
        String savedPassword = readString("sca.nexus.password");
        if (savedPassword != null) {
            runtimeConfig.setNexusPasswordInternal(savedPassword);
        }
    }

    public ScaSettingsDTO getSettings() {
        ScaSettingsDTO dto = runtimeConfig.toDto();
        dto.setIntelStatus(vulnIntelAdminService.getStatus());
        return dto;
    }

    public ScaSettingsDTO getRecommendedDefaults() {
        return ScaSettingsDefaults.toDto();
    }

    @Transactional
    public ScaSettingsDTO resetToRecommendedDefaults() {
        ScaSettingsUpdateDTO update = ScaSettingsDefaults.toUpdateDto();
        // 空密码在 apply 中表示不修改；重置时显式清空
        update.setNexusPassword(null);
        runtimeConfig.apply(update);
        runtimeConfig.setNexusPasswordInternal("");
        if (!runtimeConfig.isLocalFirst() && !runtimeConfig.isOnlineFallback()) {
            throw new IllegalArgumentException("至少需要启用「本地库优先」或「在线 OSV 回退」之一");
        }
        persistCurrent(true);
        return getSettings();
    }

    @Transactional
    public ScaSettingsDTO updateSettings(ScaSettingsUpdateDTO update) {
        if (update == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }
        if (update.getMaxPackages() != null) {
            update.setMaxPackages(ScaRuntimeConfig.normalizeMaxPackages(update.getMaxPackages()));
        }
        if (update.getJarUnpackMaxDepth() != null) {
            update.setJarUnpackMaxDepth(ScaRuntimeConfig.normalizeJarUnpackMaxDepth(update.getJarUnpackMaxDepth()));
        }
        if (update.getSyftTimeoutSeconds() != null) {
            update.setSyftTimeoutSeconds(ScaRuntimeConfig.normalizeSyftTimeoutSeconds(update.getSyftTimeoutSeconds()));
        }
        if (update.getSyftBinary() != null) {
            update.setSyftBinary(ScaRuntimeConfig.normalizeSyftBinary(update.getSyftBinary()));
        }
        if (update.getNexusTimeoutSeconds() != null) {
            update.setNexusTimeoutSeconds(ScaRuntimeConfig.normalizeNexusTimeoutSeconds(update.getNexusTimeoutSeconds()));
        }
        if (update.getNexusVersion() != null) {
            update.setNexusVersion(ScaRuntimeConfig.normalizeNexusVersion(update.getNexusVersion()));
        }
        if (update.getNexusBaseUrl() != null) {
            update.setNexusBaseUrl(ScaRuntimeConfig.normalizeBaseUrl(update.getNexusBaseUrl()));
        }
        boolean passwordUpdated = update.getNexusPassword() != null && StringUtils.hasText(update.getNexusPassword());
        runtimeConfig.apply(update);
        if (!runtimeConfig.isLocalFirst() && !runtimeConfig.isOnlineFallback()) {
            throw new IllegalArgumentException("至少需要启用「本地库优先」或「在线 OSV 回退」之一");
        }
        if (Boolean.TRUE.equals(update.getNexusEnabled()) || runtimeConfig.isNexusEnabled()) {
            if (runtimeConfig.isNexusEnabled() && !StringUtils.hasText(runtimeConfig.getNexusBaseUrl())) {
                throw new IllegalArgumentException("启用 Nexus 时请填写 Base URL");
            }
            if (runtimeConfig.isNexusEnabled() && !StringUtils.hasText(runtimeConfig.getNexusRepository())) {
                throw new IllegalArgumentException("启用 Nexus 时请填写 Maven 仓库名");
            }
        }
        persistCurrent(passwordUpdated);
        return getSettings();
    }

    public NexusConnectionTestResult testNexusConnection(NexusConnectionTestRequest request) {
        return nexusPomClient.testConnection(request);
    }

    private void persistCurrent(boolean persistPassword) {
        ScaSettingsDTO current = runtimeConfig.toDto();
        Map<String, String> values = new LinkedHashMap<String, String>();
        values.put("sca.scan.enabled", bool(current.isScanEnabled()));
        values.put("sca.scan.fail-soft", bool(current.isFailSoft()));
        values.put("sca.scan.max-packages", String.valueOf(current.getMaxPackages()));
        values.put("sca.scan.jar-unpack-max-depth", String.valueOf(current.getJarUnpackMaxDepth()));
        values.put("sca.scan.include-test-scope", bool(current.isIncludeTestScope()));
        values.put("sca.scan.require-resolved-version", bool(current.isRequireResolvedVersion()));
        values.put("sca.scan.reachability-enabled", bool(current.isReachabilityEnabled()));
        values.put("sca.scan.sync-to-ai-queue", bool(current.isSyncToAiQueue()));
        values.put("sca.intel.enabled", bool(current.isVulnIntelEnabled()));
        values.put("sca.intel.local-first", bool(current.isLocalFirst()));
        values.put("sca.intel.online-fallback", bool(current.isOnlineFallback()));
        values.put("sca.syft.enabled", bool(current.isSyftEnabled()));
        values.put("sca.syft.binary", current.getSyftBinary());
        values.put("sca.syft.timeout-seconds", String.valueOf(current.getSyftTimeoutSeconds()));
        values.put("sca.nexus.enabled", bool(current.isNexusEnabled()));
        values.put("sca.nexus.version", current.getNexusVersion() != null ? current.getNexusVersion() : "");
        values.put("sca.nexus.base-url", current.getNexusBaseUrl() != null ? current.getNexusBaseUrl() : "");
        values.put("sca.nexus.repository", current.getNexusRepository() != null ? current.getNexusRepository() : "");
        values.put("sca.nexus.username", current.getNexusUsername() != null ? current.getNexusUsername() : "");
        values.put("sca.nexus.timeout-seconds", String.valueOf(current.getNexusTimeoutSeconds()));
        values.put("sca.nexus.npm-repository", current.getNexusNpmRepository() != null ? current.getNexusNpmRepository() : "");
        values.put("sca.nexus.go-repository", current.getNexusGoRepository() != null ? current.getNexusGoRepository() : "");
        values.put("sca.nexus.composer-repository", current.getNexusComposerRepository() != null ? current.getNexusComposerRepository() : "");

        for (Map.Entry<String, String> entry : values.entrySet()) {
            upsertSetting(entry.getKey(), entry.getValue(), describe(entry.getKey()));
        }
        if (persistPassword) {
            upsertSetting("sca.nexus.password",
                    runtimeConfig.getNexusPassword() != null ? runtimeConfig.getNexusPassword() : "",
                    describe("sca.nexus.password"));
        }
    }

    private void upsertSetting(String key, String value, String description) {
        SystemSetting setting = systemSettingRepository.findBySettingKey(key).orElseGet(SystemSetting::new);
        setting.setSettingKey(key);
        setting.setSettingValue(value);
        setting.setDescription(description);
        setting.setSettingType(SETTING_TYPE);
        setting.setEnabled(true);
        systemSettingRepository.save(setting);
    }

    private Boolean readBoolean(String key) {
        Optional<SystemSetting> setting = systemSettingRepository.findBySettingKey(key);
        if (!setting.isPresent() || !StringUtils.hasText(setting.get().getSettingValue())) {
            return null;
        }
        return Boolean.parseBoolean(setting.get().getSettingValue().trim());
    }

    private Integer readInteger(String key) {
        Optional<SystemSetting> setting = systemSettingRepository.findBySettingKey(key);
        if (!setting.isPresent() || !StringUtils.hasText(setting.get().getSettingValue())) {
            return null;
        }
        try {
            return Integer.parseInt(setting.get().getSettingValue().trim());
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private String readString(String key) {
        Optional<SystemSetting> setting = systemSettingRepository.findBySettingKey(key);
        if (!setting.isPresent() || !StringUtils.hasText(setting.get().getSettingValue())) {
            return null;
        }
        return setting.get().getSettingValue().trim();
    }

    private static String bool(boolean value) {
        return value ? "true" : "false";
    }

    private static String describe(String key) {
        switch (key) {
            case "sca.scan.enabled":
                return "启用项目扫描中的 SCA 组件漏洞检测";
            case "sca.scan.fail-soft":
                return "SCA 失败时不中断整次扫描任务";
            case "sca.scan.max-packages":
                return "单次扫描最多识别的组件数量";
            case "sca.scan.jar-unpack-max-depth":
                return "SCA 递归解包 JAR/WAR/EAR 内嵌依赖的最大层数";
            case "sca.scan.include-test-scope":
                return "包含 test scope 依赖";
            case "sca.scan.require-resolved-version":
                return "跳过无可靠版本号的组件";
            case "sca.scan.reachability-enabled":
                return "结合调用图标注组件漏洞可达性";
            case "sca.scan.sync-to-ai-queue":
                return "将 SCA 漏洞同步到 AI 审计队列";
            case "sca.intel.enabled":
                return "启用本地漏洞情报库";
            case "sca.intel.local-first":
                return "SCA 优先查询本地 OSV 库";
            case "sca.intel.online-fallback":
                return "本地未命中时在线查询 OSV";
            case "sca.syft.enabled":
                return "启用 Syft CLI 补充 SCA 扫描";
            case "sca.syft.binary":
                return "Syft 可执行文件路径";
            case "sca.syft.timeout-seconds":
                return "Syft 扫描超时秒数";
            case "sca.nexus.enabled":
                return "启用 Nexus 私服补全 POM/BOM";
            case "sca.nexus.version":
                return "Nexus 版本 AUTO/NEXUS2/NEXUS3";
            case "sca.nexus.base-url":
                return "Nexus Base URL";
            case "sca.nexus.repository":
                return "Nexus Maven2 仓库名";
            case "sca.nexus.username":
                return "Nexus Basic Auth 用户名";
            case "sca.nexus.password":
                return "Nexus Basic Auth 密码";
            case "sca.nexus.timeout-seconds":
                return "Nexus 请求超时秒数";
            case "sca.nexus.npm-repository":
                return "依赖拉取 npm 代理仓库名";
            case "sca.nexus.go-repository":
                return "依赖拉取 Go 代理仓库名";
            case "sca.nexus.composer-repository":
                return "依赖拉取 Composer 代理仓库名";
            default:
                return "SCA 设置";
        }
    }
}
