package com.codeaudit.code_audit_backend.vulnintel;

import com.codeaudit.code_audit_backend.dto.VulnIntelDownloadUrlDTO;
import com.codeaudit.code_audit_backend.dto.VulnIntelSyncSettingsDTO;
import com.codeaudit.code_audit_backend.dto.VulnIntelSyncSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class VulnIntelSyncSettingsService {

    private static final String SETTING_TYPE = "vuln_intel_sync";

    private static final String KEY_IGNORE_SYSTEM = "vuln.intel.sync.ignore-system-proxy";
    private static final String KEY_PROXY_ENABLED = "vuln.intel.sync.proxy.enabled";
    private static final String KEY_PROXY_HOST = "vuln.intel.sync.proxy.host";
    private static final String KEY_PROXY_PORT = "vuln.intel.sync.proxy.port";
    private static final String KEY_PROXY_USER = "vuln.intel.sync.proxy.username";
    private static final String KEY_PROXY_PASS = "vuln.intel.sync.proxy.password";

    private static final Map<String, String> ECOSYSTEM_LABELS = new LinkedHashMap<String, String>();

    static {
        ECOSYSTEM_LABELS.put("Maven", "Maven (Java)");
        ECOSYSTEM_LABELS.put("npm", "npm (Node.js)");
        ECOSYSTEM_LABELS.put("PyPI", "PyPI (Python)");
        ECOSYSTEM_LABELS.put("Packagist", "Packagist (PHP)");
        ECOSYSTEM_LABELS.put("Go", "Go");
        ECOSYSTEM_LABELS.put("crates.io", "Rust (crates.io)");
        ECOSYSTEM_LABELS.put("RubyGems", "RubyGems (Ruby)");
        ECOSYSTEM_LABELS.put("NuGet", "NuGet (.NET)");
        ECOSYSTEM_LABELS.put("Pub", "Pub (Dart/Flutter)");
        ECOSYSTEM_LABELS.put("CocoaPods", "CocoaPods (iOS)");
    }

    private final VulnIntelProxyRuntimeConfig proxyRuntimeConfig;
    private final SystemSettingRepository systemSettingRepository;
    private final VulnIntelSyncService syncService;

    @Value("${vuln.intel.osv.bucket-base:https://osv-vulnerabilities.storage.googleapis.com}")
    private String osvBucketBase;

    @PostConstruct
    public void loadPersistedSettings() {
        Boolean ignore = readBoolean(KEY_IGNORE_SYSTEM);
        Boolean enabled = readBoolean(KEY_PROXY_ENABLED);
        String host = readString(KEY_PROXY_HOST);
        Integer port = readInteger(KEY_PROXY_PORT);
        String user = readString(KEY_PROXY_USER);
        String pass = readString(KEY_PROXY_PASS);

        proxyRuntimeConfig.apply(
                ignore != null ? ignore : proxyRuntimeConfig.isIgnoreSystemProxy(),
                enabled != null ? enabled : proxyRuntimeConfig.isProxyEnabled(),
                host != null ? host : proxyRuntimeConfig.getProxyHost(),
                port != null ? port : proxyRuntimeConfig.getProxyPort(),
                user != null ? user : proxyRuntimeConfig.getProxyUsername(),
                pass != null ? pass : "",
                true);
    }

    public VulnIntelSyncSettingsDTO getSettings() {
        VulnIntelSyncSettingsDTO dto = new VulnIntelSyncSettingsDTO();
        dto.setIgnoreSystemProxy(proxyRuntimeConfig.isIgnoreSystemProxy());
        dto.setProxyEnabled(proxyRuntimeConfig.isProxyEnabled());
        dto.setProxyHost(proxyRuntimeConfig.getProxyHost());
        dto.setProxyPort(proxyRuntimeConfig.getProxyPort());
        dto.setProxyUsername(proxyRuntimeConfig.getProxyUsername());
        dto.setProxyPasswordConfigured(proxyRuntimeConfig.isProxyPasswordConfigured());
        dto.setOsvBucketBase(normalizeBucketBase());
        dto.setDownloadUrls(buildDownloadUrls());
        return dto;
    }

    @Transactional
    public VulnIntelSyncSettingsDTO updateSettings(VulnIntelSyncSettingsUpdateDTO update) {
        if (update == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }
        boolean ignore = update.getIgnoreSystemProxy() != null
                ? update.getIgnoreSystemProxy() : proxyRuntimeConfig.isIgnoreSystemProxy();
        boolean enabled = update.getProxyEnabled() != null
                ? update.getProxyEnabled() : proxyRuntimeConfig.isProxyEnabled();
        String host = update.getProxyHost() != null ? update.getProxyHost() : proxyRuntimeConfig.getProxyHost();
        int port = update.getProxyPort() != null ? update.getProxyPort() : proxyRuntimeConfig.getProxyPort();

        if (enabled) {
            if (!StringUtils.hasText(host)) {
                throw new IllegalArgumentException("启用代理时请填写代理主机");
            }
            if (port <= 0 || port > 65535) {
                throw new IllegalArgumentException("代理端口需在 1–65535 之间");
            }
        }

        boolean updatePassword = update.getProxyPassword() != null;
        String password = updatePassword
                ? update.getProxyPassword()
                : proxyRuntimeConfig.getProxyPassword();
        String username = update.getProxyUsername() != null
                ? update.getProxyUsername() : proxyRuntimeConfig.getProxyUsername();

        proxyRuntimeConfig.apply(ignore, enabled, host, port, username, password, updatePassword);
        persistCurrent(updatePassword ? password : null);
        return getSettings();
    }

    public String buildZipUrl(String ecosystem) {
        return normalizeBucketBase() + "/" + ecosystem + "/all.zip";
    }

    private List<VulnIntelDownloadUrlDTO> buildDownloadUrls() {
        List<VulnIntelDownloadUrlDTO> urls = new ArrayList<VulnIntelDownloadUrlDTO>();
        for (String eco : syncService.configuredEcosystems()) {
            String label = ECOSYSTEM_LABELS.containsKey(eco) ? ECOSYSTEM_LABELS.get(eco) : eco;
            urls.add(new VulnIntelDownloadUrlDTO(eco, label, buildZipUrl(eco)));
        }
        return urls;
    }

    private String normalizeBucketBase() {
        return osvBucketBase.replaceAll("/+$", "");
    }

    private void persistCurrent(String passwordToStore) {
        upsertSetting(KEY_IGNORE_SYSTEM, bool(proxyRuntimeConfig.isIgnoreSystemProxy()),
                "漏洞库同步：忽略操作系统系统代理");
        upsertSetting(KEY_PROXY_ENABLED, bool(proxyRuntimeConfig.isProxyEnabled()),
                "漏洞库同步：启用自定义 HTTP 代理");
        upsertSetting(KEY_PROXY_HOST, proxyRuntimeConfig.getProxyHost(), "漏洞库同步：HTTP 代理主机");
        upsertSetting(KEY_PROXY_PORT, String.valueOf(proxyRuntimeConfig.getProxyPort()), "漏洞库同步：HTTP 代理端口");
        upsertSetting(KEY_PROXY_USER, proxyRuntimeConfig.getProxyUsername(), "漏洞库同步：HTTP 代理用户名");
        if (passwordToStore != null) {
            upsertSetting(KEY_PROXY_PASS, passwordToStore, "漏洞库同步：HTTP 代理密码");
        }
    }

    private void upsertSetting(String key, String value, String description) {
        SystemSetting setting = systemSettingRepository.findBySettingKey(key).orElseGet(SystemSetting::new);
        setting.setSettingKey(key);
        setting.setSettingValue(value != null ? value : "");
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
        if (!setting.isPresent()) {
            return null;
        }
        return setting.get().getSettingValue();
    }

    private static String bool(boolean value) {
        return value ? "true" : "false";
    }
}
