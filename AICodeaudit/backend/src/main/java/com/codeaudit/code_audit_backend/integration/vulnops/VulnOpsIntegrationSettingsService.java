package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResultMaps;

import com.codeaudit.code_audit_backend.dto.VulnOpsIntegrationSettingsDTO;
import com.codeaudit.code_audit_backend.dto.VulnOpsIntegrationSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import org.springframework.web.client.HttpStatusCodeException;

import javax.annotation.PostConstruct;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class VulnOpsIntegrationSettingsService {

    private static final String SETTING_TYPE = "vuln_ops";

    private static final String KEY_API_BASE_URL = "vuln-ops.api-base-url";
    private static final String KEY_ENABLED = "vuln-ops.enabled";
    private static final String KEY_AUTO_SYNC_ON_CHANGE = "vuln-ops.auto-sync-on-change";
    private static final String KEY_AUTO_SYNC_FINDINGS = "vuln-ops.auto-sync-findings-on-scan";
    private static final String KEY_SYNC_FINDING_STATUSES = "vuln-ops.sync-finding-statuses";
    private static final String KEY_SYNC_TOKEN = "vuln-ops.sync-token";

    private final VulnOpsIntegrationProperties properties;
    private final VulnOpsApiClient apiClient;
    private final SystemSettingRepository systemSettingRepository;

    @PostConstruct
    public void loadPersistedSettings() {
        String apiBaseUrl = readString(KEY_API_BASE_URL);
        if (apiBaseUrl != null) {
            properties.setApiBaseUrl(apiBaseUrl);
        }
        Boolean enabled = readBoolean(KEY_ENABLED);
        if (enabled != null) {
            properties.setEnabled(enabled);
        }
        Boolean autoSyncOnChange = readBoolean(KEY_AUTO_SYNC_ON_CHANGE);
        if (autoSyncOnChange != null) {
            properties.setAutoSyncOnChange(autoSyncOnChange);
        }
        Boolean autoSyncFindings = readBoolean(KEY_AUTO_SYNC_FINDINGS);
        if (autoSyncFindings != null) {
            properties.setAutoSyncFindingsOnScan(autoSyncFindings);
        }
        String syncFindingStatuses = readString(KEY_SYNC_FINDING_STATUSES);
        if (syncFindingStatuses != null) {
            properties.setSyncFindingStatuses(syncFindingStatuses);
        }
        String syncToken = readString(KEY_SYNC_TOKEN);
        if (syncToken != null) {
            properties.setSyncToken(syncToken);
        }
    }

    public VulnOpsIntegrationSettingsDTO getSettings() {
        VulnOpsIntegrationSettingsDTO dto = new VulnOpsIntegrationSettingsDTO();
        dto.setApiBaseUrl(normalizeBaseUrl(properties.getApiBaseUrl()));
        dto.setEnabled(properties.isEnabled());
        dto.setAutoSyncOnChange(properties.isAutoSyncOnChange());
        dto.setAutoSyncFindingsOnScan(properties.isAutoSyncFindingsOnScan());
        dto.setSyncFindingStatuses(new ArrayList<String>(properties.getSyncFindingStatusSet()));
        dto.setSyncTokenConfigured(StringUtils.hasText(properties.getSyncToken()));
        dto.setConfigured(properties.isConfigured());
        return dto;
    }

    @Transactional
    public VulnOpsIntegrationSettingsDTO updateSettings(VulnOpsIntegrationSettingsUpdateDTO update) {
        if (update == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }

        if (update.getApiBaseUrl() != null) {
            String url = update.getApiBaseUrl().trim();
            if (!StringUtils.hasText(url)) {
                throw new IllegalArgumentException("请填写漏洞运营 API 地址");
            }
            properties.setApiBaseUrl(normalizeBaseUrl(url));
        }

        if (update.getEnabled() != null) {
            properties.setEnabled(update.getEnabled());
        }

        if (update.getAutoSyncOnChange() != null) {
            properties.setAutoSyncOnChange(update.getAutoSyncOnChange());
        }

        if (update.getAutoSyncFindingsOnScan() != null) {
            properties.setAutoSyncFindingsOnScan(update.getAutoSyncFindingsOnScan());
        }

        if (update.getSyncFindingStatuses() != null) {
            properties.setSyncFindingStatuses(normalizeSyncFindingStatuses(update.getSyncFindingStatuses()));
        }

        if (update.getSyncToken() != null) {
            String token = update.getSyncToken().trim();
            // Empty string in update means "leave unchanged" only if already set; require explicit token when enabling
            if (StringUtils.hasText(token)) {
                properties.setSyncToken(token);
            }
        }

        if (properties.isEnabled() && !StringUtils.hasText(properties.getApiBaseUrl())) {
            throw new IllegalArgumentException("启用集成时请填写 API 地址");
        }
        if (properties.isEnabled() && !StringUtils.hasText(properties.getSyncToken())) {
            throw new IllegalArgumentException("启用集成时请配置与漏洞运营平台一致的同步令牌（X-Integration-Token）");
        }
        if (properties.isAutoSyncFindingsOnScan() && properties.getSyncFindingStatusSet().isEmpty()) {
            throw new IllegalArgumentException("请至少选择一个允许同步的漏洞状态");
        }

        persistCurrent();
        return getSettings();
    }

    public Map<String, Object> testConnection() {
        Map<String, Object> result = new HashMap<>();
        if (!properties.isConfigured()) {
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "请先保存 API 地址、同步令牌并启用集成");
            return result;
        }
        try {
            int count = apiClient.listSystems().size();
            result.put("success", true);
            result.put("message", "连接成功，漏洞运营系统返回 " + count + " 个应用系统");
            return result;
        } catch (HttpStatusCodeException ex) {
            ErrorResultMaps.markFailedPreservingUrls(result, ErrorCode.BAD_GATEWAY,
                    "连接失败（HTTP " + ex.getRawStatusCode() + "）："
                    + apiClient.extractErrorMessage(ex));
            return result;
        } catch (org.springframework.web.client.ResourceAccessException ex) {
            // TODO-241（运维验收 OPS-17）：连接层失败（拒绝连接 / 超时 / 域名解析不了）。
            // 统一脱敏会把含地址的消息整条换成「请求无效」，这里保留地址并说明建议查什么。
            ErrorResultMaps.markFailedPreservingUrls(result, ErrorCode.BAD_GATEWAY,
                    "连不上漏洞运营平台 " + properties.getApiBaseUrl() + "：" + rootCauseMessage(ex)
                            + "。请确认地址与端口正确，且后端所在环境能访问该地址（容器部署时指容器内）。");
            return result;
        } catch (Exception ex) {
            ErrorResultMaps.markFailedPreservingUrls(result, ErrorCode.BAD_REQUEST, "连接失败：" + ex.getMessage());
            return result;
        }
    }

    private static String rootCauseMessage(Throwable ex) {
        Throwable cause = ex;
        while (cause.getCause() != null && cause.getCause() != cause) {
            cause = cause.getCause();
        }
        return cause.getMessage() == null ? ex.getClass().getSimpleName() : cause.getMessage();
    }

    private void persistCurrent() {
        upsertSetting(KEY_API_BASE_URL, normalizeBaseUrl(properties.getApiBaseUrl()), "漏洞运营集成：API 根地址");
        upsertSetting(KEY_ENABLED, bool(properties.isEnabled()), "漏洞运营集成：是否启用");
        upsertSetting(KEY_AUTO_SYNC_ON_CHANGE, bool(properties.isAutoSyncOnChange()), "漏洞运营集成：系统档案变更后自动同步");
        upsertSetting(KEY_AUTO_SYNC_FINDINGS, bool(properties.isAutoSyncFindingsOnScan()), "漏洞运营集成：扫描完成后自动同步漏洞");
        upsertSetting(KEY_SYNC_FINDING_STATUSES, properties.getSyncFindingStatuses(), "漏洞运营集成：允许同步的漏洞状态");
        if (StringUtils.hasText(properties.getSyncToken())) {
            upsertSetting(KEY_SYNC_TOKEN, properties.getSyncToken(), "漏洞运营集成：同步令牌");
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

    private String readString(String key) {
        Optional<SystemSetting> setting = systemSettingRepository.findBySettingKey(key);
        if (!setting.isPresent() || !StringUtils.hasText(setting.get().getSettingValue())) {
            return null;
        }
        return setting.get().getSettingValue().trim();
    }

    private static String normalizeBaseUrl(String url) {
        if (url == null) {
            return "";
        }
        String trimmed = url.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    private static String bool(boolean value) {
        return value ? "true" : "false";
    }

    private String normalizeSyncFindingStatuses(List<String> statuses) {
        if (statuses == null || statuses.isEmpty()) {
            return "";
        }
        Set<String> parsed = FindingSyncEligibility.parseStatuses(String.join(",", statuses));
        if (parsed.isEmpty()) {
            return "";
        }
        List<String> ordered = new ArrayList<String>();
        for (String status : FindingSyncEligibility.ALL_SYNCABLE_STATUSES) {
            if (parsed.contains(status)) {
                ordered.add(status);
            }
        }
        if (ordered.isEmpty()) {
            throw new IllegalArgumentException("未选择有效的漏洞状态");
        }
        return String.join(",", ordered);
    }
}
