package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.config.CallGraphSettingsDefaults;
import com.codeaudit.code_audit_backend.dto.CallGraphSettingsDTO;
import com.codeaudit.code_audit_backend.dto.CallGraphSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class CallGraphSettingsService {

    private static final String SETTING_KEY = "sast.callgraph.unpack-max-depth";
    private static final String SCAN_MODE_SETTING_KEY = "sast.default-scan-mode";
    private static final String SETTING_TYPE = "sast";

    private final CallGraphRuntimeConfig runtimeConfig;
    private final SystemSettingRepository systemSettingRepository;

    @PostConstruct
    public void loadPersistedSettings() {
        Integer depth = readInteger(SETTING_KEY);
        if (depth != null) {
            runtimeConfig.setUnpackMaxDepth(depth);
        }
        String scanMode = readString(SCAN_MODE_SETTING_KEY);
        if (StringUtils.hasText(scanMode)) {
            runtimeConfig.setDefaultScanMode(scanMode);
        }
    }

    public CallGraphSettingsDTO getSettings() {
        return runtimeConfig.toDto();
    }

    public CallGraphSettingsDTO getRecommendedDefaults() {
        CallGraphSettingsDTO dto = new CallGraphSettingsDTO();
        dto.setUnpackMaxDepth(CallGraphSettingsDefaults.UNPACK_MAX_DEPTH);
        dto.setDefaultScanMode(CallGraphSettingsDefaults.DEFAULT_SCAN_MODE);
        return dto;
    }

    @Transactional
    public CallGraphSettingsDTO resetToRecommendedDefaults() {
        CallGraphSettingsUpdateDTO update = new CallGraphSettingsUpdateDTO();
        update.setUnpackMaxDepth(CallGraphSettingsDefaults.UNPACK_MAX_DEPTH);
        update.setDefaultScanMode(CallGraphSettingsDefaults.DEFAULT_SCAN_MODE);
        return updateSettings(update);
    }

    @Transactional
    public CallGraphSettingsDTO updateSettings(CallGraphSettingsUpdateDTO update) {
        if (update == null) {
            throw new IllegalArgumentException("请提供设置项");
        }
        boolean changed = false;
        if (update.getUnpackMaxDepth() != null) {
            runtimeConfig.setUnpackMaxDepth(update.getUnpackMaxDepth());
            changed = true;
        }
        if (StringUtils.hasText(update.getDefaultScanMode())) {
            runtimeConfig.setDefaultScanMode(update.getDefaultScanMode());
            changed = true;
        }
        if (!changed) {
            throw new IllegalArgumentException("请提供 unpackMaxDepth 或 defaultScanMode");
        }
        persistCurrent();
        return getSettings();
    }

    private void persistCurrent() {
        SystemSetting depthSetting = systemSettingRepository.findBySettingKey(SETTING_KEY).orElseGet(SystemSetting::new);
        depthSetting.setSettingKey(SETTING_KEY);
        depthSetting.setSettingValue(String.valueOf(runtimeConfig.resolvedUnpackMaxDepth()));
        depthSetting.setDescription("SAST 调用图构建时 JAR/WAR 嵌套解包最大层数（1–10）");
        depthSetting.setSettingType(SETTING_TYPE);
        depthSetting.setEnabled(true);
        systemSettingRepository.save(depthSetting);

        SystemSetting scanModeSetting = systemSettingRepository.findBySettingKey(SCAN_MODE_SETTING_KEY)
                .orElseGet(SystemSetting::new);
        scanModeSetting.setSettingKey(SCAN_MODE_SETTING_KEY);
        scanModeSetting.setSettingValue(runtimeConfig.resolvedDefaultScanMode());
        scanModeSetting.setDescription("默认扫描模式：full（全量）| incremental（增量）| auto（CI 自动）");
        scanModeSetting.setSettingType(SETTING_TYPE);
        scanModeSetting.setEnabled(true);
        systemSettingRepository.save(scanModeSetting);
    }

    private String readString(String key) {
        Optional<SystemSetting> setting = systemSettingRepository.findBySettingKey(key);
        if (!setting.isPresent() || !StringUtils.hasText(setting.get().getSettingValue())) {
            return null;
        }
        return setting.get().getSettingValue().trim();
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
}
