package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.AuthSettingsDTO;
import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import com.codeaudit.code_audit_backend.security.AuthPolicyRuntimeConfig;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;
import java.util.Optional;

/**
 * 认证策略设置：JWT Token 有效期运行时可调，持久化到 system_settings，保存即生效免重启。
 * 仅影响新登录签发的 token；已签发 token 到原过期时间自然失效。
 */
@Service
@RequiredArgsConstructor
public class AuthSettingsService {

    private static final Logger log = LoggerFactory.getLogger(AuthSettingsService.class);

    static final String TOKEN_EXPIRATION_KEY = "security.auth.token-expiration-ms";
    private static final String SETTING_TYPE = "security";
    private static final String SETTING_DESCRIPTION = "登录 Token 有效期（毫秒），仅对新登录签发的 Token 生效";

    private final AuthPolicyRuntimeConfig runtimeConfig;
    private final SystemSettingRepository systemSettingRepository;

    @PostConstruct
    public void loadPersistedSettings() {
        Long persisted = readLong(TOKEN_EXPIRATION_KEY);
        if (persisted != null) {
            // 越界/被篡改的存量值由 setTokenExpirationMs 钳制，不阻断启动
            runtimeConfig.setTokenExpirationMs(persisted);
            log.info("Loaded persisted token expiration {}ms (raw={})", runtimeConfig.getTokenExpirationMs(), persisted);
        }
    }

    public AuthSettingsDTO getSettings() {
        AuthSettingsDTO dto = new AuthSettingsDTO();
        dto.setTokenExpirationMinutes(toMinutes(runtimeConfig.getTokenExpirationMs()));
        dto.setDefaultMinutes(toMinutes(runtimeConfig.getStartupDefaultMs()));
        dto.setMinMinutes(AuthPolicyRuntimeConfig.MIN_TOKEN_EXPIRATION_MINUTES);
        dto.setMaxMinutes(AuthPolicyRuntimeConfig.MAX_TOKEN_EXPIRATION_MINUTES);
        return dto;
    }

    @Transactional
    public AuthSettingsDTO updateTokenExpirationMinutes(Integer minutes) {
        int normalized = AuthPolicyRuntimeConfig.requireValidMinutes(minutes);
        runtimeConfig.setTokenExpirationMs(normalized * 60L * 1000L);
        persistCurrent();
        return getSettings();
    }

    @Transactional
    public AuthSettingsDTO resetToDefault() {
        runtimeConfig.resetToStartupDefault();
        persistCurrent();
        return getSettings();
    }

    private void persistCurrent() {
        SystemSetting setting = systemSettingRepository.findBySettingKey(TOKEN_EXPIRATION_KEY)
                .orElseGet(SystemSetting::new);
        setting.setSettingKey(TOKEN_EXPIRATION_KEY);
        setting.setSettingValue(String.valueOf(runtimeConfig.getTokenExpirationMs()));
        setting.setDescription(SETTING_DESCRIPTION);
        setting.setSettingType(SETTING_TYPE);
        setting.setEnabled(true);
        systemSettingRepository.save(setting);
    }

    private Long readLong(String key) {
        Optional<SystemSetting> setting = systemSettingRepository.findBySettingKey(key);
        if (!setting.isPresent() || !StringUtils.hasText(setting.get().getSettingValue())) {
            return null;
        }
        try {
            return Long.parseLong(setting.get().getSettingValue().trim());
        } catch (NumberFormatException ex) {
            log.warn("Invalid persisted value for {}: {}", key, setting.get().getSettingValue());
            return null;
        }
    }

    private static int toMinutes(long ms) {
        return (int) (ms / 60000L);
    }
}
