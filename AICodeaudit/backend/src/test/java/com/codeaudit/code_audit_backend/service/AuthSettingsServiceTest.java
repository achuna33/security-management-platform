package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.AuthSettingsDTO;
import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import com.codeaudit.code_audit_backend.security.AuthPolicyRuntimeConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthSettingsServiceTest {

    private static final int ONE_DAY_MINUTES = 24 * 60;

    @Mock
    private SystemSettingRepository systemSettingRepository;

    private AuthPolicyRuntimeConfig runtimeConfig;
    private AuthSettingsService service;

    @BeforeEach
    void setUp() {
        // 出厂默认 24h（与 application.properties 的 86400000 对齐）
        runtimeConfig = new AuthPolicyRuntimeConfig(24L * 60L * 60L * 1000L);
        service = new AuthSettingsService(runtimeConfig, systemSettingRepository);
        lenient().when(systemSettingRepository.findBySettingKey(any(String.class)))
                .thenReturn(Optional.<SystemSetting>empty());
        lenient().when(systemSettingRepository.save(any(SystemSetting.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
    }

    @Test
    void update_appliesRuntimeValueAndPersistsToSystemSettings() {
        AuthSettingsDTO dto = service.updateTokenExpirationMinutes(60);

        assertEquals(60L * 60L * 1000L, runtimeConfig.getTokenExpirationMs());
        assertEquals(Integer.valueOf(60), dto.getTokenExpirationMinutes());

        ArgumentCaptor<SystemSetting> captor = ArgumentCaptor.forClass(SystemSetting.class);
        verify(systemSettingRepository, atLeastOnce()).save(captor.capture());
        SystemSetting saved = captor.getValue();
        assertEquals(AuthSettingsService.TOKEN_EXPIRATION_KEY, saved.getSettingKey());
        assertEquals(String.valueOf(60L * 60L * 1000L), saved.getSettingValue());
        assertEquals("security", saved.getSettingType());
        assertEquals(Boolean.TRUE, saved.isEnabled());
    }

    @Test
    void update_rejectsOutOfRangeValues() {
        assertThrows(IllegalArgumentException.class, () -> service.updateTokenExpirationMinutes(null));
        assertThrows(IllegalArgumentException.class,
                () -> service.updateTokenExpirationMinutes(AuthPolicyRuntimeConfig.MIN_TOKEN_EXPIRATION_MINUTES - 1));
        assertThrows(IllegalArgumentException.class,
                () -> service.updateTokenExpirationMinutes(AuthPolicyRuntimeConfig.MAX_TOKEN_EXPIRATION_MINUTES + 1));
    }

    @Test
    void update_acceptsBoundaryValues() {
        service.updateTokenExpirationMinutes(AuthPolicyRuntimeConfig.MIN_TOKEN_EXPIRATION_MINUTES);
        assertEquals(AuthPolicyRuntimeConfig.MIN_TOKEN_EXPIRATION_MINUTES * 60L * 1000L,
                runtimeConfig.getTokenExpirationMs());

        service.updateTokenExpirationMinutes(AuthPolicyRuntimeConfig.MAX_TOKEN_EXPIRATION_MINUTES);
        assertEquals(AuthPolicyRuntimeConfig.MAX_TOKEN_EXPIRATION_MINUTES * 60L * 1000L,
                runtimeConfig.getTokenExpirationMs());
    }

    @Test
    void reset_returnsToStartupDefaultAndPersists() {
        service.updateTokenExpirationMinutes(30);

        AuthSettingsDTO dto = service.resetToDefault();

        assertEquals(24L * 60L * 60L * 1000L, runtimeConfig.getTokenExpirationMs());
        assertEquals(Integer.valueOf(ONE_DAY_MINUTES), dto.getTokenExpirationMinutes());
        assertEquals(Integer.valueOf(ONE_DAY_MINUTES), dto.getDefaultMinutes());
        verify(systemSettingRepository, atLeastOnce()).save(any(SystemSetting.class));
    }

    @Test
    void loadPersisted_overridesStartupDefault() {
        when(systemSettingRepository.findBySettingKey(eq(AuthSettingsService.TOKEN_EXPIRATION_KEY)))
                .thenReturn(Optional.of(setting("7200000"))); // 2h

        service.loadPersistedSettings();

        assertEquals(7200000L, runtimeConfig.getTokenExpirationMs());
    }

    @Test
    void loadPersisted_clampsTamperedOutOfRangeValue() {
        when(systemSettingRepository.findBySettingKey(eq(AuthSettingsService.TOKEN_EXPIRATION_KEY)))
                .thenReturn(Optional.of(setting("1000"))); // 1s，越界

        service.loadPersistedSettings();

        assertEquals(AuthPolicyRuntimeConfig.MIN_TOKEN_EXPIRATION_MINUTES * 60L * 1000L,
                runtimeConfig.getTokenExpirationMs());
    }

    @Test
    void loadPersisted_ignoresMissingOrInvalidRows() {
        when(systemSettingRepository.findBySettingKey(eq(AuthSettingsService.TOKEN_EXPIRATION_KEY)))
                .thenReturn(Optional.empty());
        service.loadPersistedSettings();
        assertEquals(24L * 60L * 60L * 1000L, runtimeConfig.getTokenExpirationMs());

        when(systemSettingRepository.findBySettingKey(eq(AuthSettingsService.TOKEN_EXPIRATION_KEY)))
                .thenReturn(Optional.of(setting("not-a-number")));
        service.loadPersistedSettings();
        assertEquals(24L * 60L * 60L * 1000L, runtimeConfig.getTokenExpirationMs());
    }

    @Test
    void getSettings_returnsRangeMetadata() {
        AuthSettingsDTO dto = service.getSettings();

        assertEquals(Integer.valueOf(ONE_DAY_MINUTES), dto.getTokenExpirationMinutes());
        assertEquals(Integer.valueOf(ONE_DAY_MINUTES), dto.getDefaultMinutes());
        assertEquals(Integer.valueOf(AuthPolicyRuntimeConfig.MIN_TOKEN_EXPIRATION_MINUTES), dto.getMinMinutes());
        assertEquals(Integer.valueOf(AuthPolicyRuntimeConfig.MAX_TOKEN_EXPIRATION_MINUTES), dto.getMaxMinutes());
    }

    private static SystemSetting setting(String value) {
        SystemSetting setting = new SystemSetting();
        setting.setSettingKey(AuthSettingsService.TOKEN_EXPIRATION_KEY);
        setting.setSettingValue(value);
        setting.setSettingType("security");
        setting.setEnabled(true);
        return setting;
    }
}
