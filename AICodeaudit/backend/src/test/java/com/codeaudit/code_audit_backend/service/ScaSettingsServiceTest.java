package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.config.ScaSettingsDefaults;
import com.codeaudit.code_audit_backend.dto.ScaSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelAdminService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ScaSettingsServiceTest {

    @Mock
    private SystemSettingRepository systemSettingRepository;

    @Mock
    private VulnIntelAdminService vulnIntelAdminService;

    private ScaRuntimeConfig runtimeConfig;
    private ScaSettingsService service;

    @BeforeEach
    void setUp() {
        runtimeConfig = new ScaRuntimeConfig(
                ScaSettingsDefaults.SCAN_ENABLED,
                ScaSettingsDefaults.FAIL_SOFT,
                ScaSettingsDefaults.MAX_PACKAGES,
                ScaSettingsDefaults.JAR_UNPACK_MAX_DEPTH,
                ScaSettingsDefaults.INCLUDE_TEST_SCOPE,
                ScaSettingsDefaults.REQUIRE_RESOLVED_VERSION,
                ScaSettingsDefaults.REACHABILITY_ENABLED,
                ScaSettingsDefaults.SYNC_TO_AI_QUEUE,
                ScaSettingsDefaults.VULN_INTEL_ENABLED,
                ScaSettingsDefaults.LOCAL_FIRST,
                ScaSettingsDefaults.ONLINE_FALLBACK,
                ScaSettingsDefaults.SYFT_ENABLED,
                ScaSettingsDefaults.SYFT_BINARY,
                ScaSettingsDefaults.SYFT_TIMEOUT_SECONDS);
        service = new ScaSettingsService(runtimeConfig, systemSettingRepository, vulnIntelAdminService);
        when(systemSettingRepository.findBySettingKey(any(String.class))).thenReturn(Optional.<SystemSetting>empty());
        when(systemSettingRepository.save(any(SystemSetting.class))).thenAnswer(invocation -> invocation.getArgument(0));
    }

    @Test
    void updateSettings_persistsAndAppliesRuntimeValues() {
        ScaSettingsUpdateDTO update = new ScaSettingsUpdateDTO();
        update.setMaxPackages(500);
        update.setReachabilityEnabled(true);

        service.updateSettings(update);

        assertEquals(500, runtimeConfig.getMaxPackages());
        assertTrue(runtimeConfig.isReachabilityEnabled());
        verify(systemSettingRepository).save(any(SystemSetting.class));
    }

    @Test
    void resetToRecommendedDefaults_appliesBestPracticeValues() {
        ScaSettingsUpdateDTO custom = new ScaSettingsUpdateDTO();
        custom.setMaxPackages(100);
        custom.setReachabilityEnabled(false);
        service.updateSettings(custom);

        service.resetToRecommendedDefaults();

        assertEquals(ScaSettingsDefaults.MAX_PACKAGES, runtimeConfig.getMaxPackages());
        assertTrue(runtimeConfig.isReachabilityEnabled());
    }

    @Test
    void updateSettings_rejectsDisablingAllIntelSources() {
        ScaSettingsUpdateDTO update = new ScaSettingsUpdateDTO();
        update.setLocalFirst(false);
        update.setOnlineFallback(false);

        assertThrows(IllegalArgumentException.class, () -> service.updateSettings(update));
    }
}
