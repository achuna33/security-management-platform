package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.component.nexus.NexusPomClient;
import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.config.ScaSettingsDefaults;
import com.codeaudit.code_audit_backend.dto.ScaSettingsDTO;
import com.codeaudit.code_audit_backend.dto.ScaSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelAdminService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class ScaSettingsServiceTest {

    @Mock
    private SystemSettingRepository systemSettingRepository;

    @Mock
    private VulnIntelAdminService vulnIntelAdminService;

    @Mock
    private NexusPomClient nexusPomClient;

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
        service = new ScaSettingsService(runtimeConfig, systemSettingRepository, vulnIntelAdminService, nexusPomClient);
        lenient().when(systemSettingRepository.findBySettingKey(any(String.class)))
                .thenReturn(Optional.<SystemSetting>empty());
        lenient().when(systemSettingRepository.save(any(SystemSetting.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        lenient().when(vulnIntelAdminService.getStatus()).thenReturn(null);
    }

    @Test
    void updateSettings_persistsAndAppliesRuntimeValues() {
        ScaSettingsUpdateDTO update = new ScaSettingsUpdateDTO();
        update.setMaxPackages(500);
        update.setReachabilityEnabled(true);

        service.updateSettings(update);

        assertEquals(500, runtimeConfig.getMaxPackages());
        assertTrue(runtimeConfig.isReachabilityEnabled());
        verify(systemSettingRepository, atLeastOnce()).save(any(SystemSetting.class));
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
        assertFalse(runtimeConfig.isOnlineFallback());
    }

    @Test
    void updateSettings_rejectsDisablingAllIntelSources() {
        ScaSettingsUpdateDTO update = new ScaSettingsUpdateDTO();
        update.setLocalFirst(false);
        update.setOnlineFallback(false);

        assertThrows(IllegalArgumentException.class, () -> service.updateSettings(update));
    }

    @Test
    void nexusPassword_isPersistedButNotReturnedInDto() {
        ScaSettingsUpdateDTO update = new ScaSettingsUpdateDTO();
        update.setNexusEnabled(true);
        update.setNexusBaseUrl("http://nexus.local:8081");
        update.setNexusRepository("maven-public");
        update.setNexusUsername("admin");
        update.setNexusPassword("s3cret");

        ScaSettingsDTO dto = service.updateSettings(update);

        assertTrue(dto.isNexusPasswordConfigured());
        assertTrue(runtimeConfig.isNexusPasswordConfigured());
        assertEquals("s3cret", runtimeConfig.getNexusPassword());

        ArgumentCaptor<SystemSetting> captor = ArgumentCaptor.forClass(SystemSetting.class);
        verify(systemSettingRepository, atLeastOnce()).save(captor.capture());
        List<String> keys = captor.getAllValues().stream()
                .map(SystemSetting::getSettingKey)
                .collect(Collectors.toList());
        assertTrue(keys.contains("sca.nexus.password"));
        SystemSetting passwordSetting = captor.getAllValues().stream()
                .filter(s -> "sca.nexus.password".equals(s.getSettingKey()))
                .reduce((a, b) -> b)
                .orElseThrow(AssertionError::new);
        assertEquals("s3cret", passwordSetting.getSettingValue());
        assertFalse(dto.toString().contains("s3cret"));
    }

    @Test
    void emptyNexusPassword_doesNotClearExisting() {
        runtimeConfig.setNexusPasswordInternal("keep-me");
        ScaSettingsUpdateDTO update = new ScaSettingsUpdateDTO();
        update.setNexusPassword("");
        update.setNexusBaseUrl("http://nexus.local");
        service.updateSettings(update);
        assertEquals("keep-me", runtimeConfig.getNexusPassword());
    }

    @Test
    void dependencyFetchRepositories_persistAndApplyPerEcosystem() {
        ScaSettingsUpdateDTO update = new ScaSettingsUpdateDTO();
        update.setNexusEnabled(true);
        update.setNexusBaseUrl("http://nexus.local");
        update.setNexusRepository("maven-public");
        update.setNexusNpmRepository("npm-proxy");
        update.setNexusGoRepository("go-proxy");
        update.setNexusComposerRepository("");

        ScaSettingsDTO dto = service.updateSettings(update);

        assertEquals("npm-proxy", dto.getNexusNpmRepository());
        assertEquals("go-proxy", runtimeConfig.getNexusGoRepository());
        // 空串显式清除：Composer 回退"不接管"
        assertEquals("", runtimeConfig.getNexusComposerRepository());

        ArgumentCaptor<SystemSetting> captor = ArgumentCaptor.forClass(SystemSetting.class);
        verify(systemSettingRepository, atLeastOnce()).save(captor.capture());
        List<String> keys = captor.getAllValues().stream()
                .map(SystemSetting::getSettingKey)
                .collect(Collectors.toList());
        assertTrue(keys.contains("sca.nexus.npm-repository"));
        assertTrue(keys.contains("sca.nexus.go-repository"));
        assertTrue(keys.contains("sca.nexus.composer-repository"));
    }
}
