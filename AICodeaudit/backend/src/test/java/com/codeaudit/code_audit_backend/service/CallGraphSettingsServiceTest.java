package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.config.CallGraphSettingsDefaults;
import com.codeaudit.code_audit_backend.dto.CallGraphSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CallGraphSettingsServiceTest {

    @Mock
    private SystemSettingRepository systemSettingRepository;

    private CallGraphRuntimeConfig runtimeConfig;
    private CallGraphSettingsService service;

    @BeforeEach
    void setUp() {
        runtimeConfig = new CallGraphRuntimeConfig(
                CallGraphSettingsDefaults.UNPACK_MAX_DEPTH,
                CallGraphSettingsDefaults.DEFAULT_SCAN_MODE);
        service = new CallGraphSettingsService(runtimeConfig, systemSettingRepository);
        when(systemSettingRepository.findBySettingKey(any(String.class))).thenReturn(Optional.<SystemSetting>empty());
        when(systemSettingRepository.save(any(SystemSetting.class))).thenAnswer(inv -> inv.getArgument(0));
    }

    @Test
    void updateSettings_clampsAndAppliesDepth() {
        CallGraphSettingsUpdateDTO update = new CallGraphSettingsUpdateDTO();
        update.setUnpackMaxDepth(5);

        service.updateSettings(update);

        assertEquals(5, runtimeConfig.resolvedUnpackMaxDepth());
    }

    @Test
    void resetToRecommendedDefaults_usesTwoLayers() {
        CallGraphSettingsUpdateDTO update = new CallGraphSettingsUpdateDTO();
        update.setUnpackMaxDepth(1);
        service.updateSettings(update);

        service.resetToRecommendedDefaults();

        assertEquals(CallGraphSettingsDefaults.UNPACK_MAX_DEPTH, runtimeConfig.resolvedUnpackMaxDepth());
    }
}
