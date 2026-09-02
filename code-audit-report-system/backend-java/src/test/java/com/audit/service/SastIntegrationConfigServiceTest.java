package com.audit.service;

import com.audit.dto.SastIntegrationConfigDto;
import com.audit.integration.sast.SastIntegrationProperties;
import com.audit.model.SastIntegrationConfig;
import com.audit.repository.SastIntegrationConfigRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SastIntegrationConfigServiceTest {

    @Test
    void savesTokenWithoutReturningSecret() {
        SastIntegrationConfigRepository repository = mock(SastIntegrationConfigRepository.class);
        when(repository.findTopByOrderByUpdatedAtDesc()).thenReturn(Optional.empty());
        when(repository.save(any(SastIntegrationConfig.class))).thenAnswer(invocation -> {
            SastIntegrationConfig config = invocation.getArgument(0);
            config.setId(1L);
            return config;
        });

        SastIntegrationConfigService service = service(repository, fallbackProperties(false, null));
        SastIntegrationConfigDto dto = new SastIntegrationConfigDto();
        dto.setEnabled(true);
        dto.setSyncToken("  shared-secret  ");
        dto.setApiBaseUrl(" http://127.0.0.1:8080/api ");

        SastIntegrationConfigDto saved = service.saveConfig(dto);

        ArgumentCaptor<SastIntegrationConfig> captor = ArgumentCaptor.forClass(SastIntegrationConfig.class);
        org.mockito.Mockito.verify(repository).save(captor.capture());
        assertTrue(captor.getValue().getEnabled());
        assertEquals("shared-secret", captor.getValue().getSyncToken());
        assertEquals("http://127.0.0.1:8080/api", captor.getValue().getApiBaseUrl());
        assertTrue(saved.getSyncTokenConfigured());
        assertNull(saved.getSyncToken());
    }

    @Test
    void usesPropertyFallbackWhenDatabaseConfigMissing() {
        SastIntegrationConfigRepository repository = mock(SastIntegrationConfigRepository.class);
        when(repository.findTopByOrderByUpdatedAtDesc()).thenReturn(Optional.empty());

        SastIntegrationConfigService service = service(repository, fallbackProperties(true, "env-secret"));

        SastIntegrationConfigService.EffectiveConfig config = service.getEffectiveConfig();

        assertTrue(config.isEnabled());
        assertEquals("env-secret", config.getSyncToken());
        assertEquals("http://127.0.0.1:8080/api", config.getApiBaseUrl());
        assertEquals(false, config.isDatabaseConfigured());
    }

    private SastIntegrationConfigService service(
            SastIntegrationConfigRepository repository,
            SastIntegrationProperties properties) {
        SastIntegrationConfigService service = new SastIntegrationConfigService();
        ReflectionTestUtils.setField(service, "configRepository", repository);
        ReflectionTestUtils.setField(service, "fallbackProperties", properties);
        return service;
    }

    private SastIntegrationProperties fallbackProperties(boolean enabled, String token) {
        SastIntegrationProperties properties = new SastIntegrationProperties();
        properties.setEnabled(enabled);
        properties.setSyncToken(token);
        properties.setApiBaseUrl("http://127.0.0.1:8080/api");
        return properties;
    }
}
