package com.audit.service;

import com.audit.dto.SastIntegrationConfigDto;
import com.audit.integration.sast.SastIntegrationProperties;
import com.audit.model.SastIntegrationConfig;
import com.audit.repository.SastIntegrationConfigRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.Date;

@Service
public class SastIntegrationConfigService {

    @Autowired
    private SastIntegrationConfigRepository configRepository;

    @Autowired
    private SastIntegrationProperties fallbackProperties;

    public EffectiveConfig getEffectiveConfig() {
        SastIntegrationConfig config = configRepository.findTopByOrderByUpdatedAtDesc().orElse(null);
        if (config != null) {
            return new EffectiveConfig(
                    Boolean.TRUE.equals(config.getEnabled()),
                    trimToNull(config.getSyncToken()),
                    trimToNull(config.getApiBaseUrl()),
                    true);
        }
        return new EffectiveConfig(
                fallbackProperties.isEnabled(),
                trimToNull(fallbackProperties.getSyncToken()),
                trimToNull(fallbackProperties.getApiBaseUrl()),
                false);
    }

    public SastIntegrationConfigDto getConfig() {
        SastIntegrationConfig config = configRepository.findTopByOrderByUpdatedAtDesc().orElse(null);
        if (config == null) {
            EffectiveConfig effective = getEffectiveConfig();
            SastIntegrationConfigDto dto = new SastIntegrationConfigDto();
            dto.setEnabled(effective.isEnabled());
            dto.setApiBaseUrl(effective.getApiBaseUrl());
            dto.setSyncToken(null);
            dto.setSyncTokenConfigured(StringUtils.hasText(effective.getSyncToken()));
            return dto;
        }
        return toDto(config);
    }

    @Transactional
    public SastIntegrationConfigDto saveConfig(SastIntegrationConfigDto dto) {
        if (dto == null) {
            throw new IllegalArgumentException("配置不能为空");
        }
        SastIntegrationConfig config = configRepository.findTopByOrderByUpdatedAtDesc()
                .orElseGet(this::createUnsavedDefaultConfig);
        if (dto.getEnabled() != null) {
            config.setEnabled(dto.getEnabled());
        }
        if (StringUtils.hasText(dto.getSyncToken())) {
            config.setSyncToken(dto.getSyncToken().trim());
        }
        config.setApiBaseUrl(trimToNull(dto.getApiBaseUrl()));
        validateForEnable(config);
        config.setUpdatedAt(new Date());
        SastIntegrationConfig saved = configRepository.save(config);
        return toDto(saved);
    }

    private void validateForEnable(SastIntegrationConfig config) {
        if (Boolean.TRUE.equals(config.getEnabled()) && !StringUtils.hasText(config.getSyncToken())) {
            throw new IllegalArgumentException("启用代码审计集成前请填写 X-Integration-Token");
        }
        if (Boolean.TRUE.equals(config.getEnabled()) && !StringUtils.hasText(config.getApiBaseUrl())) {
            throw new IllegalArgumentException("启用代码审计集成前请填写随影·代码审计系统 API 地址");
        }
    }

    private SastIntegrationConfig createUnsavedDefaultConfig() {
        SastIntegrationConfig config = new SastIntegrationConfig();
        EffectiveConfig effective = getEffectiveConfig();
        config.setEnabled(effective.isEnabled());
        config.setSyncToken(effective.getSyncToken());
        config.setApiBaseUrl(effective.getApiBaseUrl());
        Date now = new Date();
        config.setCreatedAt(now);
        config.setUpdatedAt(now);
        return config;
    }

    private SastIntegrationConfigDto toDto(SastIntegrationConfig config) {
        SastIntegrationConfigDto dto = new SastIntegrationConfigDto();
        dto.setId(config.getId());
        dto.setEnabled(config.getEnabled());
        dto.setApiBaseUrl(config.getApiBaseUrl());
        dto.setSyncToken(null);
        dto.setSyncTokenConfigured(StringUtils.hasText(config.getSyncToken()));
        return dto;
    }

    private String trimToNull(String value) {
        return StringUtils.hasText(value) ? value.trim() : null;
    }

    public static class EffectiveConfig {
        private final boolean enabled;
        private final String syncToken;
        private final String apiBaseUrl;
        private final boolean databaseConfigured;

        public EffectiveConfig(boolean enabled, String syncToken, String apiBaseUrl, boolean databaseConfigured) {
            this.enabled = enabled;
            this.syncToken = syncToken;
            this.apiBaseUrl = apiBaseUrl;
            this.databaseConfigured = databaseConfigured;
        }

        public boolean isEnabled() {
            return enabled;
        }

        public String getSyncToken() {
            return syncToken;
        }

        public String getApiBaseUrl() {
            return apiBaseUrl;
        }

        public boolean isDatabaseConfigured() {
            return databaseConfigured;
        }
    }
}
