package com.audit.integration.sast;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;

@Data
@Component
@ConfigurationProperties(prefix = "integration.sast")
public class SastIntegrationProperties {

    /** Shared secret for X-Integration-Token header from AICodeaudit; empty uses built-in default */
    private String syncToken = "";

    private boolean enabled = true;

    @PostConstruct
    public void applyDefaultSyncToken() {
        if (!StringUtils.hasText(syncToken)) {
            syncToken = IntegrationSyncConstants.DEFAULT_SYNC_TOKEN;
        }
    }
}
