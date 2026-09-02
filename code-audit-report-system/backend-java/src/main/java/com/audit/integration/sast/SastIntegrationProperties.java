package com.audit.integration.sast;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Data
@Component
@ConfigurationProperties(prefix = "integration.sast")
public class SastIntegrationProperties {

    /** Shared secret for X-Integration-Token header from AICodeaudit. */
    private String syncToken = "";

    /** AICodeaudit API base URL, for example http://127.0.0.1:8080/api. */
    private String apiBaseUrl = "";

    private boolean enabled = false;
}
