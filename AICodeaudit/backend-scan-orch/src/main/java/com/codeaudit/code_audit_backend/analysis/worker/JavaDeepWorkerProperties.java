package com.codeaudit.code_audit_backend.analysis.worker;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Data
@Component
@ConfigurationProperties(prefix = "analysis.java-deep.worker")
public class JavaDeepWorkerProperties {

    /** Whether JAVA_DEEP should call the external Java 17/21 worker. */
    private boolean enabled = false;

    /** Worker base URL, for example http://java-analysis-worker:18083. */
    private String endpoint = "";

    /** Optional shared token sent with X-Worker-Token. */
    private String apiKey = "";

    /** Header name used for worker token authentication. */
    private String authHeaderName = "X-Worker-Token";

    private int connectTimeoutMillis = 3000;

    private int readTimeoutMillis = 60000;

    private int pollIntervalMillis = 1500;

    private int pollTimeoutSeconds = 3600;

    /** If remote worker fails, fallback to Phase 0 compatible in-process implementation. */
    private boolean fallbackToCompat = false;

    public boolean remoteAvailable() {
        return enabled && StringUtils.hasText(endpoint);
    }

    public String normalizedEndpoint() {
        if (!StringUtils.hasText(endpoint)) {
            return "";
        }
        return endpoint.trim().replaceAll("/+$", "");
    }
}
