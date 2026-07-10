package com.codeaudit.code_audit_backend.vulnintel;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

/**
 * 外网 registry 查询专用客户端（更短超时）。
 */
@Component
public class ComponentRiskRegistryClient {

    private final RestTemplate restTemplate;

    public ComponentRiskRegistryClient(
            @Value("${component.risk.registry-connect-timeout-ms:3000}") int connectTimeoutMs,
            @Value("${component.risk.registry-read-timeout-ms:5000}") int readTimeoutMs) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(connectTimeoutMs);
        factory.setReadTimeout(readTimeoutMs);
        this.restTemplate = new RestTemplate(factory);
    }

    public RestTemplate getRestTemplate() {
        return restTemplate;
    }
}
