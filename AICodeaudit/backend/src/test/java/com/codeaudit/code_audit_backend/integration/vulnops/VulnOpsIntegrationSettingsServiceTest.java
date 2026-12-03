package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.ResourceAccessException;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;

import java.net.ConnectException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * TODO-241（运维验收 OPS-17）：漏洞运营「测试连接」的失败结果要说清连到了哪里、哪一步失败、建议查什么。
 */
class VulnOpsIntegrationSettingsServiceTest {

    private VulnOpsIntegrationProperties properties;
    private VulnOpsApiClient apiClient;
    private VulnOpsIntegrationSettingsService service;

    @BeforeEach
    void setUp() {
        properties = new VulnOpsIntegrationProperties();
        properties.setApiBaseUrl("http://vulnops.internal:8080");
        properties.setSyncToken("integration-secret-token");
        properties.setEnabled(true);
        apiClient = mock(VulnOpsApiClient.class);
        service = new VulnOpsIntegrationSettingsService(properties, apiClient, mock(SystemSettingRepository.class));
    }

    @Test
    void connectionLevelFailureNamesTheTargetAndTheRootCause() {
        when(apiClient.listSystems()).thenThrow(new ResourceAccessException(
                "I/O error on POST request for \"http://vulnops.internal:8080/api/systems\": Connection refused",
                new ConnectException("Connection refused")));

        Map<String, Object> result = service.testConnection();

        assertEquals(Boolean.FALSE, result.get("success"));
        assertEquals(ErrorCode.BAD_GATEWAY.getCode(), result.get("errorCode"));
        String message = String.valueOf(result.get("message"));
        assertTrue(message.contains("vulnops.internal:8080"), "应说明连的是哪个地址");
        assertTrue(message.contains("Connection refused"), "应给出根因");
        assertTrue(message.contains("后端所在环境"), "应给出排查建议");
        assertFalse(message.contains("integration-secret-token"), "同步令牌不得出现在提示里");
    }

    @Test
    void httpFailureKeepsStatusCodeAndServerMessage() {
        HttpClientErrorException unauthorized = new HttpClientErrorException(HttpStatus.UNAUTHORIZED, "401 Unauthorized",
                "{\"message\":\"token invalid\"}".getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8);
        when(apiClient.listSystems()).thenThrow(unauthorized);
        when(apiClient.extractErrorMessage(any())).thenReturn("token invalid");

        Map<String, Object> result = service.testConnection();

        String message = String.valueOf(result.get("message"));
        assertTrue(message.contains("HTTP 401"), message);
        assertTrue(message.contains("token invalid"), message);
    }

    @Test
    void unconfiguredIntegrationAsksToSaveFirst() {
        properties.setEnabled(false);

        Map<String, Object> result = service.testConnection();

        assertEquals(Boolean.FALSE, result.get("success"));
        assertTrue(String.valueOf(result.get("message")).contains("请先保存"));
    }
}
