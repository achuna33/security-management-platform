package com.codeaudit.code_audit_backend.integration.vulnops;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.client.HttpStatusCodeException;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * TODO-017：report-system（vuln-ops）失败体升级为平台标准六字段后，
 * 调用方解析顺序 message → 旧 {error} 方言 → statusText 的回归钉死。
 */
class VulnOpsApiClientErrorMessageTest {

    private final VulnOpsApiClient client = new VulnOpsApiClient(
            new VulnOpsIntegrationProperties(), new ObjectMapper());

    @Test
    void readsMessageFromStandardBodyFirst() {
        HttpStatusCodeException ex = exception(HttpStatus.BAD_REQUEST,
                "{\"success\":false,\"errorCode\":\"VALIDATION_FAILED\","
                        + "\"message\":\"系统名称不能为空\",\"retryable\":false,\"requestId\":\"ab12cd34\"}");
        assertEquals("系统名称不能为空", client.extractErrorMessage(ex));
    }

    @Test
    void fallsBackToLegacyErrorDialect() {
        HttpStatusCodeException ex = exception(HttpStatus.BAD_REQUEST,
                "{\"error\":\"legacy message\"}");
        assertEquals("legacy message", client.extractErrorMessage(ex));
    }

    @Test
    void fallsBackToErrorCodeWhenMessageMissing() {
        HttpStatusCodeException ex = exception(HttpStatus.UNAUTHORIZED,
                "{\"success\":false,\"errorCode\":\"UNAUTHORIZED\",\"message\":\"\","
                        + "\"retryable\":false}");
        assertEquals("UNAUTHORIZED", client.extractErrorMessage(ex));
    }

    @Test
    void fallsBackToStatusTextForNonJsonBody() {
        HttpStatusCodeException ex = exception(HttpStatus.SERVICE_UNAVAILABLE, "plain text");
        assertEquals("Service Unavailable", client.extractErrorMessage(ex));
    }

    private static HttpStatusCodeException exception(HttpStatus status, String body) {
        byte[] payload = body.getBytes(StandardCharsets.UTF_8);
        if (status.is5xxServerError()) {
            return org.springframework.web.client.HttpServerErrorException.create(
                    status, status.getReasonPhrase(), new HttpHeaders(),
                    payload, StandardCharsets.UTF_8);
        }
        return org.springframework.web.client.HttpClientErrorException.create(
                status, status.getReasonPhrase(), new HttpHeaders(),
                payload, StandardCharsets.UTF_8);
    }
}
