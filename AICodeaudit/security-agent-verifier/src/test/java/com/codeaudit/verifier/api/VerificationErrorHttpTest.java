package com.codeaudit.verifier.api;

import com.codeaudit.verifier.common.WorkerErrorCode;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * worker-v1 错误契约的 HTTP 级验证（TODO-017）：鉴权拦截器 / advice 产出的失败体
 * 必须是标准六字段形态（success/errorCode/message/retryable/requestId）。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "security-agent-verifier.admin-token=secret"
})
class VerificationErrorHttpTest {

    @Autowired
    private TestRestTemplate restTemplate;

    @Test
    void unauthorizedWritesStandardBody() {
        ResponseEntity<Map> response = restTemplate.getForEntity(
                "/worker/v1/security-agent/status", Map.class);
        assertEquals(HttpStatus.UNAUTHORIZED, response.getStatusCode());
        Map<?, ?> body = response.getBody();
        assertEquals(Boolean.FALSE, body.get("success"));
        assertEquals(WorkerErrorCode.UNAUTHORIZED.getCode(), body.get("errorCode"));
        assertEquals(Boolean.FALSE, body.get("retryable"));
        assertTrue(body.containsKey("requestId"));
        assertFalse(body.containsKey("error"), "旧 {error} 方言必须退役");
    }

    @Test
    void resultNotReadyAnswersConflictWithWorkerCode() {
        HttpHeaders headers = new HttpHeaders();
        headers.set("X-Worker-Token", "secret");
        ResponseEntity<Map> response = restTemplate.exchange(
                "/worker/v1/security-agent/runs/never-completed/result",
                HttpMethod.GET, new HttpEntity<Void>(headers), Map.class);
        assertEquals(HttpStatus.CONFLICT, response.getStatusCode());
        Map<?, ?> body = response.getBody();
        assertEquals(WorkerErrorCode.WORKER_RESULT_NOT_READY.getCode(), body.get("errorCode"));
        assertEquals(Boolean.FALSE, body.get("success"));
        assertEquals(Boolean.FALSE, body.get("retryable"));
    }

    @Test
    void malformedBodyAnswersValidationFailed() {
        HttpHeaders headers = new HttpHeaders();
        headers.set("X-Worker-Token", "secret");
        headers.set("Content-Type", "application/json");
        ResponseEntity<Map> response = restTemplate.exchange(
                "/worker/v1/security-agent/verify",
                HttpMethod.POST, new HttpEntity<>("{not-json", headers), Map.class);
        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertEquals(WorkerErrorCode.VALIDATION_FAILED.getCode(),
                response.getBody().get("errorCode"));
    }
}
