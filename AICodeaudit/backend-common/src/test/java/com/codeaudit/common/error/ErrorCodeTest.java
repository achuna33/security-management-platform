package com.codeaudit.common.error;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ErrorCodeTest {

    @Test
    void wireCodesMatchContract() {
        assertEquals("VALIDATION_FAILED", ErrorCode.VALIDATION_FAILED.getCode());
        assertEquals("SHARED_KEY_DECRYPT_FAILED", ErrorCode.SHARED_KEY_DECRYPT_FAILED.getCode());
        assertEquals("no_call_graph", ErrorCode.AUDIT_NO_CALL_GRAPH.getCode());
        assertEquals("QUOTA_EXHAUSTED", ErrorCode.LLM_QUOTA_EXHAUSTED.getCode());
        assertEquals("TIMEOUT", ErrorCode.LLM_TIMEOUT.getCode());
        assertEquals("timeout", ErrorCode.AUDIT_TIMEOUT.getCode());
    }

    @Test
    void fromCodeResolvesWireAndEnumName() {
        assertEquals(ErrorCode.AUDIT_NO_CALL_GRAPH, ErrorCode.fromCode("no_call_graph"));
        assertEquals(ErrorCode.AUDIT_NO_CALL_GRAPH, ErrorCode.fromCode("AUDIT_NO_CALL_GRAPH"));
        assertEquals(ErrorCode.LLM_TIMEOUT, ErrorCode.fromCode("TIMEOUT"));
        assertEquals(ErrorCode.AUDIT_TIMEOUT, ErrorCode.fromCode("timeout"));
        assertNull(ErrorCode.fromCodeOrNull("NOT_A_REAL_CODE"));
    }

    @Test
    void retryableWireMatchesLegacySseRules() {
        assertTrue(ErrorCode.isRetryableWire("TIMEOUT"));
        assertTrue(ErrorCode.isRetryableWire("timeout"));
        assertTrue(ErrorCode.isRetryableWire("TRANSIENT"));
        assertTrue(ErrorCode.isRetryableWire("HTTP_429"));
        assertTrue(ErrorCode.isRetryableWire("model_request_failed"));
        assertTrue(ErrorCode.isRetryableWire("RATE_LIMIT"));
        assertFalse(ErrorCode.isRetryableWire("SHARED_KEY_DECRYPT_FAILED"));
        assertFalse(ErrorCode.isRetryableWire("QUOTA_EXHAUSTED"));
    }

    @Test
    void httpStatusWireFactory() {
        assertEquals("HTTP_502", ErrorCode.wireForHttpStatus(502));
        assertTrue(ErrorCode.isRetryableHttpStatus(429));
        assertFalse(ErrorCode.isRetryableHttpStatus(400));
    }

    @Test
    void workerCodesMatchWorkerV1Contract() {
        // worker-v1 错误契约（contracts/worker-v1/schema/error.schema.json）的平台侧真源同步
        assertEquals(405, ErrorCode.METHOD_NOT_ALLOWED.getHttpStatus());
        assertFalse(ErrorCode.METHOD_NOT_ALLOWED.isRetryable());
        assertEquals("WORKER_RESULT_NOT_READY", ErrorCode.WORKER_RESULT_NOT_READY.getCode());
        assertEquals(409, ErrorCode.WORKER_RESULT_NOT_READY.getHttpStatus());
        assertFalse(ErrorCode.WORKER_RESULT_NOT_READY.isRetryable());
        assertEquals("WORKER_RESULT_EXPIRED", ErrorCode.WORKER_RESULT_EXPIRED.getCode());
        assertEquals(410, ErrorCode.WORKER_RESULT_EXPIRED.getHttpStatus());
        assertFalse(ErrorCode.WORKER_RESULT_EXPIRED.isRetryable());
        // worker 子集复用既有 COMMON / SCAN 码（wire 不变）
        assertEquals(ErrorCode.UNAUTHORIZED, ErrorCode.fromCode("UNAUTHORIZED"));
        assertEquals(ErrorCode.SCAN_RESOURCE_BUSY, ErrorCode.fromCode("SCAN_RESOURCE_BUSY"));
        assertTrue(ErrorCode.SCAN_RESOURCE_BUSY.isRetryable());
    }
}

class MessageSanitizerTest {

    @Test
    void replacesSensitiveMessages() {
        assertEquals(ErrorCode.BAD_REQUEST.getDefaultMessage(),
                MessageSanitizer.sanitize("key=sk-abc123", ErrorCode.BAD_REQUEST.getDefaultMessage()));
        assertEquals(ErrorCode.INTERNAL_ERROR.getDefaultMessage(),
                MessageSanitizer.sanitize("ENC(abc)", ErrorCode.INTERNAL_ERROR.getDefaultMessage()));
        assertEquals(ErrorCode.INTERNAL_ERROR.getDefaultMessage(),
                MessageSanitizer.sanitize("failed at /Users/foo/bar", ErrorCode.INTERNAL_ERROR.getDefaultMessage()));
        assertEquals(ErrorCode.INTERNAL_ERROR.getDefaultMessage(),
                MessageSanitizer.sanitize("see https://evil.example/secret", ErrorCode.INTERNAL_ERROR.getDefaultMessage()));
    }

    @Test
    void keepsSafeMessages() {
        assertEquals("项目不存在", MessageSanitizer.sanitize("项目不存在", "fallback"));
    }
}

class ErrorResponsesTest {

    @Test
    void buildsStandardFailureBody() {
        Map<String, Object> body = ErrorResponses.toHttpBody(ErrorCode.VALIDATION_FAILED, "projectId: 不能为空", null);
        assertEquals(Boolean.FALSE, body.get("success"));
        assertEquals("VALIDATION_FAILED", body.get("errorCode"));
        assertEquals("projectId: 不能为空", body.get("message"));
        assertEquals(Boolean.FALSE, body.get("retryable"));
        assertNull(body.get("error"));
        assertNotNull(body.get("requestId"));
        assertFalse(body.containsKey("_httpStatus"));
    }

    @Test
    void appExceptionRoundTrip() {
        AppException ex = new AppException(ErrorCode.NOT_FOUND, "项目不存在");
        Map<String, Object> body = ErrorResponses.toHttpBody(ex);
        assertEquals("NOT_FOUND", body.get("errorCode"));
        assertEquals("项目不存在", body.get("message"));
        assertEquals(404, ex.getHttpStatus());
    }

    @Test
    void ofHttpStatusUsesHttpWire() {
        Map<String, Object> raw = ErrorResponses.ofHttpStatus(429, "too many");
        assertEquals(429, ErrorResponses.takeHttpStatus(raw));
        assertEquals("HTTP_429", raw.get("errorCode"));
        assertEquals(Boolean.TRUE, raw.get("retryable"));
    }
}
