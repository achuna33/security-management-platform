package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * §7.8 错误响应契约（门禁 #15 补全）：审计流式终止事件（SSE failed）必须携带
 * success/errorCode/message/retryable/requestId，且 SKILL 稳定错误码原样透出。
 */
class SseFailedEventContractTest {

    private static HitDefectAuditIssuePayload payload(Long defectId, String code, String message) {
        return HitDefectAuditIssuePayload.builder()
                .defectId(defectId)
                .code(code)
                .message(message)
                .build();
    }

    @Test
    void failedEventDataMatchesErrorContract() {
        Map<String, Object> data = SseHitDefectAuditProgressReporter.failedEventData(
                payload(42L, "SHARED_KEY_DECRYPT_FAILED", "共享模型凭据已失效，请重新保存 API Key"),
                "batch-sess-1");
        // §7.8 契约字段
        assertEquals(Boolean.FALSE, data.get("success"));
        assertEquals("SHARED_KEY_DECRYPT_FAILED", data.get("errorCode"));
        assertEquals("SHARED_KEY_DECRYPT_FAILED", data.get("code"));
        assertTrue(String.valueOf(data.get("message")).contains("重新保存 API Key"));
        assertEquals(Boolean.FALSE, data.get("retryable"));
        // requestId 关联批次会话与缺陷
        assertEquals("batch-sess-1#42", data.get("requestId"));
        // 兼容既有消费方字段不丢
        assertEquals(42L, data.get("defectId"));
        assertEquals("SHARED_KEY_DECRYPT_FAILED", data.get("reasonCode"));
    }

    @Test
    void retryableClassification() {
        // 超时/瞬态/限流类可重试
        assertTrue(SseHitDefectAuditProgressReporter.isRetryableErrorCode("TIMEOUT"));
        assertTrue(SseHitDefectAuditProgressReporter.isRetryableErrorCode("TRANSIENT"));
        assertTrue(SseHitDefectAuditProgressReporter.isRetryableErrorCode("HTTP_429"));
        // 配置/上下文/凭据类不可重试
        assertFalse(SseHitDefectAuditProgressReporter.isRetryableErrorCode("SHARED_KEY_DECRYPT_FAILED"));
        assertFalse(SseHitDefectAuditProgressReporter.isRetryableErrorCode("ENGINE_NOT_CONFIGURED"));
        assertFalse(SseHitDefectAuditProgressReporter.isRetryableErrorCode("AUDIT_CONTEXT_INCOMPLETE"));
        assertFalse(SseHitDefectAuditProgressReporter.isRetryableErrorCode(null));
        assertFalse(SseHitDefectAuditProgressReporter.isRetryableErrorCode(""));
    }

    @Test
    void requestIdFallsBackToUuidWithoutSession() {
        Map<String, Object> data = SseHitDefectAuditProgressReporter.failedEventData(
                payload(null, "ENGINE_MODEL_UNRESOLVED", "未配置模型"), null);
        String requestId = String.valueOf(data.get("requestId"));
        assertTrue(requestId.length() == 8);
        assertFalse(data.get("requestId").toString().contains("#"));
    }

    @Test
    void onFailedEmitsExactlyOneSseEvent() throws java.io.IOException {
        SseEmitter emitter = mock(SseEmitter.class);
        SseHitDefectAuditProgressReporter reporter =
                new SseHitDefectAuditProgressReporter(emitter, new AtomicBoolean(false));
        reporter.onFailed(payload(7L, "TIMEOUT", "模型调用超时"));
        // 终止事件确实经 SSE 发出（契约字段由 failedEventData 单测保障）
        verify(emitter, times(1)).send(any(SseEmitter.SseEventBuilder.class));
    }
}
