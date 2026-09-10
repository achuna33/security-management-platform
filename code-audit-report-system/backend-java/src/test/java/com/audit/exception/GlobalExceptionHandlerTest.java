package com.audit.exception;

import com.audit.service.OperationAuditLogService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.core.MethodParameter;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.web.bind.MethodArgumentNotValidException;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-017：子系统统一失败体契约测试——advice 产出必须为
 * {@code {success:false, errorCode, message, retryable, requestId, details}}，
 * errorCode wire 与主平台 ErrorCode 一致。
 */
@ExtendWith(MockitoExtension.class)
class GlobalExceptionHandlerTest {

    @Mock
    private OperationAuditLogService operationAuditLogService;

    @InjectMocks
    private GlobalExceptionHandler handler;

    @Test
    void notFoundEmitsStandardBody() {
        ResponseEntity<Map<String, Object>> response =
                handler.handleNotFound(new ResourceNotFoundException("漏洞不存在"));
        assertEquals(HttpStatus.NOT_FOUND, response.getStatusCode());
        assertStandardBody(response.getBody(), "NOT_FOUND", "漏洞不存在", false);
    }

    @Test
    void illegalArgumentMapsToBadRequest() {
        ResponseEntity<Map<String, Object>> response =
                handler.handleBadRequest(new IllegalArgumentException("状态不合法"));
        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertStandardBody(response.getBody(), "BAD_REQUEST", "状态不合法", false);
    }

    @Test
    void accessDeniedMapsToForbidden() {
        // 空消息走默认文案；非空业务文案原样透传（toUserMessage 既有语义）
        ResponseEntity<Map<String, Object>> response =
                handler.handleAccessDenied(new AccessDeniedException(null), null);
        assertEquals(HttpStatus.FORBIDDEN, response.getStatusCode());
        assertStandardBody(response.getBody(), "FORBIDDEN", "无权访问该资源", false);

        ResponseEntity<Map<String, Object>> passthrough =
                handler.handleAccessDenied(new AccessDeniedException("仅审计员可操作"), null);
        assertStandardBody(passthrough.getBody(), "FORBIDDEN", "仅审计员可操作", false);
    }

    @Test
    void catchAllHidesExceptionDetail() {
        ResponseEntity<Map<String, Object>> response =
                handler.handleGeneral(new RuntimeException("jdbc:mysql://secret@host/db 密码泄露"));
        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, response.getStatusCode());
        Map<String, Object> body = response.getBody();
        assertStandardBody(body, "INTERNAL_ERROR", "服务器处理失败，请稍后重试或联系管理员", false);
        assertFalse(String.valueOf(body.get("message")).contains("jdbc"),
                "未分类异常不得把异常原文透出到失败体");
    }

    @Test
    void optimisticLockMapsToConflict() {
        ResponseEntity<Map<String, Object>> response =
                handler.handleOptimisticLock(new ObjectOptimisticLockingFailureException("stale", null));
        assertEquals(HttpStatus.CONFLICT, response.getStatusCode());
        assertStandardBody(response.getBody(), "CONFLICT", "漏洞已被其他用户更新，请刷新后重试", false);
    }

    @Test
    void validationFailureCarriesFieldDetails() throws Exception {
        Method method = GlobalExceptionHandlerTest.class
                .getDeclaredMethod("sampleTarget", SampleRequest.class);
        MethodParameter parameter = new MethodParameter(method, 0);
        BeanPropertyBindingResult binding = new BeanPropertyBindingResult(new SampleRequest(), "request");
        binding.rejectValue("name", "NotBlank", "不能为空");

        ResponseEntity<Map<String, Object>> response =
                handler.handleValidation(new MethodArgumentNotValidException(parameter, binding));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        Map<String, Object> body = response.getBody();
        assertStandardBody(body, "VALIDATION_FAILED", "name: 不能为空", false);
        Object details = body.get("details");
        assertTrue(details instanceof List && ((List<?>) details).size() == 1,
                "details 应携带字段级校验明细");
        Map<?, ?> first = (Map<?, ?>) ((List<?>) details).get(0);
        assertEquals("name", first.get("field"));
        assertEquals("不能为空", first.get("message"));
    }

    @Test
    void apiErrorCodeWiresMatchPlatformConventions() {
        // wire 与主平台 backend-common ErrorCode 对齐（人工同步点，改动需双侧评审）
        assertEquals(401, ApiErrorCode.UNAUTHORIZED.getHttpStatus());
        assertEquals(403, ApiErrorCode.FORBIDDEN.getHttpStatus());
        assertEquals(404, ApiErrorCode.NOT_FOUND.getHttpStatus());
        assertEquals(409, ApiErrorCode.CONFLICT.getHttpStatus());
        assertEquals(413, ApiErrorCode.PAYLOAD_TOO_LARGE.getHttpStatus());
        assertEquals(415, ApiErrorCode.UNSUPPORTED_MEDIA_TYPE.getHttpStatus());
        assertEquals(500, ApiErrorCode.INTERNAL_ERROR.getHttpStatus());
        assertTrue(ApiErrorCode.SERVICE_UNAVAILABLE.isRetryable());
        for (ApiErrorCode code : ApiErrorCode.values()) {
            assertFalse(code.isRetryable() && code.getHttpStatus() < 500,
                    "4xx 不应默认可重试: " + code);
        }
    }

    private static void assertStandardBody(Map<String, Object> body, String errorCode,
                                           String message, boolean retryable) {
        assertNotNull(body);
        assertEquals(Boolean.FALSE, body.get("success"));
        assertEquals(errorCode, body.get("errorCode"));
        assertEquals(message, body.get("message"));
        assertEquals(retryable, body.get("retryable"));
        assertNotNull(body.get("requestId"));
        assertTrue(body.containsKey("details"));
        assertFalse(body.containsKey("error"), "旧 {error} 方言必须退役");
    }

    @SuppressWarnings("unused")
    private static void sampleTarget(SampleRequest request) {
        // 仅供 MethodParameter 构造使用
    }

    @SuppressWarnings("unused")
    private static class SampleRequest {
        private String name;

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }
    }
}
