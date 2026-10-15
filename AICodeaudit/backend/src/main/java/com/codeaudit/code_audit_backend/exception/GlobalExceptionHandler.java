package com.codeaudit.code_audit_backend.exception;

import com.codeaudit.code_audit_backend.utils.MdcUtils;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * 全局异常处理：统一失败体（errors-and-conventions.md / §7.8）。
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(AppException.class)
    public ResponseEntity<Map<String, Object>> handleAppException(AppException ex) {
        log.warn("AppException code={} message={} requestId={}",
                ex.getErrorCode().getCode(), ex.getMessage(), MdcUtils.getRequestId());
        return respond(ErrorResponses.toHttpBody(ex), ex.getHttpStatus());
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalArgument(IllegalArgumentException ex) {
        log.warn("Bad request: {} requestId={}", ex.getMessage(), MdcUtils.getRequestId());
        return respond(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null),
                ErrorCode.BAD_REQUEST.getHttpStatus());
    }

    @ExceptionHandler(IllegalStateException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalState(IllegalStateException ex) {
        log.warn("Conflict/state error: {} requestId={}", ex.getMessage(), MdcUtils.getRequestId(), ex);
        // 宽松脱敏：业务冲突消息（Git/依赖拉取等）中的仓库 URL 是排障必需信息，
        // 且工具链输出已在抛出前做过凭证掩码——URL 不整条替换，避免"资源状态冲突"吞掉根因
        return respond(ErrorResponses.toHttpBodyPreservingUrls(ErrorCode.CONFLICT, ex.getMessage(), null),
                ErrorCode.CONFLICT.getHttpStatus());
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, Object>> handleAccessDenied(AccessDeniedException ex) {
        log.warn("Access denied requestId={}", MdcUtils.getRequestId());
        return respond(ErrorResponses.toHttpBody(ErrorCode.FORBIDDEN, null, null),
                ErrorCode.FORBIDDEN.getHttpStatus());
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidation(MethodArgumentNotValidException ex) {
        List<Map<String, String>> details = new ArrayList<Map<String, String>>();
        String message = ex.getBindingResult().getFieldErrors().stream()
                .map(err -> {
                    Map<String, String> item = new LinkedHashMap<String, String>();
                    item.put("field", err.getField());
                    item.put("message", err.getDefaultMessage());
                    details.add(item);
                    return err.getField() + ": " + err.getDefaultMessage();
                })
                .collect(Collectors.joining("; "));
        log.warn("Validation failed: {} requestId={}", message, MdcUtils.getRequestId());
        return respond(ErrorResponses.toHttpBody(ErrorCode.VALIDATION_FAILED, message, details),
                ErrorCode.VALIDATION_FAILED.getHttpStatus());
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleUnreadableMessage(HttpMessageNotReadableException ex) {
        log.warn("Malformed request body requestId={}", MdcUtils.getRequestId());
        return respond(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "请求体格式错误，请提交 JSON 对象", null),
                ErrorCode.BAD_REQUEST.getHttpStatus());
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> handleUnsupportedMethod(HttpRequestMethodNotSupportedException ex) {
        HttpHeaders headers = new HttpHeaders();
        if (ex.getSupportedHttpMethods() != null) {
            headers.setAllow(ex.getSupportedHttpMethods());
        }
        return new ResponseEntity<>(ErrorResponses.toHttpBody(ErrorCode.METHOD_NOT_ALLOWED, null, null),
                headers, HttpStatus.METHOD_NOT_ALLOWED);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleGeneric(Exception ex) {
        log.error("Unhandled exception requestId={}", MdcUtils.getRequestId(), ex);
        return respond(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, null, null),
                ErrorCode.INTERNAL_ERROR.getHttpStatus());
    }

    private static ResponseEntity<Map<String, Object>> respond(Map<String, Object> body, int status) {
        return ResponseEntity.status(HttpStatus.valueOf(status)).body(body);
    }
}
