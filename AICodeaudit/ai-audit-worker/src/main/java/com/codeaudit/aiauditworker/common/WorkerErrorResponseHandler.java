package com.codeaudit.aiauditworker.common;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * worker-v1 统一失败体 advice（TODO-017）：替代 Spring Boot 默认 {@code /error} 体
 * {@code {timestamp, status, error, path}}。未分类异常输出固定文案，异常原文只进日志。
 */
@RestControllerAdvice(basePackages = "com.codeaudit.aiauditworker")
public class WorkerErrorResponseHandler {

    private static final Logger log = LoggerFactory.getLogger(WorkerErrorResponseHandler.class);

    @ExceptionHandler(WorkerHttpException.class)
    public ResponseEntity<Map<String, Object>> handleWorkerHttp(WorkerHttpException ex) {
        return ResponseEntity.status(ex.getCode().getHttpStatus())
                .body(WorkerErrorResponses.of(ex.getCode(), ex.getMessage()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidation(MethodArgumentNotValidException ex) {
        List<Map<String, String>> details = new ArrayList<>();
        ex.getBindingResult().getFieldErrors().forEach(error -> {
            Map<String, String> item = new LinkedHashMap<>();
            item.put("field", error.getField());
            item.put("message", error.getDefaultMessage());
            details.add(item);
        });
        Map<String, Object> body = WorkerErrorResponses.of(WorkerErrorCode.VALIDATION_FAILED,
                "请求参数校验失败");
        body.put("details", details);
        return ResponseEntity.badRequest().body(body);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleUnreadableBody(HttpMessageNotReadableException ex) {
        log.warn("请求体解析失败: {}", ex.getMessage());
        return ResponseEntity.badRequest().body(WorkerErrorResponses.of(
                WorkerErrorCode.VALIDATION_FAILED, "请求体不是合法 JSON"));
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> handleMethodNotSupported(
            HttpRequestMethodNotSupportedException ex) {
        return ResponseEntity.status(WorkerErrorCode.METHOD_NOT_ALLOWED.getHttpStatus())
                .body(WorkerErrorResponses.of(WorkerErrorCode.METHOD_NOT_ALLOWED, null));
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<Map<String, Object>> handleNoResource(NoResourceFoundException ex) {
        return ResponseEntity.status(WorkerErrorCode.NOT_FOUND.getHttpStatus())
                .body(WorkerErrorResponses.of(WorkerErrorCode.NOT_FOUND, "资源不存在"));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalArgument(IllegalArgumentException ex) {
        return ResponseEntity.badRequest().body(WorkerErrorResponses.of(
                WorkerErrorCode.VALIDATION_FAILED, ex.getMessage()));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleGeneral(Exception ex) {
        log.error("worker 未分类异常", ex);
        return ResponseEntity.status(WorkerErrorCode.INTERNAL_ERROR.getHttpStatus())
                .body(WorkerErrorResponses.of(WorkerErrorCode.INTERNAL_ERROR, null));
    }
}
