package com.audit.exception;

import com.audit.service.OperationAuditLogService;
import org.springframework.beans.factory.annotation.Autowired;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartException;
import org.springframework.web.multipart.support.MissingServletRequestPartException;

import javax.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 统一异常处理（TODO-017 对齐主平台失败契约）：
 * 失败体统一为 {@code {success:false, errorCode, message, retryable, requestId, details}}，
 * errorCode 取 {@link ApiErrorCode}（wire 与主平台 ErrorCode 一致）。
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger logger = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @Autowired
    private OperationAuditLogService operationAuditLogService;

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, Object>> handleAccessDenied(
            AccessDeniedException ex,
            HttpServletRequest request) {
        String message = toUserMessage(ex.getMessage(), ApiErrorCode.FORBIDDEN.getDefaultMessage());
        recordAccessDenied(ex, request, message);
        return errorResponse(ApiErrorCode.FORBIDDEN, message);
    }

    @ExceptionHandler(ResourceNotFoundException.class)
    public ResponseEntity<Map<String, Object>> handleNotFound(ResourceNotFoundException ex) {
        return errorResponse(ApiErrorCode.NOT_FOUND,
                toUserMessage(ex.getMessage(), ApiErrorCode.NOT_FOUND.getDefaultMessage()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleBadRequest(IllegalArgumentException ex) {
        return errorResponse(ApiErrorCode.BAD_REQUEST,
                toUserMessage(ex.getMessage(), ApiErrorCode.BAD_REQUEST.getDefaultMessage()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidation(MethodArgumentNotValidException ex) {
        List<Map<String, String>> details = new ArrayList<>();
        ex.getBindingResult().getFieldErrors().forEach(err -> {
            Map<String, String> item = new LinkedHashMap<>();
            item.put("field", err.getField());
            item.put("message", err.getDefaultMessage());
            details.add(item);
        });
        String message = ex.getBindingResult().getFieldErrors().stream()
                .map(err -> err.getField() + ": " + err.getDefaultMessage())
                .reduce((left, right) -> left + "; " + right)
                .orElse(ApiErrorCode.VALIDATION_FAILED.getDefaultMessage());
        return errorResponse(ApiErrorCode.VALIDATION_FAILED, message, details);
    }

    @ExceptionHandler(MultipartException.class)
    public ResponseEntity<Map<String, Object>> handleMultipart(MultipartException ex) {
        logger.warn("Multipart request error: {}", ex.getMessage());
        return errorResponse(ApiErrorCode.VALIDATION_FAILED,
                "请使用页面上传文件，或以 multipart/form-data 格式提交导入文件");
    }

    @ExceptionHandler(MissingServletRequestPartException.class)
    public ResponseEntity<Map<String, Object>> handleMissingPart(MissingServletRequestPartException ex) {
        return errorResponse(ApiErrorCode.VALIDATION_FAILED,
                "请选择要上传的文件，缺少表单字段：" + ex.getRequestPartName());
    }

    @ExceptionHandler(MissingServletRequestParameterException.class)
    public ResponseEntity<Map<String, Object>> handleMissingParam(MissingServletRequestParameterException ex) {
        return errorResponse(ApiErrorCode.VALIDATION_FAILED,
                "缺少必填参数：" + ex.getParameterName());
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleUnreadableBody(HttpMessageNotReadableException ex) {
        logger.warn("Request body parse error: {}", ex.getMessage());
        return errorResponse(ApiErrorCode.VALIDATION_FAILED,
                "请求内容格式不正确，请检查导入模板或参数");
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<Map<String, Object>> handleTypeMismatch(MethodArgumentTypeMismatchException ex) {
        return errorResponse(ApiErrorCode.VALIDATION_FAILED,
                "参数格式不正确：" + ex.getName());
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> handleUnsupportedMediaType(HttpMediaTypeNotSupportedException ex) {
        return errorResponse(ApiErrorCode.UNSUPPORTED_MEDIA_TYPE,
                "请求格式不支持，请检查 Content-Type 是否正确");
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<Map<String, Object>> handleUploadTooLarge(MaxUploadSizeExceededException ex) {
        return errorResponse(ApiErrorCode.PAYLOAD_TOO_LARGE,
                "上传文件过大，请压缩后重试");
    }

    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<Map<String, Object>> handleDataIntegrity(DataIntegrityViolationException ex) {
        logger.warn("Data integrity violation: {}", ex.getMostSpecificCause().getMessage());
        return errorResponse(ApiErrorCode.CONFLICT, "数据冲突，请刷新后重试");
    }

    @ExceptionHandler({
            VulnerabilityConflictException.class,
            ObjectOptimisticLockingFailureException.class
    })
    public ResponseEntity<Map<String, Object>> handleOptimisticLock(Exception ex) {
        logger.warn("Optimistic locking conflict: {}", ex.getMessage());
        return errorResponse(ApiErrorCode.CONFLICT, "漏洞已被其他用户更新，请刷新后重试");
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleGeneral(Exception ex) {
        logger.error("Unhandled exception", ex);
        return errorResponse(ApiErrorCode.INTERNAL_ERROR,
                "服务器处理失败，请稍后重试或联系管理员");
    }

    private ResponseEntity<Map<String, Object>> errorResponse(ApiErrorCode code, String message) {
        return ResponseEntity.status(HttpStatus.valueOf(code.getHttpStatus()))
                .body(ApiErrorResponse.of(code, message));
    }

    private ResponseEntity<Map<String, Object>> errorResponse(ApiErrorCode code, String message,
                                                               Object details) {
        return ResponseEntity.status(HttpStatus.valueOf(code.getHttpStatus()))
                .body(ApiErrorResponse.of(code, message, details));
    }

    private String toUserMessage(String message, String fallback) {
        if (message == null || message.trim().isEmpty()) {
            return fallback;
        }
        String text = message.trim();
        if (text.contains("Current request is not a multipart request")) {
            return "请使用页面上传文件，或以 multipart/form-data 格式提交导入文件";
        }
        if (text.contains("Required request part") || text.contains("MissingServletRequestPart")) {
            return "请选择要上传的文件";
        }
        if (text.contains("Template") && text.contains("not found")) {
            return "模板不存在，请刷新模板列表后重试";
        }
        if (text.contains("field") && text.contains("missing")) {
            return "模板字段缺失，请检查导入模板列名";
        }
        return text;
    }

    private void recordAccessDenied(
            AccessDeniedException ex,
            HttpServletRequest request,
            String userMessage) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String operatorName = authentication != null ? authentication.getName() : "anonymous";
        String method = request != null ? request.getMethod() : "";
        String uri = request != null ? request.getRequestURI() : "";
        String detail = String.format(
                "result=denied; method=%s; path=%s; reason=%s; raw=%s",
                method,
                uri,
                userMessage,
                ex.getMessage());
        operationAuditLogService.record("authorization", "access_denied", "request",
                method + " " + uri, null, operatorName, detail);
    }
}
