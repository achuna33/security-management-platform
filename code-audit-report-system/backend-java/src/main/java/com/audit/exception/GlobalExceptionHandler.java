package com.audit.exception;

import com.audit.service.OperationAuditLogService;
import org.springframework.beans.factory.annotation.Autowired;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.http.ResponseEntity;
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
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Collectors;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger logger = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @Autowired
    private OperationAuditLogService operationAuditLogService;

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, String>> handleAccessDenied(
            AccessDeniedException ex,
            HttpServletRequest request) {
        String message = toUserMessage(ex.getMessage(), "无权访问该资源");
        recordAccessDenied(ex, request, message);
        return errorResponse(message, HttpStatus.FORBIDDEN);
    }

    @ExceptionHandler(ResourceNotFoundException.class)
    public ResponseEntity<Map<String, String>> handleNotFound(ResourceNotFoundException ex) {
        return errorResponse(toUserMessage(ex.getMessage(), "资源不存在"), HttpStatus.NOT_FOUND);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> handleBadRequest(IllegalArgumentException ex) {
        return errorResponse(toUserMessage(ex.getMessage(), "请求参数不正确"), HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, String>> handleValidation(MethodArgumentNotValidException ex) {
        String message = ex.getBindingResult().getFieldErrors().stream()
                .map(err -> err.getField() + ": " + err.getDefaultMessage())
                .collect(Collectors.joining("; "));
        return errorResponse(message, HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(MultipartException.class)
    public ResponseEntity<Map<String, String>> handleMultipart(MultipartException ex) {
        logger.warn("Multipart request error: {}", ex.getMessage());
        return errorResponse("请使用页面上传文件，或以 multipart/form-data 格式提交导入文件", HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(MissingServletRequestPartException.class)
    public ResponseEntity<Map<String, String>> handleMissingPart(MissingServletRequestPartException ex) {
        return errorResponse("请选择要上传的文件，缺少表单字段：" + ex.getRequestPartName(), HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(MissingServletRequestParameterException.class)
    public ResponseEntity<Map<String, String>> handleMissingParam(MissingServletRequestParameterException ex) {
        return errorResponse("缺少必填参数：" + ex.getParameterName(), HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> handleUnreadableBody(HttpMessageNotReadableException ex) {
        logger.warn("Request body parse error: {}", ex.getMessage());
        return errorResponse("请求内容格式不正确，请检查导入模板或参数", HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<Map<String, String>> handleTypeMismatch(MethodArgumentTypeMismatchException ex) {
        return errorResponse("参数格式不正确：" + ex.getName(), HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    public ResponseEntity<Map<String, String>> handleUnsupportedMediaType(HttpMediaTypeNotSupportedException ex) {
        return errorResponse("请求格式不支持，请检查 Content-Type 是否正确", HttpStatus.UNSUPPORTED_MEDIA_TYPE);
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<Map<String, String>> handleUploadTooLarge(MaxUploadSizeExceededException ex) {
        return errorResponse("上传文件过大，请压缩后重试", HttpStatus.PAYLOAD_TOO_LARGE);
    }

    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<Map<String, String>> handleDataIntegrity(DataIntegrityViolationException ex) {
        logger.warn("Data integrity violation: {}", ex.getMostSpecificCause().getMessage());
        return errorResponse("数据冲突，请刷新后重试", HttpStatus.CONFLICT);
    }

    @ExceptionHandler({
            VulnerabilityConflictException.class,
            ObjectOptimisticLockingFailureException.class
    })
    public ResponseEntity<Map<String, String>> handleOptimisticLock(Exception ex) {
        logger.warn("Optimistic locking conflict: {}", ex.getMessage());
        return errorResponse("漏洞已被其他用户更新，请刷新后重试", HttpStatus.CONFLICT);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleGeneral(Exception ex) {
        logger.error("Unhandled exception", ex);
        return errorResponse("服务器处理失败，请稍后重试或联系管理员", HttpStatus.INTERNAL_SERVER_ERROR);
    }

    private ResponseEntity<Map<String, String>> errorResponse(String message, HttpStatus status) {
        Map<String, String> body = new HashMap<>();
        body.put("message", message);
        return new ResponseEntity<>(body, status);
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
