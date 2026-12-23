package com.codeaudit.code_audit_backend.exception;

import com.codeaudit.code_audit_backend.utils.MdcUtils;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.web.servlet.MultipartProperties;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.lang.Nullable;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.validation.BindException;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.multipart.MaxUploadSizeExceededException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * 全局异常处理：统一失败体（errors-and-conventions.md / §7.8）。
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    /** spring.servlet.multipart 上限，仅用于 413 文案；standalone MockMvc 直接 new 本类时为 null。 */
    private final MultipartProperties multipartProperties;

    public GlobalExceptionHandler() {
        this(null);
    }

    /** Spring 选用的构造：multipart 自动配置开启时必有该 bean。 */
    @Autowired
    public GlobalExceptionHandler(@Nullable MultipartProperties multipartProperties) {
        this.multipartProperties = multipartProperties;
    }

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
        return respond(validationBody(ex.getBindingResult()), ErrorCode.VALIDATION_FAILED.getHttpStatus());
    }

    /**
     * 表单 / 查询串绑定到对象上的字段错误（没走 {@code @RequestBody} 的那种）：与请求体校验失败同口径。
     */
    @ExceptionHandler(BindException.class)
    public ResponseEntity<Map<String, Object>> handleBind(BindException ex) {
        return respond(validationBody(ex.getBindingResult()), ErrorCode.VALIDATION_FAILED.getHttpStatus());
    }

    /**
     * 入参绑定类错误——Spring 在进控制器之前就拒掉的请求，都是客户端的问题。按 400 / 415 回，
     * 日志 WARN 一行、不带堆栈。此前它们落到兜底的 Exception 处理器：返回 500「服务器内部错误」，
     * error 日志里多一条带堆栈的「Unhandled exception」（2026-12-21 现网实测：路径或查询参数要数字、
     * 传了 UUID / 单词时就是如此，4 次探测 4 条）。
     */
    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<Map<String, Object>> handleTypeMismatch(MethodArgumentTypeMismatchException ex) {
        String expected = ex.getRequiredType() != null ? ex.getRequiredType().getSimpleName() : "另一个格式";
        String name = ex.getName() != null ? ex.getName() : "参数";
        log.warn("Bad request: parameter {} should be {} requestId={}", name, expected, MdcUtils.getRequestId());
        return respond(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "参数 " + name + " 应为 " + expected, null),
                ErrorCode.BAD_REQUEST.getHttpStatus());
    }

    @ExceptionHandler(MissingServletRequestParameterException.class)
    public ResponseEntity<Map<String, Object>> handleMissingParameter(MissingServletRequestParameterException ex) {
        log.warn("Bad request: missing parameter {} requestId={}", ex.getParameterName(), MdcUtils.getRequestId());
        return respond(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "缺少必填参数 " + ex.getParameterName(), null),
                ErrorCode.BAD_REQUEST.getHttpStatus());
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> handleUnsupportedMediaType(HttpMediaTypeNotSupportedException ex) {
        log.warn("Unsupported media type {} requestId={}", ex.getContentType(), MdcUtils.getRequestId());
        return respond(ErrorResponses.toHttpBody(ErrorCode.UNSUPPORTED_MEDIA_TYPE, null, null),
                ErrorCode.UNSUPPORTED_MEDIA_TYPE.getHttpStatus());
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

    /**
     * 上传体超过 spring.servlet.multipart 上限——请求在进控制器之前就被拒（过滤器取参数时 Tomcat 即解析
     * multipart，DispatcherServlet.checkMultipart 再包成此异常）。此前它落到兜底的 Exception 处理器：返回 500
     * 「服务器内部错误」，error 日志里多一条带堆栈的「Unhandled exception」（2026-12-22 现网实测：981MB 代码包
     * 对 500MB 上限，两次尝试两条）。按 413 / PAYLOAD_TOO_LARGE 回，日志 WARN 一行、不带堆栈。
     */
    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<Map<String, Object>> handleMaxUploadSize(MaxUploadSizeExceededException ex) {
        Map<String, Object> details = new LinkedHashMap<String, Object>();
        String message = "上传文件过大，超过服务器允许的上限";
        long requestBytes = currentRequestContentLength();
        if (multipartProperties != null) {
            long maxFileBytes = multipartProperties.getMaxFileSize().toBytes();
            long maxRequestBytes = multipartProperties.getMaxRequestSize().toBytes();
            details.put("maxFileSizeBytes", Long.valueOf(maxFileBytes));
            details.put("maxRequestSizeBytes", Long.valueOf(maxRequestBytes));
            if (requestBytes >= 0) {
                details.put("requestSizeBytes", Long.valueOf(requestBytes));
            }
            message = "上传文件过大" + (requestBytes >= 0 ? "：本次上传 " + toMegabytes(requestBytes) : "")
                    + "，超过上限（单文件 " + toMegabytes(maxFileBytes) + "，整个请求 " + toMegabytes(maxRequestBytes) + "）";
        }
        message += "。请精简上传内容（如去掉与代码无关的依赖、日志、二进制文件）后重试";
        log.warn("Upload size exceeded: requestBytes={} requestId={}", requestBytes, MdcUtils.getRequestId());
        return respond(ErrorResponses.toHttpBody(ErrorCode.PAYLOAD_TOO_LARGE, message, details),
                ErrorCode.PAYLOAD_TOO_LARGE.getHttpStatus());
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

    /** 当前请求的 Content-Length；取不到请求上下文或长度未知时为 -1。 */
    private static long currentRequestContentLength() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes) {
            return ((ServletRequestAttributes) RequestContextHolder.getRequestAttributes())
                    .getRequest().getContentLengthLong();
        }
        return -1L;
    }

    private static String toMegabytes(long bytes) {
        return String.format(Locale.ROOT, "%.1fMB", bytes / (1024.0 * 1024.0));
    }

    /** 请求体校验失败的响应体：message 为「字段: 原因」串，details 为逐字段明细。 */
    private static Map<String, Object> validationBody(BindingResult bindingResult) {
        List<Map<String, String>> details = new ArrayList<Map<String, String>>();
        String message = bindingResult.getFieldErrors().stream()
                .map(err -> {
                    Map<String, String> item = new LinkedHashMap<String, String>();
                    item.put("field", err.getField());
                    item.put("message", err.getDefaultMessage());
                    details.add(item);
                    return err.getField() + ": " + err.getDefaultMessage();
                })
                .collect(Collectors.joining("; "));
        log.warn("Validation failed: {} requestId={}", message, MdcUtils.getRequestId());
        return ErrorResponses.toHttpBody(ErrorCode.VALIDATION_FAILED, message, details);
    }
}
