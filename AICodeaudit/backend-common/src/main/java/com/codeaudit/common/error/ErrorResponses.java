package com.codeaudit.common.error;

import com.codeaudit.code_audit_backend.utils.MdcUtils;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * 统一失败响应工厂（HTTP / SSE / Filter 共用出口）。
 * <p>
 * 字段：success / errorCode / message / retryable / requestId / details。
 */
public final class ErrorResponses {

    private ErrorResponses() {
    }

    public static Map<String, Object> of(ErrorCode errorCode) {
        return of(errorCode, null, null, null);
    }

    public static Map<String, Object> of(ErrorCode errorCode, String message) {
        return of(errorCode, message, null, null);
    }

    public static Map<String, Object> of(ErrorCode errorCode, String message, Object details) {
        return of(errorCode, message, details, null);
    }

    public static Map<String, Object> of(ErrorCode errorCode, String message, Object details, String requestId) {
        if (errorCode == null) {
            errorCode = ErrorCode.INTERNAL_ERROR;
        }
        String safeMessage = MessageSanitizer.sanitize(message, errorCode.getDefaultMessage());
        return build(errorCode.getCode(), errorCode.getHttpStatus(), errorCode.isRetryable(),
                safeMessage, details, requestId);
    }

    /**
     * 宽松脱敏变体：供已在本层做过凭证掩码、且消息中的仓库 URL 属排障必需信息的业务错误
     * （Git/依赖拉取等外部工具链输出）使用；URL 仅掩码查询串与内嵌凭证，不整条替换。
     */
    public static Map<String, Object> ofPreservingUrls(ErrorCode errorCode, String message,
            Object details, String requestId) {
        if (errorCode == null) {
            errorCode = ErrorCode.INTERNAL_ERROR;
        }
        String safeMessage = MessageSanitizer.sanitizePreservingUrls(message, errorCode.getDefaultMessage());
        return build(errorCode.getCode(), errorCode.getHttpStatus(), errorCode.isRetryable(),
                safeMessage, details, requestId);
    }

    public static Map<String, Object> of(AppException ex) {
        return of(ex, null);
    }

    public static Map<String, Object> of(AppException ex, String requestId) {
        if (ex == null) {
            return of(ErrorCode.INTERNAL_ERROR, null, null, requestId);
        }
        return of(ex.getErrorCode(), ex.getMessage(), ex.getDetails(), requestId);
    }

    /**
     * LLM 上游 HTTP 状态透传：wire = {@code HTTP_###}，retryable 按状态规则。
     */
    public static Map<String, Object> ofHttpStatus(int httpStatus, String message) {
        return ofHttpStatus(httpStatus, message, null, null);
    }

    public static Map<String, Object> ofHttpStatus(int httpStatus, String message, Object details, String requestId) {
        String wire = ErrorCode.wireForHttpStatus(httpStatus);
        boolean retryable = ErrorCode.isRetryableHttpStatus(httpStatus);
        String fallback = ErrorCode.BAD_GATEWAY.getDefaultMessage();
        String safeMessage = MessageSanitizer.sanitize(message, fallback);
        return build(wire, httpStatus, retryable, safeMessage, details, requestId);
    }

    /**
     * 仅有 wire 字符串时组装（SSE 透传已有 errorCode）。
     * 已知码走枚举元数据；未知码默认 500 / 不可重试，retryable 仍可用 {@link ErrorCode#isRetryableWire}。
     */
    public static Map<String, Object> ofWire(String wireCode, String message) {
        return ofWire(wireCode, message, null, null);
    }

    public static Map<String, Object> ofWire(String wireCode, String message, Object details, String requestId) {
        ErrorCode known = ErrorCode.fromCodeOrNull(wireCode);
        if (known != null) {
            return of(known, message, details, requestId);
        }
        if (wireCode != null && wireCode.toUpperCase().startsWith("HTTP_")) {
            try {
                int status = Integer.parseInt(wireCode.substring(5).trim());
                return ofHttpStatus(status, message, details, requestId);
            } catch (NumberFormatException ignored) {
                // fall through
            }
        }
        String safeWire = wireCode != null && !wireCode.trim().isEmpty()
                ? wireCode.trim()
                : ErrorCode.INTERNAL_ERROR.getCode();
        boolean retryable = ErrorCode.isRetryableWire(safeWire);
        String safeMessage = MessageSanitizer.sanitize(message, ErrorCode.INTERNAL_ERROR.getDefaultMessage());
        return build(safeWire, 500, retryable, safeMessage, details, requestId);
    }

    public static String currentRequestId() {
        String id = MdcUtils.getRequestId();
        if (id != null && !id.isEmpty()) {
            return id;
        }
        return UUID.randomUUID().toString().replace("-", "").substring(0, 8);
    }

    private static Map<String, Object> build(String errorCode, int httpStatus, boolean retryable,
                                             String message, Object details, String requestId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("success", Boolean.FALSE);
        body.put("errorCode", errorCode);
        body.put("message", message != null ? message : "");
        body.put("retryable", Boolean.valueOf(retryable));
        body.put("requestId", requestId != null && !requestId.isEmpty() ? requestId : currentRequestId());
        body.put("details", details);
        // 供调用方取 HTTP 状态（不序列化进 JSON 时由 handler 使用）
        body.put("_httpStatus", Integer.valueOf(httpStatus));
        return body;
    }

    /** 从工厂产物取出 HTTP 状态并移除内部字段，得到可序列化 body。 */
    public static int takeHttpStatus(Map<String, Object> body) {
        Object status = body.remove("_httpStatus");
        if (status instanceof Number) {
            return ((Number) status).intValue();
        }
        return 500;
    }

    /** 返回可直接写入 ResponseEntity 的干净 body（无内部字段）。 */
    public static Map<String, Object> toHttpBody(ErrorCode errorCode, String message, Object details) {
        Map<String, Object> body = of(errorCode, message, details, null);
        takeHttpStatus(body);
        return body;
    }

    /** 同 {@link #toHttpBody}，但走宽松脱敏（保留仓库 URL，见 {@link #ofPreservingUrls}）。 */
    public static Map<String, Object> toHttpBodyPreservingUrls(ErrorCode errorCode, String message, Object details) {
        Map<String, Object> body = ofPreservingUrls(errorCode, message, details, null);
        takeHttpStatus(body);
        return body;
    }

    public static Map<String, Object> toHttpBody(AppException ex) {
        Map<String, Object> body = of(ex);
        takeHttpStatus(body);
        return body;
    }
}
