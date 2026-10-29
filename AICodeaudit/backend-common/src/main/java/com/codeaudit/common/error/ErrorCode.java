package com.codeaudit.common.error;

import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 平台唯一错误码枚举（真源）。
 * <p>
 * 对外 JSON 字段 {@code errorCode} 取 {@link #getCode()}（wire），
 * 默认等于枚举名；历史小写 / 短码通过构造参数覆盖。
 * 契约见 {@code AICodeaudit/docs/api/errors-and-conventions.md}。
 */
public enum ErrorCode {

    // ---- COMMON ----
    VALIDATION_FAILED(400, false, "请求参数校验失败"),
    BAD_REQUEST(400, false, "请求无效"),
    UNAUTHORIZED(401, false, "未认证"),
    FORBIDDEN(403, false, "无权访问该资源"),
    NOT_FOUND(404, false, "资源不存在"),
    CONFLICT(409, false, "资源状态冲突"),
    UNPROCESSABLE(422, false, "业务校验未通过"),
    PAYLOAD_TOO_LARGE(413, false, "上传文件过大"),
    UNSUPPORTED_MEDIA_TYPE(415, false, "请求格式不支持"),
    RATE_LIMITED(429, true, "请求过于频繁，请稍后重试"),
    METHOD_NOT_ALLOWED(405, false, "HTTP 方法不支持"),
    INTERNAL_ERROR(500, false, "服务器内部错误"),
    BAD_GATEWAY(502, true, "上游服务调用失败"),
    SERVICE_UNAVAILABLE(503, true, "依赖服务暂不可用，请稍后重试"),
    LICENSE_REQUIRED(403, false, "系统未授权，请先上传 license"),

    // ---- SCAN ----
    SCAN_RESOURCE_BUSY(409, true, "扫描资源繁忙，请稍后重试"),
    SCAN_CANCELLED(409, false, "扫描已取消"),
    ARTIFACT_LIMIT_EXCEEDED(400, false, "制品超出允许限制"),
    SCAN_ENGINE_FAILED(500, true, "扫描引擎执行失败"),
    SCAN_NEO4J_AUTH_FAILED(503, false, "图数据库认证失败，请检查配置"),
    SCAN_MEMORY_LIMIT_EXCEEDED(500, false, "扫描超出内存限制"),
    FILE_INTEGRITY_MISMATCH(400, false, "制品完整性校验失败"),
    UPLOAD_FAILED(500, false, "文件上传失败"),

    // ---- WORKER（worker-v1 错误契约；wire 与 contracts/worker-v1/schema/error.schema.json 一致）----
    WORKER_RESULT_NOT_READY(409, false, "分析结果尚未就绪"),
    WORKER_RESULT_EXPIRED(410, false, "分析结果已过期并被清理"),

    // ---- SKILL ----
    ENGINE_NOT_CONFIGURED(400, false, "技能引擎未就绪，请先完成模型配置"),
    SHARED_PROVIDER_UNSUPPORTED(400, false, "共享模型 Provider 无法映射到支持的协议"),
    SHARED_ENDPOINT_MISSING(400, false, "共享模型 endpoint 未配置"),
    SHARED_KEY_MISSING(400, false, "共享模型 API Key 未配置"),
    SHARED_KEY_DECRYPT_FAILED(400, false, "共享模型凭据已失效，请重新保存 API Key"),
    ENGINE_MODEL_UNRESOLVED(400, false, "无法解析生效模型名"),
    SNAPSHOT_PROVIDER_MISMATCH(400, false, "批次模型 Provider 与共享配置不一致"),
    SHARED_MODEL_PROVIDER_UNRESOLVED(400, false, "无法可靠绑定共享 Provider 或 endpoint"),
    DEDICATED_CONFIG_INCOMPLETE(400, false, "独立技能引擎配置不完整"),
    AUDIT_CONTEXT_INCOMPLETE(400, false, "审计上下文不完整，请使用 FULL_ONCE 重建"),

    // ---- AI PROVIDER REGISTRY（模型注册表 + 用途绑定，一处配置多处指派）----
    AI_PURPOSE_BINDING_MISSING(400, false, "用途未绑定模型条目"),
    AI_PROVIDER_ENTRY_MISSING(400, false, "绑定的模型条目不存在或已删除"),
    AI_PROVIDER_ENTRY_DISABLED(400, false, "绑定的模型条目已停用"),
    AI_PROVIDER_PROTOCOL_UNSUPPORTED(422, false, "该用途不支持所选条目的协议"),
    AI_PROVIDER_KEY_DECRYPT_FAILED(400, false, "模型凭据已失效，请重新保存 API Key"),
    AI_PROVIDER_ENTRY_NAME_DUPLICATED(409, false, "条目名称已存在"),
    AI_PROVIDER_ENTRY_IN_USE(409, false, "条目仍被用途绑定引用，请先解除绑定"),

    // ---- SKILL · LLM 传输（wire 字节级保持 AbstractSseLlmClient 既有短码）----
    LLM_QUOTA_EXHAUSTED(502, false, "模型供应商额度或余额不足", "QUOTA_EXHAUSTED"),
    LLM_STREAM_ERROR(502, false, "模型流式响应中断", "STREAM_ERROR"),
    LLM_TRANSIENT(502, true, "模型瞬态错误，可重试", "TRANSIENT"),
    LLM_ENGINE_ERROR(502, false, "模型引擎执行失败", "ENGINE_ERROR"),
    LLM_TIMEOUT(408, true, "模型请求超时", "TIMEOUT"),
    // 上下文超长（Provider 权威判定 400：context_length_exceeded / prompt is too long 等）：
    // 不可原样重试——Agent 循环按失败矩阵做载体保护压缩后重试 1 次，单发路径快失败给出明确语义
    LLM_CONTEXT_TOO_LONG(400, false, "模型上下文长度超限", "CONTEXT_TOO_LONG"),

    // ---- AIMEM ----
    AI_MEM_CANCELLED(409, false, "AI 记忆运行已取消"),
    AI_MEM_RUN_TIMEOUT(408, true, "AI 记忆运行超时"),
    AI_MEM_TOKEN_BUDGET_EXCEEDED(400, false, "AI 记忆 token 预算已用尽"),

    // ---- AUDIT（历史 wire 小写）----
    AUDIT_NO_CALL_GRAPH(400, false, "缺少调用图，无法审计", "no_call_graph"),
    AUDIT_NO_FRAMES(400, false, "缺少调用帧，无法审计", "no_frames"),
    AUDIT_CANCELLED(409, false, "审计已取消", "cancelled"),
    AUDIT_TIMEOUT(408, true, "审计超时", "timeout"),
    AUDIT_WORKFLOW_FAILED(502, true, "工作流执行失败", "workflow_failed"),
    AUDIT_MODEL_EMPTY_RESPONSE(502, false, "模型返回内容为空", "model_empty_response"),
    AUDIT_MODEL_REQUEST_FAILED(502, true, "模型请求失败", "model_request_failed"),
    AUDIT_MAX_ITERATIONS_EXHAUSTED(400, false, "已达最大迭代次数", "max_iterations_exhausted"),
    AUDIT_PERSIST_FAILED(500, false, "审计结果落库失败", "persist_failed"),
    AUDIT_INTERRUPTED(409, false, "审计被中断", "interrupted");

    private static final Map<String, ErrorCode> BY_CODE;

    static {
        Map<String, ErrorCode> map = new HashMap<String, ErrorCode>();
        for (ErrorCode code : values()) {
            map.put(code.code, code);
            // 兼容按枚举名查找（AUDIT_TIMEOUT 与 wire timeout 并存）
            map.put(code.name(), code);
        }
        BY_CODE = Collections.unmodifiableMap(map);
    }

    private final int httpStatus;
    private final boolean retryable;
    private final String defaultMessage;
    private final String code;

    ErrorCode(int httpStatus, boolean retryable, String defaultMessage) {
        this(httpStatus, retryable, defaultMessage, null);
    }

    ErrorCode(int httpStatus, boolean retryable, String defaultMessage, String wireCode) {
        this.httpStatus = httpStatus;
        this.retryable = retryable;
        this.defaultMessage = defaultMessage;
        this.code = wireCode != null ? wireCode : name();
    }

    public int getHttpStatus() {
        return httpStatus;
    }

    public boolean isRetryable() {
        return retryable;
    }

    public String getDefaultMessage() {
        return defaultMessage;
    }

    /** 对外 JSON {@code errorCode} 字符串。 */
    public String getCode() {
        return code;
    }

    /**
     * 按 wire 或枚举名解析；未知返回 {@code null}。
     */
    public static ErrorCode fromCodeOrNull(String wireOrName) {
        if (wireOrName == null || wireOrName.trim().isEmpty()) {
            return null;
        }
        return BY_CODE.get(wireOrName.trim());
    }

    /**
     * 按 wire 或枚举名解析；未知抛 {@link IllegalArgumentException}。
     */
    public static ErrorCode fromCode(String wireOrName) {
        ErrorCode code = fromCodeOrNull(wireOrName);
        if (code == null) {
            throw new IllegalArgumentException("Unknown error code: " + wireOrName);
        }
        return code;
    }

    /** LLM 上游非 2xx 透传 wire：{@code HTTP_429} 等。 */
    public static String wireForHttpStatus(int status) {
        return "HTTP_" + status;
    }

    public static boolean isRetryableHttpStatus(int status) {
        return status == 408 || status == 425 || status == 429
                || status == 502 || status == 503 || status == 504;
    }

    /**
     * 对任意 wire 字符串判定是否可重试（SSE / 任务路径仅有字符串时使用）。
     * 已知枚举走绑定值；{@code HTTP_###} 走状态规则；保留 {@code RATE_LIMIT} 等历史别名。
     */
    public static boolean isRetryableWire(String errorCode) {
        if (errorCode == null || errorCode.trim().isEmpty()) {
            return false;
        }
        String trimmed = errorCode.trim();
        ErrorCode known = fromCodeOrNull(trimmed);
        if (known != null) {
            return known.isRetryable();
        }
        String upper = trimmed.toUpperCase(Locale.ROOT);
        if (upper.startsWith("HTTP_")) {
            try {
                int status = Integer.parseInt(upper.substring(5));
                return isRetryableHttpStatus(status);
            } catch (NumberFormatException ignored) {
                return false;
            }
        }
        // 历史别名（未单独入枚举）
        return "RATE_LIMIT".equals(upper);
    }
}
