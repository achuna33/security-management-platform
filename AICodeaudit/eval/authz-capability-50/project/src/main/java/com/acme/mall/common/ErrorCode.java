package com.acme.mall.common;

/**
 * 平台统一错误码。
 */
public enum ErrorCode {

    OK(0, "处理成功"),
    PARAM_INVALID(40001, "请求参数不合法"),
    NOT_LOGIN(40101, "请先登录"),
    TOKEN_INVALID(40102, "登录态无效，请重新登录"),
    TOKEN_EXPIRED(40103, "登录态已过期，请重新登录"),
    NO_PERMISSION(40301, "当前账号无权执行该操作"),
    NO_ACCESS(40302, "无权访问该资源"),
    NOT_FOUND(40401, "资源不存在"),
    STATUS_NOT_ALLOWED(40601, "当前状态不支持该操作"),
    CONFLICT(40901, "操作冲突，请刷新后重试"),
    TOO_MANY(42901, "操作过于频繁，请稍后再试"),
    SYSTEM_ERROR(50000, "系统繁忙，请稍后再试");

    private final int code;
    private final String message;

    ErrorCode(int code, String message) {
        this.code = code;
        this.message = message;
    }

    public int getCode() {
        return code;
    }

    public String getMessage() {
        return message;
    }
}
