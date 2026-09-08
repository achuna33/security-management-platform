package com.codeaudit.code_audit_backend.vulnintel;

/**
 * 漏洞库同步任务异常信息规范化，避免把过长堆栈写入 DB 或日志刷屏。
 */
public final class VulnIntelSyncErrorHelper {

    private static final int MAX_MESSAGE_LEN = 480;

    private VulnIntelSyncErrorHelper() {
    }

    public static String safeMessage(Throwable throwable) {
        if (throwable == null) {
            return "未知错误";
        }
        String msg = throwable.getMessage();
        if (msg == null || msg.trim().isEmpty()) {
            msg = throwable.getClass().getSimpleName();
        }
        msg = msg.trim();
        if (msg.contains("access$")) {
            return "内部类加载异常，请重新编译并重启后端服务后重试";
        }
        if (throwable instanceof LinkageError) {
            return throwable.getClass().getSimpleName() + "：请重新编译并重启后端服务后重试";
        }
        Throwable cause = throwable.getCause();
        if (cause != null && cause != throwable) {
            String causeMsg = safeMessage(cause);
            if (!causeMsg.equals(msg) && !causeMsg.equals(cause.getClass().getSimpleName())) {
                msg = msg + "（原因: " + causeMsg + "）";
            }
        }
        if (msg.length() > MAX_MESSAGE_LEN) {
            return msg.substring(0, MAX_MESSAGE_LEN) + "…";
        }
        return msg;
    }

    public static String taskFailureMessage(Throwable throwable) {
        return "任务异常中断: " + safeMessage(throwable);
    }
}
