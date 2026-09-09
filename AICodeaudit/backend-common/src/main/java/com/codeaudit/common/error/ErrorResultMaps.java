package com.codeaudit.common.error;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 将标准失败字段合并进既有业务结果 Map（如 DSL 同步结果），
 * 避免各处手写 success/message 而无 errorCode。
 */
public final class ErrorResultMaps {

    private ErrorResultMaps() {
    }

    /**
     * 在 map 上标记失败：写入 success=false、errorCode、message、retryable、requestId。
     * 保留调用方已放入的其它键。
     */
    public static Map<String, Object> markFailed(Map<String, Object> target, ErrorCode code, String message) {
        if (target == null) {
            target = new LinkedHashMap<String, Object>();
        }
        if (code == null) {
            code = ErrorCode.INTERNAL_ERROR;
        }
        Map<String, Object> standard = ErrorResponses.toHttpBody(code, message, null);
        target.put("success", Boolean.FALSE);
        target.put("errorCode", standard.get("errorCode"));
        target.put("message", standard.get("message"));
        target.put("retryable", standard.get("retryable"));
        target.put("requestId", standard.get("requestId"));
        return target;
    }
}
