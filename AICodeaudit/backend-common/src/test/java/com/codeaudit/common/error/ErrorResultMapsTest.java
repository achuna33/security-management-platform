package com.codeaudit.common.error;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** TODO-241（运维验收 OPS-17）：诊断类失败结果要保留消息里的地址，不能被统一脱敏换成默认文案。 */
class ErrorResultMapsTest {

    private static final String MESSAGE = "连不上漏洞运营平台 http://vulnops.internal:8080：Connection refused";

    @Test
    void markFailedReplacesMessagesThatContainAnAddress() {
        Map<String, Object> result = ErrorResultMaps.markFailed(new LinkedHashMap<String, Object>(), ErrorCode.BAD_GATEWAY, MESSAGE);

        assertEquals(Boolean.FALSE, result.get("success"));
        assertEquals(ErrorCode.BAD_GATEWAY.getCode(), result.get("errorCode"));
        assertEquals(ErrorCode.BAD_GATEWAY.getDefaultMessage(), result.get("message"));
    }

    @Test
    void preservingUrlsVariantKeepsTheAddressAndMasksEmbeddedCredentials() {
        Map<String, Object> result = ErrorResultMaps.markFailedPreservingUrls(
                new LinkedHashMap<String, Object>(), ErrorCode.BAD_GATEWAY, MESSAGE);

        assertEquals(Boolean.FALSE, result.get("success"));
        assertEquals(ErrorCode.BAD_GATEWAY.getCode(), result.get("errorCode"));
        assertTrue(String.valueOf(result.get("message")).contains("vulnops.internal:8080"));
        assertTrue(String.valueOf(result.get("message")).contains("Connection refused"));
        assertFalse(String.valueOf(result.get("message")).isEmpty());

        Map<String, Object> withCredentials = ErrorResultMaps.markFailedPreservingUrls(
                new LinkedHashMap<String, Object>(), ErrorCode.BAD_REQUEST,
                "连不上 http://user:secret-pass@vulnops.internal:8080/api?token=abc：timeout");
        String masked = String.valueOf(withCredentials.get("message"));
        assertFalse(masked.contains("secret-pass"), "地址里内嵌的口令不能原样返回");
        assertFalse(masked.contains("token=abc"), "查询串里的令牌不能原样返回");
    }
}
