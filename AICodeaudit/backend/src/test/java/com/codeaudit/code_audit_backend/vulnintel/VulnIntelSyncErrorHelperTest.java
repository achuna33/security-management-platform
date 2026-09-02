package com.codeaudit.code_audit_backend.vulnintel;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VulnIntelSyncErrorHelperTest {

    @Test
    void mapsSyntheticAccessorMessageToFriendlyText() {
        NoSuchMethodError error = new NoSuchMethodError(
                "com.codeaudit.code_audit_backend.vulnintel.VulnIntelSyncService.access$6("
                        + "Lcom/codeaudit/code_audit_backend/vulnintel/VulnIntelSyncService;"
                        + "Ljava/lang/Long;IILjava/lang/String;Ljava/lang/String;Ljava/lang/String;)V");
        String message = VulnIntelSyncErrorHelper.taskFailureMessage(error);
        assertTrue(message.contains("任务异常中断"));
        assertTrue(message.contains("内部类加载异常"));
    }

    @Test
    void includesCauseWhenPresent() {
        RuntimeException cause = new RuntimeException("network timeout");
        RuntimeException wrapper = new RuntimeException("sync failed", cause);
        String message = VulnIntelSyncErrorHelper.safeMessage(wrapper);
        assertEquals("sync failed（原因: network timeout）", message);
    }
}
