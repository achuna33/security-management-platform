package com.codeaudit.code_audit_backend.finding;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** 台账 AI 结论所基于的任务：aiAuditResult JSON 里 pathResults[].auditTaskId 的最大值。 */
class FindingAuditTaskRefTest {

    @Test
    void takesTheLargestAuditTaskIdAcrossPathResults() {
        String result = "{\"is_vulnerable\":true,\"pathResults\":["
                + "{\"pathIndex\":0,\"auditTaskId\":488},"
                + "{\"pathIndex\":1,\"auditTaskId\":500},"
                + "{\"pathIndex\":2,\"auditTaskId\":null}]}";
        assertEquals(Long.valueOf(500L), FindingAuditTaskRef.latestAuditedTaskId(result));
    }

    @Test
    void toleratesNumericTextAndMalformedEntries() {
        String result = "{\"pathResults\":[{\"auditTaskId\":\"501\"},{\"auditTaskId\":\"not-a-number\"},"
                + "{\"other\":1},{\"auditTaskId\":7.0}]}";
        assertEquals(Long.valueOf(501L), FindingAuditTaskRef.latestAuditedTaskId(result));
    }

    @Test
    void returnsNullWhenThereIsNothingToRead() {
        assertNull(FindingAuditTaskRef.latestAuditedTaskId(null));
        assertNull(FindingAuditTaskRef.latestAuditedTaskId("   "));
        assertNull(FindingAuditTaskRef.latestAuditedTaskId("纯文本结论，不是 JSON"));
        assertNull(FindingAuditTaskRef.latestAuditedTaskId("{\"is_vulnerable\":true}"));
        assertNull(FindingAuditTaskRef.latestAuditedTaskId("{\"pathResults\":[]}"));
        assertNull(FindingAuditTaskRef.latestAuditedTaskId("{\"pathResults\":[{\"pathIndex\":0}]}"));
        assertNull(FindingAuditTaskRef.latestAuditedTaskId("{\"auditTaskId\":900}"));
    }
}
