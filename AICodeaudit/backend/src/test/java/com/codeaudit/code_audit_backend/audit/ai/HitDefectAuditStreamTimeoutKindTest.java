package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class HitDefectAuditStreamTimeoutKindTest {

    @Test
    void describeStreamTimeoutKind_noEvents() {
        assertEquals("完全无SSE事件", HitDefectAuditOrchestrator.describeStreamTimeoutKind(0, 0, 0));
    }

    @Test
    void describeStreamTimeoutKind_thinkingOnly() {
        assertEquals("仅有thinking无answer", HitDefectAuditOrchestrator.describeStreamTimeoutKind(5, 1200, 0));
    }

    @Test
    void describeStreamTimeoutKind_eventsButNoVisibleContent() {
        assertEquals("有SSE事件但无可见内容", HitDefectAuditOrchestrator.describeStreamTimeoutKind(3, 0, 0));
    }

    @Test
    void describeStreamTimeoutKind_partialOutput() {
        assertEquals("有部分输出但未完成", HitDefectAuditOrchestrator.describeStreamTimeoutKind(8, 100, 50));
    }
}
