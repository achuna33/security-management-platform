package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyEmitter;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * 批次以 failed 收尾时的未完成原因必须随 audit_done 一起下发：上报器发完 audit_done 就
 * complete()，编排器紧跟着发的 error 事件在已关闭的流上发送失败并被吞掉。页面此前只看得到
 * 「完成 N」，看不到门禁没过（2026-12-17 工作队列点名的三次 PLAN_GATE_FAILED 都没有提示）。
 */
class SseDoneEventReasonTest {

    /** 取出 audit_done 事件携带的数据对象（SSE 事件 = 文本片段 + 数据对象交替）。 */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> auditDoneData(SseEmitter emitter) throws Exception {
        ArgumentCaptor<SseEmitter.SseEventBuilder> captor =
                ArgumentCaptor.forClass(SseEmitter.SseEventBuilder.class);
        verify(emitter).send(captor.capture());
        StringBuilder text = new StringBuilder();
        Map<String, Object> data = null;
        for (ResponseBodyEmitter.DataWithMediaType part : captor.getValue().build()) {
            if (part.getData() instanceof Map) {
                data = (Map<String, Object>) part.getData();
            } else {
                text.append(part.getData());
            }
        }
        assertTrue(text.toString().contains("event:audit_done"), text.toString());
        return data;
    }

    @Test
    void incompleteReasonRidesOnTheDoneEvent() throws Exception {
        SseEmitter emitter = mock(SseEmitter.class);
        new SseHitDefectAuditProgressReporter(emitter, new AtomicBoolean(false)).onDone(
                HitDefectAuditBatchResult.builder().sessionId("s1").total(2).processed(2)
                        .status("failed").reason("本批有 1 个必检项未完成审计").build());

        Map<String, Object> data = auditDoneData(emitter);
        assertEquals("failed", data.get("status"));
        assertEquals("本批有 1 个必检项未完成审计", data.get("reason"), "原因随终态事件一起到页面");
        assertEquals(2, data.get("processed"));
        verify(emitter).complete();
    }

    @Test
    void normalCompletionKeepsItsShape() throws Exception {
        SseEmitter emitter = mock(SseEmitter.class);
        new SseHitDefectAuditProgressReporter(emitter, new AtomicBoolean(false)).onDone(
                HitDefectAuditBatchResult.builder().sessionId("s1").total(1).processed(1)
                        .status("done").build());

        Map<String, Object> data = auditDoneData(emitter);
        assertEquals("done", data.get("status"));
        assertFalse(data.containsKey("reason"), "正常收尾的负载不多出字段");
    }
}
