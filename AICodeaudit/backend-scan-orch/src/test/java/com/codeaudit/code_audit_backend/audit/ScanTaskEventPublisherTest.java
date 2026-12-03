package com.codeaudit.code_audit_backend.audit;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.ApplicationEventPublisher;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * 扫描成功事件发布器：任务触发源必须随事件下发——backend 侧监听器据此跳过 AI 审计发起流程内的
 * 前置扫描（否则同一动作自动 + 手动各派发一遍）。
 */
class ScanTaskEventPublisherTest {

    @Test
    void 发布携带任务触发源() {
        ApplicationEventPublisher publisher = mock(ApplicationEventPublisher.class);

        new ScanTaskEventPublisher(publisher).taskSucceeded(323L, 68L,
                ScanTaskSucceededEvent.TRIGGER_AI_AUDIT_PRESCAN);

        ArgumentCaptor<ScanTaskSucceededEvent> captor = ArgumentCaptor.forClass(ScanTaskSucceededEvent.class);
        verify(publisher).publishEvent(captor.capture());
        ScanTaskSucceededEvent event = captor.getValue();
        assertEquals(Long.valueOf(323L), event.getTaskId());
        assertEquals(Long.valueOf(68L), event.getProjectId());
        assertEquals(ScanTaskSucceededEvent.TRIGGER_AI_AUDIT_PRESCAN, event.getTriggerSource());
        assertTrue(event.isAiAuditPrescan());
    }

    @Test
    void 不带触发源的发布_按普通扫描处理() {
        ApplicationEventPublisher publisher = mock(ApplicationEventPublisher.class);

        new ScanTaskEventPublisher(publisher).taskSucceeded(323L, 68L);

        ArgumentCaptor<ScanTaskSucceededEvent> captor = ArgumentCaptor.forClass(ScanTaskSucceededEvent.class);
        verify(publisher).publishEvent(captor.capture());
        assertNull(captor.getValue().getTriggerSource());
        assertFalse(captor.getValue().isAiAuditPrescan());
    }

    @Test
    void 任务或项目编号缺失_不发布() {
        ApplicationEventPublisher publisher = mock(ApplicationEventPublisher.class);

        new ScanTaskEventPublisher(publisher).taskSucceeded(null, 68L, "web-ui");
        new ScanTaskEventPublisher(publisher).taskSucceeded(323L, null, "web-ui");

        verifyNoInteractions(publisher);
    }
}
