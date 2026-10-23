package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.audit.ScanTaskSucceededEvent;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-159/A1：扫描成功自动合并监听器——开关关闭零操作、开启时触发幂等合并、异常不传播。
 */
class CrossStreamMergeOnScanListenerTest {

    private static ScanTaskSucceededEvent event(Long projectId) {
        return new ScanTaskSucceededEvent(new Object(), 367L, projectId);
    }

    @Test
    void flagOffSkipsEntirely() {
        CrossStreamMergeService service = mock(CrossStreamMergeService.class);
        when(service.isEnabled()).thenReturn(false);
        CrossStreamMergeOnScanListener listener = new CrossStreamMergeOnScanListener(service);

        listener.onScanTaskSucceeded(event(72L));

        verify(service, never()).mergeProject(anyLong());
    }

    @Test
    void nullEventOrProjectIsIgnored() {
        CrossStreamMergeService service = mock(CrossStreamMergeService.class);
        when(service.isEnabled()).thenReturn(true);
        CrossStreamMergeOnScanListener listener = new CrossStreamMergeOnScanListener(service);

        listener.onScanTaskSucceeded(null);
        listener.onScanTaskSucceeded(event(null));

        verify(service, never()).mergeProject(anyLong());
    }

    @Test
    void flagOnTriggersIdempotentMerge() {
        CrossStreamMergeService service = mock(CrossStreamMergeService.class);
        when(service.isEnabled()).thenReturn(true);
        when(service.mergeProject(72L)).thenReturn(new CrossStreamMergeService.MergeResult(true, 2, 1, 1, 0));
        CrossStreamMergeOnScanListener listener = new CrossStreamMergeOnScanListener(service);

        listener.onScanTaskSucceeded(event(72L));

        verify(service).mergeProject(72L);
    }

    @Test
    void mergeFailureNeverPropagates() {
        // 异常不得传播回事件发布方（扫描完成主流程）
        CrossStreamMergeService service = mock(CrossStreamMergeService.class);
        when(service.isEnabled()).thenReturn(true);
        when(service.mergeProject(anyLong())).thenThrow(new RuntimeException("db down"));
        CrossStreamMergeOnScanListener listener = new CrossStreamMergeOnScanListener(service);

        assertDoesNotThrow(() -> listener.onScanTaskSucceeded(event(72L)));
    }
}
