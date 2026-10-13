package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.HashMap;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 批量审计工具事件上链路契约：Job reporter 广播转发 delegate；SSE reporter 发出 tool 事件帧；
 * 老 delegate（未实现 onToolEvent）走 default 空实现不受影响。
 */
@ExtendWith(MockitoExtension.class)
class BatchAuditToolEventBridgeTest {

    @Mock
    private AiAuditBatchJobRepository jobRepository;

    @Test
    void jobReporter把工具事件广播给delegate() {
        JobHitDefectAuditProgressReporter jobReporter =
                new JobHitDefectAuditProgressReporter(9L, jobRepository, new AtomicBoolean(false));
        HitDefectAuditProgressReporter delegate = mock(HitDefectAuditProgressReporter.class);
        jobReporter.addDelegate(delegate);

        HashMap<String, Object> extras = new HashMap<>();
        extras.put("outputChars", 1234);
        jobReporter.onToolEvent(42L, 2, "supplement_methods", 150L, true, extras);

        verify(delegate, times(1)).onToolEvent(42L, 2, "supplement_methods", 150L, true, extras);
    }

    @Test
    void jobReporter终态判断_委托isCancelled不参与工具链路() {
        JobHitDefectAuditProgressReporter jobReporter =
                new JobHitDefectAuditProgressReporter(9L, jobRepository, new AtomicBoolean(false));
        assertFalse(jobReporter.isCancelled());
        // 任务行不存在：无法确认取消，按未取消处理（不阻断审计）
        when(jobRepository.findById(9L)).thenReturn(Optional.empty());
        assertFalse(jobReporter.isCancelled());
        // DB 取消标志（跨实例/重启后的取消恢复源）
        AiAuditBatchJob job = new AiAuditBatchJob();
        job.setCancelRequested(true);
        when(jobRepository.findById(9L)).thenReturn(Optional.of(job));
        assertTrue(jobReporter.isCancelled());
    }

    @Test
    void sseReporter工具事件发出一个SSE帧() throws java.io.IOException {
        SseEmitter emitter = mock(SseEmitter.class);
        SseHitDefectAuditProgressReporter reporter =
                new SseHitDefectAuditProgressReporter(emitter, new AtomicBoolean(false));
        reporter.onToolEvent(7L, 1, "query_callers", 66L, true, new HashMap<>());
        verify(emitter, times(1)).send(any(SseEmitter.SseEventBuilder.class));
    }

    @Test
    void batchScene常量与解析() {
        assertEquals("batch_audit:9527", com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService.batchAuditScene(9527L));
        assertTrue(com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService.isBatchAuditScene("batch_audit:1"));
        assertFalse(com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService.isBatchAuditScene("audit_chat"));
        assertFalse(com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService.isBatchAuditScene("defect_audit:5"));
        assertNull(AiAuditBatchJobSceneFixtures.parse("audit_chat"));
    }

    /** scene 反解 jobId 与 controller 私有方法同型（契约对照用） */
    private static final class AiAuditBatchJobSceneFixtures {
        static Long parse(String scene) {
            String prefix = com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService.SCENE_BATCH_AUDIT_PREFIX;
            if (scene == null || !scene.startsWith(prefix)) {
                return null;
            }
            try {
                return Long.valueOf(scene.substring(prefix.length()));
            } catch (NumberFormatException e) {
                return null;
            }
        }
    }
}
