package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.contains;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * 批量审计动态会话记录器单测：缺陷级消息聚合（思考缓冲 + 工具轨迹入元数据）、
 * 路径级消息不消费缓冲、收尾总结消息（batch_summary）、落库异常不外抛（旁路哲学）。
 */
@ExtendWith(MockitoExtension.class)
class BatchAuditSessionRecorderTest {

    @Mock
    private AiChatSessionService sessionService;

    private AiChatSession session;
    private BatchAuditSessionRecorder recorder;

    @BeforeEach
    void setUp() {
        session = new AiChatSession();
        session.setId(101L);
        session.setScene("batch_audit:9");
        recorder = new BatchAuditSessionRecorder(sessionService, session);
    }

    @Test
    void 缺陷终态聚合思考流与工具轨迹() {
        recorder.onStreamEvent(42L, "message", "第一段思考", null);
        recorder.onStreamEvent(42L, "message", "，第二段思考", null);
        recorder.onToolEvent(42L, 1, "supplement_methods", 120L, true, new HashMap<>());
        recorder.onToolEvent(42L, 2, "query_callers", 80L, false, new HashMap<>());

        recorder.onSaved(HitDefectAuditSavedPayload.builder()
                .defectId(42L)
                .status("saved")
                .aiAuditConclusion("存在漏洞")
                .defect(vuln("SQL 注入"))
                .build());

        ArgumentCaptor<String> contentCap = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> thinkingCap = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> metaCap = ArgumentCaptor.forClass(String.class);
        verify(sessionService).persistMessage(eq(session), eq("assistant"), eq("batch_defect"),
                contentCap.capture(), thinkingCap.capture(), any(), metaCap.capture());
        assertTrue(contentCap.getValue().contains("SQL 注入"));
        assertTrue(contentCap.getValue().contains("存在漏洞"));
        assertEquals("第一段思考，第二段思考", thinkingCap.getValue());

        Map<String, Object> meta = JSON.parseObject(metaCap.getValue());
        assertEquals(42L, ((Number) meta.get("defectId")).longValue());
        assertEquals("存在漏洞", meta.get("conclusion"));
        assertTrue(meta.get("toolTrace") instanceof java.util.List);
        java.util.List<?> trace = (java.util.List<?>) meta.get("toolTrace");
        assertEquals(2, trace.size());
        Map<?, ?> second = (Map<?, ?>) trace.get(1);
        assertEquals("query_callers", second.get("tool"));
        assertEquals("error", second.get("status"));
    }

    @Test
    void 路径级完成不消费缺陷思考缓冲() {
        recorder.onStreamEvent(7L, "message", "缺陷级思考", null);
        recorder.onSaved(HitDefectAuditSavedPayload.builder()
                .defectId(7L)
                .pathId(71L)
                .pathIndex(1)
                .pathCount(2)
                .status("saved")
                .aiAuditConclusion("true")
                .build());

        // 路径级消息：短文案、无 thinking
        ArgumentCaptor<String> thinkingCap = ArgumentCaptor.forClass(String.class);
        verify(sessionService).persistMessage(eq(session), eq("assistant"), eq("batch_defect"),
                anyString(), thinkingCap.capture(), any(), anyString());
        assertEquals(null, thinkingCap.getValue());

        // 缺陷级终态仍能取到缓冲
        recorder.onSaved(HitDefectAuditSavedPayload.builder()
                .defectId(7L)
                .status("saved")
                .aiAuditConclusion("存在漏洞")
                .defect(vuln(null))
                .build());
        ArgumentCaptor<String> defectThinkingCap = ArgumentCaptor.forClass(String.class);
        verify(sessionService, org.mockito.Mockito.times(2)).persistMessage(eq(session), eq("assistant"),
                eq("batch_defect"), anyString(), defectThinkingCap.capture(), any(), anyString());
        assertEquals("缺陷级思考", defectThinkingCap.getAllValues().get(1));
    }

    @Test
    void 批次事件消息落库() {
        recorder.onStats(3, new HashMap<>());
        verify(sessionService).persistMessage(eq(session), eq("assistant"), eq("batch_event"),
                org.mockito.Mockito.contains("3"), eq(null), eq(null), eq(null));
    }

    @Test
    void 落库异常不外抛() {
        doThrow(new RuntimeException("db down"))
                .when(sessionService).persistMessage(any(), anyString(), anyString(), anyString(),
                        any(), any(), any());
        assertDoesNotThrow(() -> {
            recorder.onStart("sess", "defect_audit");
            recorder.onDone(HitDefectAuditBatchResult.builder()
                    .total(3).processed(2).skippedCount(1).failedCount(0).status("success").build());
            recorder.onError("boom");
        });
    }

    // ── 收尾总结（batch_summary）：会话最后一条消息，结论来自此前的缺陷级终态 ──────────

    @Test
    void 批次结束写入总结消息_结论来自此前的缺陷级终态() {
        session.setProjectId(68L);
        recorder.onStart("sess", "defect_audit");
        recorder.onSaved(HitDefectAuditSavedPayload.builder()
                .defectId(42L).status("saved").aiAuditConclusion("存在漏洞").defect(vuln("SQL 注入")).build());
        recorder.onSaved(HitDefectAuditSavedPayload.builder()
                .defectId(43L).status("saved").aiAuditConclusion("不是漏洞").defect(vuln("XSS")).build());

        recorder.onDone(HitDefectAuditBatchResult.builder()
                .total(2).processed(2).skippedCount(0).failedCount(0).status("done").build());

        ArgumentCaptor<String> contentCap = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> metaCap = ArgumentCaptor.forClass(String.class);
        verify(sessionService).persistMessage(eq(session), eq("assistant"),
                eq(BatchAuditSessionRecorder.CATEGORY_BATCH_SUMMARY),
                contentCap.capture(), eq(null), eq(null), metaCap.capture());
        String content = contentCap.getValue();
        assertTrue(content.startsWith("🏁 批次结束：完成 2 / 跳过 0 / 失败 0 / 总数 2"), content);
        assertTrue(content.contains("确认 1 · 需复核 0 · 误报 1 · 跳过 0 · 失败 0"), content);
        assertTrue(content.contains("#42 SQL 注入"), content);

        Map<String, Object> meta = JSON.parseObject(metaCap.getValue());
        Map<?, ?> summary = (Map<?, ?>) meta.get("summary");
        assertEquals("batch_summary/1", summary.get("schema"));
        assertEquals(68L, ((Number) summary.get("projectId")).longValue());
        Map<?, ?> counts = (Map<?, ?>) summary.get("counts");
        assertEquals(2, ((Number) counts.get("defectTotal")).intValue());
        assertEquals(1, ((Number) counts.get("confirmed")).intValue());
        assertEquals(1, ((Number) counts.get("falsePositive")).intValue());

        // 收尾只留这一条总结，不再另写一行批次结束事件
        verify(sessionService, never()).persistMessage(eq(session), eq("assistant"), eq("batch_event"),
                contains("批次结束"), any(), any(), any());
    }

    @Test
    void 批次失败只写失败行_不写总结() {
        recorder.onStart("sess", "defect_audit");
        recorder.onError("boom");

        verify(sessionService).persistMessage(eq(session), eq("assistant"), eq("batch_event"),
                contains("批次执行失败"), eq(null), eq(null), eq(null));
        verify(sessionService, never()).persistMessage(any(), anyString(),
                eq(BatchAuditSessionRecorder.CATEGORY_BATCH_SUMMARY), any(), any(), any(), any());
    }

    private static VulnerabilityDTO vuln(String name) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setName(name);
        return dto;
    }
}
