package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.model.AuditTaskStageEvent;
import com.codeaudit.code_audit_backend.repository.AuditTaskStageEventRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * T3/TODO-148：阶段耗时基线聚合——count/avg/p50/p95/max per stage，
 * 未闭合事件跳过、负时长跳过。
 */
@ExtendWith(MockitoExtension.class)
class ScanStageBaselineServiceTest {

    @Mock
    private AuditTaskStageEventRepository repository;

    private static AuditTaskStageEvent event(String stage, long taskId, long startOffsetSec,
                                             long durationMs) {
        AuditTaskStageEvent event = new AuditTaskStageEvent();
        event.setStage(stage);
        event.setAuditTaskId(taskId);
        LocalDateTime start = LocalDateTime.now().minusHours(1).plusSeconds(startOffsetSec);
        event.setStartedAt(start);
        event.setEndedAt(start.plusNanos(durationMs * 1_000_000L));
        return event;
    }

    @Test
    void aggregatesPerStageWithPercentiles() {
        when(repository.findByStartedAtAfterOrderByIdAsc(any())).thenReturn(Arrays.asList(
                event("SAST_SCAN", 1L, 0, 1000L),
                event("SAST_SCAN", 2L, 10, 2000L),
                event("SAST_SCAN", 3L, 20, 100_000L),
                event("PERSIST", 1L, 30, 500L)));
        Map<String, Object> out = new ScanStageBaselineService(repository).baseline(7);

        assertEquals(3, out.get("tasks"));
        assertEquals(Integer.valueOf(2), ((List<?>) out.get("stages")).size());

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> stages = (List<Map<String, Object>>) out.get("stages");
        Map<String, Object> sast = stages.stream()
                .filter(s -> "SAST_SCAN".equals(s.get("stage"))).findFirst().get();
        assertEquals(Integer.valueOf(3), sast.get("count"));
        assertEquals(2000L, sast.get("p50Ms"), "最近邻秩法 p50=三样本中位");
        assertEquals(100_000L, sast.get("p95Ms"));
        assertEquals(100_000L, sast.get("maxMs"));
    }

    @Test
    void skipsUnfinishedAndNegativeRows() {
        AuditTaskStageEvent unfinished = event("SAST_SCAN", 1L, 0, 500L);
        unfinished.setEndedAt(null);
        AuditTaskStageEvent negative = event("SAST_SCAN", 1L, 5, 0L);
        negative.setEndedAt(negative.getStartedAt().minusSeconds(1));
        when(repository.findByStartedAtAfterOrderByIdAsc(any()))
                .thenReturn(Arrays.asList(unfinished, negative));
        Map<String, Object> out = new ScanStageBaselineService(repository).baseline(7);
        assertEquals(0, ((List<?>) out.get("stages")).size(), "未闭合/负时长行不进聚合");
        assertEquals(2, out.get("stageEvents"), "原始事件计数含被跳过行（对账口径）");
    }

    @Test
    void emptyWindowReturnsEmptyStages() {
        when(repository.findByStartedAtAfterOrderByIdAsc(any()))
                .thenReturn(Collections.<AuditTaskStageEvent>emptyList());
        Map<String, Object> out = new ScanStageBaselineService(repository).baseline(7);
        assertEquals(Integer.valueOf(0), ((List<?>) out.get("stages")).size());
    }
}
