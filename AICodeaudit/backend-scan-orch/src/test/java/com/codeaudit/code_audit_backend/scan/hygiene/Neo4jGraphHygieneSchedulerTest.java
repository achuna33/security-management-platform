package com.codeaudit.code_audit_backend.scan.hygiene;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class Neo4jGraphHygieneSchedulerTest {

    @Mock
    private Neo4jGraphHygieneService hygieneService;

    private Neo4jGraphHygieneScheduler schedulerWith(boolean enabled) {
        Neo4jGraphHygieneScheduler scheduler = new Neo4jGraphHygieneScheduler(hygieneService);
        ReflectionTestUtils.setField(scheduler, "enabled", enabled);
        ReflectionTestUtils.setField(scheduler, "pendingStaleMinutes", 60L);
        ReflectionTestUtils.setField(scheduler, "snapshotRetentionDays", 30);
        ReflectionTestUtils.setField(scheduler, "snapshotKeepPerProject", 20);
        return scheduler;
    }

    @Test
    void sweepRunsAllTasksWhenEnabled() {
        schedulerWith(true).sweep();
        verify(hygieneService).sweepAll(60L, 30, 20, 0);
    }

    @Test
    void sweepIsSkippedWhenDisabled() {
        schedulerWith(false).sweep();
        verify(hygieneService, never()).sweepAll(anyLong(), anyInt(), anyInt(), anyInt());
    }
}
