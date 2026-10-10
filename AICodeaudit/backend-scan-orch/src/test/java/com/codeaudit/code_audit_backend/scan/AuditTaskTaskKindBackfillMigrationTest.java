package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * audit_tasks.task_kind 存量回填（TODO-114）：两条幂等 UPDATE 的顺序与条件、失败开放不阻断启动。
 */
@ExtendWith(MockitoExtension.class)
class AuditTaskTaskKindBackfillMigrationTest {

    private static final String SNAPSHOT_SQL =
            "UPDATE audit_tasks SET task_kind = 'CHAT_SNAPSHOT' "
                    + "WHERE task_kind IS NULL AND idempotency_key LIKE 'chat-sca-%'";
    private static final String SCAN_SQL =
            "UPDATE audit_tasks SET task_kind = 'SCAN' WHERE task_kind IS NULL";

    @Mock
    private JdbcTemplate jdbcTemplate;

    private AuditTaskTaskKindBackfillMigration migration;

    @BeforeEach
    void setUp() {
        migration = new AuditTaskTaskKindBackfillMigration(jdbcTemplate);
    }

    @Test
    void backfillRunsSnapshotFirstThenScanInOrder() {
        when(jdbcTemplate.update(SNAPSHOT_SQL)).thenReturn(3);
        when(jdbcTemplate.update(SCAN_SQL)).thenReturn(50);

        migration.run(new DefaultApplicationArguments());

        InOrder inOrder = inOrder(jdbcTemplate);
        inOrder.verify(jdbcTemplate).update(SNAPSHOT_SQL);
        inOrder.verify(jdbcTemplate).update(SCAN_SQL);
    }

    @Test
    void backfillIsIdempotentWhenNothingToFill() {
        when(jdbcTemplate.update(SNAPSHOT_SQL)).thenReturn(0);
        when(jdbcTemplate.update(SCAN_SQL)).thenReturn(0);

        migration.run(new DefaultApplicationArguments());

        verify(jdbcTemplate).update(SNAPSHOT_SQL);
        verify(jdbcTemplate).update(SCAN_SQL);
    }

    @Test
    void backfillFailureDoesNotBlockStartup() {
        when(jdbcTemplate.update(anyString())).thenThrow(new RuntimeException("Unknown column 'task_kind'"));

        // 失败开放：仅日志暴露，不向 Spring 启动抛出
        migration.run(new DefaultApplicationArguments());

        verify(jdbcTemplate).update(anyString());
    }
}
