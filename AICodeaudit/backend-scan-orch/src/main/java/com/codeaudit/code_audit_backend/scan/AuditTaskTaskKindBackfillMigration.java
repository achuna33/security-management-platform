package com.codeaudit.code_audit_backend.scan;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * audit_tasks.task_kind 存量回填（TODO-114：对话 SCA 快照任务与 SAST 扫描任务口径拆分）。
 *
 * <p>列由 ddl-auto=update 启动时自动新增，存量行为 NULL；SAST 侧「最新 success」读链已改为
 * {@code task_kind = 'SCAN'} 精确匹配，NULL 行不会命中——本迁移两句幂等 UPDATE 把存量行补齐：
 * chat-sca-* 幂等键（{@code ChatSkillScanIngestService.resolveSnapshotTask}）→ CHAT_SNAPSHOT，
 * 其余 → SCAN。新插入由实体默认值兜底。
 *
 * <p>失败不阻断启动（对话/扫描主流程不依赖），但 NULL 残留会使 SAST 侧默认任务解析漏行，
 * 以 error 级日志暴露尽快修复。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class AuditTaskTaskKindBackfillMigration implements ApplicationRunner {

    private final JdbcTemplate jdbcTemplate;

    @Override
    public void run(ApplicationArguments args) {
        try {
            int snapshots = jdbcTemplate.update(
                    "UPDATE audit_tasks SET task_kind = 'CHAT_SNAPSHOT' "
                            + "WHERE task_kind IS NULL AND idempotency_key LIKE 'chat-sca-%'");
            int scans = jdbcTemplate.update(
                    "UPDATE audit_tasks SET task_kind = 'SCAN' WHERE task_kind IS NULL");
            if (snapshots > 0 || scans > 0) {
                log.info("audit_tasks.task_kind 存量回填完成：CHAT_SNAPSHOT={} 条（chat-sca-*），SCAN={} 条",
                        snapshots, scans);
            }
        } catch (Exception e) {
            log.error("audit_tasks.task_kind 存量回填失败（NULL 残留会使 SAST 侧最新任务解析漏行，请尽快修复）: {}",
                    e.getMessage(), e);
        }
    }
}
