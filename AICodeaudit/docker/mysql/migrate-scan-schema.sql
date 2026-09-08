-- =====================================================================
-- scan schema 搬移脚本（微服务改造 M1，见 docs/微服务改造总体设计方案.md §5.2）
-- 状态：准备件——尚未执行！前置条件全部满足后才可运行：
--   1. scan-orchestrator 物理拆分批次全部完成（analysis 剩余 + scan+taintv2 同批）；
--   2. 执行窗口 = 任务静默期（无 PENDING/RUNNING 任务，建议停 backend 写入）；
--   3. 目标库 `scan` 已创建，且 scan-orchestrator 服务账号已 GRANT 该库；
--   4. 表结构"只加不删"原则已遵守（向前兼容，支持 RENAME 回退）。
-- 回退：反向 RENAME（scan.<t> → aicodeaudit.<t>）即可，无数据导出。
-- 注意：表名以 JPA 默认命名（驼峰转下划线）为准，执行前请对拍
--       `SHOW TABLES FROM aicodeaudit LIKE ...` 实际清单；执行后需把
--       scan-orchestrator 的 JDBC 指向 `scan` 库并重启。
-- =====================================================================

CREATE DATABASE IF NOT EXISTS `scan` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- 扫描域核心表（批次三对应实体：AuditTask / AnalysisRun / ArtifactManifestCache，
-- 表名以 @Table 注解为准：audit_tasks / analysis_runs / artifact_manifest_cache）
RENAME TABLE
  `aicodeaudit`.`audit_tasks`              TO `scan`.`audit_tasks`,
  `aicodeaudit`.`analysis_runs`            TO `scan`.`analysis_runs`,
  `aicodeaudit`.`artifact_manifest_cache`  TO `scan`.`artifact_manifest_cache`;

-- 迁移后校验（行数对拍 + 关键 max(id) 对拍）
SELECT 'audit_tasks' AS t,
       (SELECT COUNT(*) FROM `scan`.`audit_tasks`) AS scan_rows,
       (SELECT COALESCE(MAX(id),0) FROM `scan`.`audit_tasks`) AS scan_max_id;
