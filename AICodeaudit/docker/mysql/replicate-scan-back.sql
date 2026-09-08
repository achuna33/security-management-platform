-- =====================================================================
-- scan schema 灰度数据反向回灌脚本（微服务改造 M1 回滚配套，
-- 见 docs/微服务改造总体设计方案.md §5.2-3 默认口径）
--
-- 用途：回滚时把灰度期 scan-orchestrator 写入 `scan` 库的新数据
--       回灌单体库 `aicodeaudit`，随后才允许网关切回 + 反向 RENAME。
-- 状态：准备件——与 migrate-scan-schema.sql 同步交付、随回滚演练验证。
--
-- 前置条件：
--   1. 网关口径已切回单体（无新任务进入 scan-orchestrator）；
--   2. evt.scan.requested 消费已暂停（EventListenerContainer 停止 /
--      XGROUP 消费位点固定），scan 库无新写入；
--   3. 单体库目标表存在（RENAME 回退已先执行，或灰度期双写保留了单体表）。
--
-- 幂等语义：按主键 insert-if-absent——scan 侧是灰度期唯一写入方，
--   单体侧同 id 行正常情形不存在；冲突行属异常，脚本末尾校验块列出
--   供人工归因，不静默覆盖。
-- =====================================================================

-- 临时冲突登记表挂在默认库下（2026-09-09 容器化演练发现：不选定默认库
-- 会在 CREATE TEMPORARY TABLE 处报 ERROR 1046）；临时表随会话结束自动回收。
USE `aicodeaudit`;

-- ---------- 1. audit_tasks ----------
-- 先登记冲突（回滚演练记录附件），再回灌
CREATE TEMPORARY TABLE _rb_conflict_audit_tasks AS
SELECT s.id FROM `scan`.`audit_tasks` s
JOIN `aicodeaudit`.`audit_tasks` m ON m.id = s.id;

INSERT INTO `aicodeaudit`.`audit_tasks`
SELECT s.* FROM `scan`.`audit_tasks` s
LEFT JOIN `aicodeaudit`.`audit_tasks` m ON m.id = s.id
WHERE m.id IS NULL;

-- ---------- 2. analysis_runs ----------
CREATE TEMPORARY TABLE _rb_conflict_analysis_runs AS
SELECT s.id FROM `scan`.`analysis_runs` s
JOIN `aicodeaudit`.`analysis_runs` m ON m.id = s.id;

INSERT INTO `aicodeaudit`.`analysis_runs`
SELECT s.* FROM `scan`.`analysis_runs` s
LEFT JOIN `aicodeaudit`.`analysis_runs` m ON m.id = s.id
WHERE m.id IS NULL;

-- ---------- 3. artifact_manifest_cache ----------
CREATE TEMPORARY TABLE _rb_conflict_amc AS
SELECT s.id FROM `scan`.`artifact_manifest_cache` s
JOIN `aicodeaudit`.`artifact_manifest_cache` m ON m.id = s.id;

INSERT INTO `aicodeaudit`.`artifact_manifest_cache`
SELECT s.* FROM `scan`.`artifact_manifest_cache` s
LEFT JOIN `aicodeaudit`.`artifact_manifest_cache` m ON m.id = s.id
WHERE m.id IS NULL;

-- ---------- 校验块（回滚演练记录归档用） ----------
-- 行数对拍：回灌后单体行数应 = 单体原有 + scan 独有
SELECT 'audit_tasks' AS t,
       (SELECT COUNT(*) FROM `scan`.`audit_tasks`)       AS scan_rows,
       (SELECT COUNT(*) FROM `aicodeaudit`.`audit_tasks`) AS monolith_rows_after,
       (SELECT COUNT(*) FROM _rb_conflict_audit_tasks)    AS conflict_rows
UNION ALL
SELECT 'analysis_runs',
       (SELECT COUNT(*) FROM `scan`.`analysis_runs`),
       (SELECT COUNT(*) FROM `aicodeaudit`.`analysis_runs`),
       (SELECT COUNT(*) FROM _rb_conflict_analysis_runs)
UNION ALL
SELECT 'artifact_manifest_cache',
       (SELECT COUNT(*) FROM `scan`.`artifact_manifest_cache`),
       (SELECT COUNT(*) FROM `aicodeaudit`.`artifact_manifest_cache`),
       (SELECT COUNT(*) FROM _rb_conflict_amc);

-- 冲突明细（应为空；非空 = 灰度期有单体侧写入，必须逐条归因后才可继续）
SELECT 'audit_tasks' AS t, id FROM _rb_conflict_audit_tasks
UNION ALL SELECT 'analysis_runs', id FROM _rb_conflict_analysis_runs
UNION ALL SELECT 'artifact_manifest_cache', id FROM _rb_conflict_amc;

DROP TEMPORARY TABLE _rb_conflict_audit_tasks;
DROP TEMPORARY TABLE _rb_conflict_analysis_runs;
DROP TEMPORARY TABLE _rb_conflict_amc;
