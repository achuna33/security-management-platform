-- finding-registry-v1 拆分前后对拍导出模板(配合 finding_diff_check.py 使用)
-- 用法:拆分前在单体库执行一次存为 before.json;拆分后在 finding schema 执行一次存为 after.json。
-- 要求:两次导出必须使用**同一 project + 同一 task 范围**与**相同列序**;输出转 JSON 数组,
--       字段名保持列名(推荐:mysql --json 或任意 SQL 客户端导出 JSON)。
-- 注意:fingerprint 是对拍自然键,必须包含;列清单以实际 project_finding 表结构为准,
--       若拆分中发生列增删(方案约定只加不删),新增列用 --ignore-fields 或白名单归因。

SELECT
    id,
    project_id,
    kind,
    fingerprint,
    status,
    resolution_type,
    severity,
    title,
    assignee_user_id,
    due_date,
    remark,
    ai_audit_result,
    ai_audit_conclusion,
    ai_suggested_status,
    first_seen_task_id,
    first_seen_at,
    last_seen_task_id,
    last_seen_at,
    last_seen_engine,
    last_seen_branch,
    last_absent_task_id,
    last_absent_at,
    absent_count,
    fixed_candidate_at,
    verified_fixed_at,
    occurrence_count,
    regression_count,
    diff_status,
    snapshot_id,
    vuln_no,
    vuln_ops_sync_status,
    vuln_ops_last_sync_at,
    vuln_ops_last_sync_error
FROM project_finding
WHERE project_id = :projectId
  AND (first_seen_task_id <= :taskId AND last_seen_task_id <= :taskId)
ORDER BY fingerprint;
