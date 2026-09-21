-- 分批剥离 audit_tasks.result_summary.engineResult（有界摘要契约）
-- 禁止：ORDER BY CHAR_LENGTH(result_summary) 全表排序（MySQL sort buffer 也可能撑爆）
-- 用法：把 :from_id / :to_id 换成闭区间，例如 1..500、501..1000

UPDATE audit_tasks
SET result_summary = JSON_REMOVE(result_summary, '$.engineResult')
WHERE id BETWEEN :from_id AND :to_id
  AND result_summary IS NOT NULL
  AND JSON_CONTAINS_PATH(result_summary, 'one', '$.engineResult');
