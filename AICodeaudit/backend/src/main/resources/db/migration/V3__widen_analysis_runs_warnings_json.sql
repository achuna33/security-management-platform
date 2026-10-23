-- C# 深度分析（HTTP worker）的 warnings 明细可超 TEXT 64KB：
-- 任务 381 实测 AnalysisRunService.complete() 落库报
-- Data truncation: Data too long for column 'warnings_json'（含 111 条未解析调用边 BLIND_SPOT 告警）。
-- ddl-auto=update 不会加宽已有列，存量库由本迁移统一扩容。
-- down：ALTER TABLE analysis_runs MODIFY warnings_json TEXT;
--       （收缩有截断风险，仅在确认无超长行时执行）
ALTER TABLE analysis_runs MODIFY warnings_json MEDIUMTEXT;
