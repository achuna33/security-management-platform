package com.codeaudit.code_audit_backend.audit.ai;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * M5/TODO-100：项目全局状态上下文读取器。
 *
 * <p>数据源 {@code project_scan_context}（scan-orch 的 ProjectGlobalContextService 在扫描收尾
 * 覆盖写：安装锁/调试开关/lockfile 完整性等扫描时事实）。backend 侧仅读最近一份 JSON，
 * 注入 AI 复核 prompt（appendProjectGlobalContextSection）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ProjectGlobalContextLoader {

    private final JdbcTemplate jdbcTemplate;

    /** 最近一次扫描的全局上下文 JSON（无记录/表未建返回 null，调用方跳过注入）。 */
    public String loadLatestJson(Long projectId) {
        if (projectId == null) {
            return null;
        }
        try {
            return jdbcTemplate.queryForObject(
                    "select context_json from project_scan_context where project_id = ?",
                    String.class, projectId);
        } catch (org.springframework.dao.EmptyResultDataAccessException empty) {
            return null;
        } catch (Exception e) {
            log.warn("[ProjectGlobalContext] 读取失败（跳过注入）projectId={}：{}", projectId, e.getMessage());
            return null;
        }
    }
}
