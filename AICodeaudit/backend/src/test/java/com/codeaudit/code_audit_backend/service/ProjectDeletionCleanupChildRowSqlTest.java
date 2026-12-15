package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStore;
import com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStoreFactory;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.report.AuditReportRepository;
import com.codeaudit.code_audit_backend.audit.report.RagKnowledgeBaseService;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentRunRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerificationResultRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerifyJobRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 没有 project_id 的子行的真实语句：挂在会话 / 链路 / 审计计划下的行随父行一起删，
 * 扫描任务的阶段事件（父任务在项目行的事务里已删）按「父任务已不存在」顺带清；别的项目的行不动。
 * 上面的用例把 JdbcTemplate 换成了桩，语句本身对不对只能在这里验。
 */
class ProjectDeletionCleanupChildRowSqlTest {

    private static final Long PROJECT_ID = 7L;
    private static final Long OTHER_PROJECT_ID = 8L;
    /** 本用例建了的表；其余表走元数据判定，在这个内存库里不存在。 */
    private static final String[] TABLES = {
            "ai_chat_sessions", "ai_chat_messages", "audit_chain", "audit_chain_edge", "audit_chain_verdict",
            "audit_plan", "audit_plan_unit", "audit_tasks", "audit_task_stage_events"};

    private JdbcTemplate jdbcTemplate;
    private ProjectDeletionCleanupService service;

    @BeforeEach
    void setUp() {
        DriverManagerDataSource dataSource = new DriverManagerDataSource(
                "jdbc:h2:mem:child_rows;MODE=MySQL;DB_CLOSE_DELAY=-1", "sa", "");
        dataSource.setDriverClassName("org.h2.Driver");
        jdbcTemplate = new JdbcTemplate(dataSource);
        jdbcTemplate.execute("DROP ALL OBJECTS");
        jdbcTemplate.execute("CREATE TABLE projects (id BIGINT PRIMARY KEY)");
        jdbcTemplate.update("INSERT INTO projects VALUES (?), (?)", PROJECT_ID, OTHER_PROJECT_ID);
        jdbcTemplate.execute("CREATE TABLE ai_chat_sessions (id BIGINT PRIMARY KEY, project_id BIGINT)");
        jdbcTemplate.execute("CREATE TABLE ai_chat_messages (id BIGINT PRIMARY KEY, session_id BIGINT NOT NULL)");
        jdbcTemplate.execute("CREATE TABLE audit_chain (id BIGINT PRIMARY KEY, project_id BIGINT)");
        jdbcTemplate.execute("CREATE TABLE audit_chain_edge (id BIGINT PRIMARY KEY, chain_entity_id BIGINT NOT NULL)");
        jdbcTemplate.execute("CREATE TABLE audit_chain_verdict (id BIGINT PRIMARY KEY, chain_entity_id BIGINT NOT NULL)");
        jdbcTemplate.execute("CREATE TABLE audit_plan (id BIGINT PRIMARY KEY, project_id BIGINT)");
        jdbcTemplate.execute("CREATE TABLE audit_plan_unit (id BIGINT PRIMARY KEY, plan_id BIGINT NOT NULL)");
        jdbcTemplate.execute("CREATE TABLE audit_tasks (id BIGINT PRIMARY KEY, project_id BIGINT)");
        jdbcTemplate.execute("CREATE TABLE audit_task_stage_events (id BIGINT PRIMARY KEY, audit_task_id BIGINT NOT NULL)");

        ContentBlobStoreFactory blobStoreFactory = mock(ContentBlobStoreFactory.class);
        when(blobStoreFactory.active()).thenReturn(mock(ContentBlobStore.class));
        service = new ProjectDeletionCleanupService(
                mock(RagKnowledgeBaseService.class), mock(UploadStorageCleanupService.class),
                mock(AiChatSessionRepository.class), mock(AiAuditBatchJobRepository.class),
                mock(AuditReportRepository.class), mock(CPGParserEngine.class),
                mock(AiAuditRuntimeCacheService.class), mock(SecurityAgentFindingRepository.class),
                mock(SecurityAgentRunRepository.class), mock(SecurityAgentVerifyJobRepository.class),
                mock(SecurityAgentVerificationResultRepository.class), mock(CodeStoreSourceFileRepository.class),
                mock(CodeStoreMethodBlockRepository.class), mock(CodeStoreImportStateRepository.class), blobStoreFactory);
        ReflectionTestUtils.setField(service, "transactionManager", new DataSourceTransactionManager(dataSource));
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        @SuppressWarnings("unchecked")
        Set<String> knownTables = (Set<String>) ReflectionTestUtils.getField(service, "knownTables");
        knownTables.addAll(Arrays.asList(TABLES));
    }

    @Test
    void rowsHangingUnderTheProjectDataGoWithItAndOtherProjectsStay() {
        seed();
        // 扫描任务随项目行的事务删除，提交后清理开始时任务已经没了
        jdbcTemplate.update("DELETE FROM audit_tasks WHERE project_id = ?", PROJECT_ID);

        service.purgeProjectArtifacts(PROJECT_ID);

        assertEquals(0L, count("ai_chat_messages", "session_id = 1"), "项目的会话消息随会话删");
        assertEquals(1L, count("ai_chat_messages", "session_id = 2"), "别的项目的消息不动");
        assertEquals(0L, count("audit_chain_edge", "chain_entity_id IN (11, 12)"), "链路的边随链路删");
        assertEquals(0L, count("audit_chain", "project_id = ?", PROJECT_ID));
        assertEquals(0L, count("audit_chain_verdict", "chain_entity_id = 11"), "链路判定随链路删");
        assertEquals(0L, count("audit_plan_unit", "plan_id = 21"), "审计计划的单元随计划删");
        assertEquals(0L, count("audit_plan", "project_id = ?", PROJECT_ID));
        assertEquals(0L, count("audit_task_stage_events", "audit_task_id = 31"), "已删任务的阶段事件顺带清");
        assertEquals(1L, count("audit_task_stage_events", "audit_task_id = 32"), "别的项目的阶段事件不动");
        assertEquals(1L, count("audit_chain_edge", "chain_entity_id = 13"), "别的项目的边不动");
        assertEquals(1L, count("audit_plan_unit", "plan_id = 22"), "别的项目的计划单元不动");
        // 删项目时只顺带扫描任务的阶段事件；其余几张的存量孤儿（父行早已不在）留给已删项目数据重清
        assertEquals(1L, count("ai_chat_messages", "session_id = 999"));
        assertEquals(1L, count("audit_chain_edge", "chain_entity_id = 999"));
        assertEquals(1L, count("audit_plan_unit", "plan_id = 999"));
        assertEquals(0L, count("audit_task_stage_events", "audit_task_id = 999"));
    }

    @Test
    void orphanPurgeSweepsEveryRowWhoseParentIsGone() {
        seed();

        Map<String, Object> dryRun = service.purgeOrphanedProjectData(true);

        Map<String, Long> children = new LinkedHashMap<String, Long>();
        children.put("audit_task_stage_events", 1L);
        children.put("ai_chat_messages", 1L);
        children.put("audit_chain_edge", 1L);
        children.put("audit_chain_verdict", 1L);
        children.put("audit_plan_unit", 1L);
        assertEquals(children, dryRun.get("childRowsToDelete"));
        assertEquals(1L, count("ai_chat_messages", "session_id = 999"), "预演不删");

        Map<String, Object> purged = service.purgeOrphanedProjectData(false);

        assertEquals(children, purged.get("childRowsDeleted"));
        assertEquals(Collections.emptyList(), purged.get("failures"));
        String[][] parentColumns = {
                {"ai_chat_messages", "session_id"}, {"audit_chain_edge", "chain_entity_id"},
                {"audit_chain_verdict", "chain_entity_id"}, {"audit_plan_unit", "plan_id"},
                {"audit_task_stage_events", "audit_task_id"}};
        for (String[] child : parentColumns) {
            assertEquals(0L, count(child[0], child[1] + " = 999"), child[0] + " 的孤儿行清完");
        }
        // 这里没有按项目清，父行都在：两张表各只剩自己的那一行孤儿被删掉
        assertEquals(4L, count("ai_chat_messages", "id > 0"), "有父行的消息都在");
        assertEquals(4L, count("audit_chain_edge", "id > 0"));
        assertEquals(2L, count("audit_chain_verdict", "id > 0"));
        assertEquals(3L, count("audit_plan_unit", "id > 0"));
        assertEquals(3L, count("audit_task_stage_events", "id > 0"));
    }

    @Test
    void orphanDryRunAlsoCountsRowsHangingUnderOrphanedProjects() {
        seed();
        // 项目 7 已删，它下面的行成了孤儿；项目 8 还在
        jdbcTemplate.update("DELETE FROM projects WHERE id = ?", PROJECT_ID);
        // 这个内存库里项目表清单的查询对不上（MySQL 的 DATABASE()），按项目清的那一段要手动触发
        Map<String, Object> dryRun = service.purgeOrphanedProjectData(true);
        Map<String, Long> expected = new LinkedHashMap<String, Long>();
        expected.put("audit_task_stage_events", 3L);
        expected.put("ai_chat_messages", 4L);
        expected.put("audit_chain_edge", 4L);
        expected.put("audit_chain_verdict", 2L);
        expected.put("audit_plan_unit", 3L);
        assertEquals(expected, dryRun.get("childRowsToDelete"), "父行早已不在的 + 挂在已删项目 7 下的");
        java.util.List<String> failures = new java.util.ArrayList<String>();

        Map<String, Object> result = service.purgeOrphanedProjectData(false);

        // 父行早已不在的各 1 条被顺带清掉；挂在项目 7 下的还留着（没走到按项目清），报数如实只有前一部分
        Map<String, Long> swept = new LinkedHashMap<String, Long>();
        for (String table : new String[]{"audit_task_stage_events", "ai_chat_messages", "audit_chain_edge",
                "audit_chain_verdict", "audit_plan_unit"}) {
            swept.put(table, 1L);
        }
        assertEquals(swept, result.get("childRowsDeleted"));
        assertEquals(3L, count("ai_chat_messages", "session_id = 1"));
        assertEquals(3L, count("audit_chain_edge", "chain_entity_id IN (11, 12)"));

        // 按项目清：挂在项目 7 的会话 / 链路 / 计划下的行随父行一起走
        service.purgeProjectRows(PROJECT_ID, failures);

        assertEquals(Collections.emptyList(), failures);
        assertEquals(0L, count("ai_chat_messages", "session_id = 1"));
        assertEquals(0L, count("audit_chain_edge", "chain_entity_id IN (11, 12)"));
        assertEquals(0L, count("audit_chain_verdict", "chain_entity_id IN (11, 12)"));
        assertEquals(0L, count("audit_plan_unit", "plan_id = 21"));
        assertEquals(1L, count("ai_chat_messages", "session_id = 2"), "别的项目的不动");
    }

    /**
     * 项目 7：会话 1（三条消息）、链路 11 / 12（边 2 + 1 条，判定 1 条）、计划 21（两个单元）、任务 31（两条阶段事件）。
     * 项目 8 同样一套各一行。另各放一行父行早已不在的孤儿（id 9xx）。
     */
    private void seed() {
        jdbcTemplate.update("INSERT INTO ai_chat_sessions VALUES (1, ?), (2, ?)", PROJECT_ID, OTHER_PROJECT_ID);
        jdbcTemplate.update("INSERT INTO ai_chat_messages VALUES (101, 1), (102, 1), (103, 1), (201, 2), (901, 999)");
        jdbcTemplate.update("INSERT INTO audit_chain VALUES (11, ?), (12, ?), (13, ?)", PROJECT_ID, PROJECT_ID, OTHER_PROJECT_ID);
        jdbcTemplate.update("INSERT INTO audit_chain_edge VALUES (1101, 11), (1102, 11), (1201, 12), (1301, 13), (902, 999)");
        jdbcTemplate.update("INSERT INTO audit_chain_verdict VALUES (1101, 11), (1301, 13), (903, 999)");
        jdbcTemplate.update("INSERT INTO audit_plan VALUES (21, ?), (22, ?)", PROJECT_ID, OTHER_PROJECT_ID);
        jdbcTemplate.update("INSERT INTO audit_plan_unit VALUES (2101, 21), (2102, 21), (2201, 22), (904, 999)");
        jdbcTemplate.update("INSERT INTO audit_tasks VALUES (31, ?), (32, ?)", PROJECT_ID, OTHER_PROJECT_ID);
        jdbcTemplate.update("INSERT INTO audit_task_stage_events VALUES (3101, 31), (3102, 31), (3201, 32), (905, 999)");
    }

    private long count(String table, String where) {
        return jdbcTemplate.queryForObject("SELECT COUNT(*) FROM " + table + " WHERE " + where, Long.class);
    }

    private long count(String table, String where, Long arg) {
        return jdbcTemplate.queryForObject("SELECT COUNT(*) FROM " + table + " WHERE " + where, Long.class, arg);
    }
}
