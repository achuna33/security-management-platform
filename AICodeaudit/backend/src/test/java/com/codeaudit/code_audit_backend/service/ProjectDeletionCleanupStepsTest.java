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
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentRunRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerificationResultRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerifyJobRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.mockito.stubbing.Answer;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionStatus;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 项目删除清理的步骤编排：每个动数据库的步骤各开一个新事务、单步失败不牵连其他步骤、
 * 此前漏掉的衍生数据表按表删行、没有 project_id 的子行随父行一起删，以及已删项目孤儿数据的预演与重清。
 */
// 桩多且同一方法按不同参数各有返回值，逐个放宽严格度只会淹没用例本身，整类按宽松处理
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ProjectDeletionCleanupStepsTest {

    private static final Long PROJECT_ID = 7L;

    @Mock
    private PlatformTransactionManager transactionManager;
    @Mock
    private TransactionStatus transactionStatus;
    @Mock
    private UploadStorageCleanupService uploadStorageCleanupService;
    @Mock
    private AuditReportRepository auditReportRepository;
    @Mock
    private AiAuditBatchJobRepository aiAuditBatchJobRepository;
    @Mock
    private AiChatSessionRepository aiChatSessionRepository;
    @Mock
    private ProjectKnowledgeRepository projectKnowledgeRepository;
    @Mock
    private JdbcTemplate jdbcTemplate;

    private ProjectDeletionCleanupService service;

    @BeforeEach
    void setUp() {
        ContentBlobStoreFactory blobStoreFactory = mock(ContentBlobStoreFactory.class);
        when(blobStoreFactory.active()).thenReturn(mock(ContentBlobStore.class));
        service = new ProjectDeletionCleanupService(
                mock(RagKnowledgeBaseService.class), uploadStorageCleanupService,
                aiChatSessionRepository, aiAuditBatchJobRepository, auditReportRepository,
                mock(CPGParserEngine.class), mock(AiAuditRuntimeCacheService.class),
                mock(SecurityAgentFindingRepository.class), mock(SecurityAgentRunRepository.class),
                mock(SecurityAgentVerifyJobRepository.class), mock(SecurityAgentVerificationResultRepository.class),
                mock(CodeStoreSourceFileRepository.class), mock(CodeStoreMethodBlockRepository.class),
                mock(CodeStoreImportStateRepository.class), blobStoreFactory);
        ReflectionTestUtils.setField(service, "transactionManager", transactionManager);
        ReflectionTestUtils.setField(service, "projectKnowledgeRepository", projectKnowledgeRepository);
        when(transactionManager.getTransaction(any())).thenReturn(transactionStatus);
    }

    @Test
    void everyDatabaseStepRunsInItsOwnNewTransaction() {
        service.purgeProjectArtifacts(PROJECT_ID);

        ArgumentCaptor<TransactionDefinition> definitions = ArgumentCaptor.forClass(TransactionDefinition.class);
        verify(transactionManager, atLeast(10)).getTransaction(definitions.capture());
        // RAG 资源、上传落地文件、审计报告、对话历史、批次任务、Security Agent 四表、补码内容库索引
        assertEquals(10, definitions.getAllValues().size());
        for (TransactionDefinition definition : definitions.getAllValues()) {
            assertEquals(TransactionDefinition.PROPAGATION_REQUIRES_NEW, definition.getPropagationBehavior());
        }
        verify(transactionManager, times(10)).commit(transactionStatus);
        verify(transactionManager, never()).rollback(any());
    }

    @Test
    void aFailingStepRollsBackAloneAndTheLaterStepsStillRun() {
        doThrow(new IllegalStateException("db down")).when(uploadStorageCleanupService)
                .purgeProjectStorage(PROJECT_ID);

        service.purgeProjectArtifacts(PROJECT_ID);

        verify(transactionManager).rollback(transactionStatus);
        verify(auditReportRepository).deleteByProjectId(PROJECT_ID);
        verify(aiAuditBatchJobRepository).deleteByProjectId(PROJECT_ID);
        verify(projectKnowledgeRepository).deleteByProjectId(PROJECT_ID);
    }

    @Test
    void derivedTablesAreClearedPerTable() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        allTablesExist();

        service.purgeProjectArtifacts(PROJECT_ID);

        verify(jdbcTemplate).update("DELETE FROM finding_evidence WHERE project_id = ?", PROJECT_ID);
        verify(jdbcTemplate).update("DELETE FROM agent_conversation_log WHERE project_id = ?", PROJECT_ID);
        // git_configs 没有 project_id：先经 project_configs 关联删掉，再删 project_configs
        verify(jdbcTemplate).update("DELETE g FROM git_configs g JOIN project_configs c ON c.git_config_id = g.id"
                + " WHERE c.project_id = ?", PROJECT_ID);
        verify(jdbcTemplate).update("DELETE FROM project_configs WHERE project_id = ?", PROJECT_ID);
        // 每张表各一次提交：仓储步骤 10 次 + 按表删行 25 次（23 张衍生表 + git_configs / project_configs 两条）
        // + 扫描任务阶段事件的顺带清理 1 次
        verify(transactionManager, times(10 + 25 + 1)).commit(transactionStatus);
    }

    @Test
    void rowsWithoutProjectIdGoWithTheirParentRows() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        allTablesExist();

        service.purgeProjectArtifacts(PROJECT_ID);

        // 子行没有 project_id：经父表的 project_id 找到
        verify(jdbcTemplate).update("DELETE FROM audit_chain_edge WHERE chain_entity_id IN"
                + " (SELECT id FROM audit_chain WHERE project_id = ?)", PROJECT_ID);
        verify(jdbcTemplate).update("DELETE FROM audit_chain_verdict WHERE chain_entity_id IN"
                + " (SELECT id FROM audit_chain WHERE project_id = ?)", PROJECT_ID);
        verify(jdbcTemplate).update("DELETE FROM audit_plan_unit WHERE plan_id IN"
                + " (SELECT id FROM audit_plan WHERE project_id = ?)", PROJECT_ID);
        verify(jdbcTemplate).update("DELETE FROM ai_chat_messages WHERE session_id IN"
                + " (SELECT id FROM ai_chat_sessions WHERE project_id = ?)", PROJECT_ID);
    }

    @Test
    void childRowsAndTheirParentAreDeletedInOneTransaction() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        allTablesExist();

        service.purgeProjectArtifacts(PROJECT_ID);

        InOrder order = inOrder(transactionManager, jdbcTemplate, aiChatSessionRepository);
        order.verify(jdbcTemplate).update("DELETE FROM ai_chat_messages WHERE session_id IN"
                + " (SELECT id FROM ai_chat_sessions WHERE project_id = ?)", PROJECT_ID);
        order.verify(aiChatSessionRepository).deleteByProjectId(PROJECT_ID);
        order.verify(transactionManager).commit(transactionStatus);
        order.verify(jdbcTemplate).update("DELETE FROM audit_chain_edge WHERE chain_entity_id IN"
                + " (SELECT id FROM audit_chain WHERE project_id = ?)", PROJECT_ID);
        order.verify(jdbcTemplate).update("DELETE FROM audit_chain_verdict WHERE chain_entity_id IN"
                + " (SELECT id FROM audit_chain WHERE project_id = ?)", PROJECT_ID);
        order.verify(jdbcTemplate).update("DELETE FROM audit_chain WHERE project_id = ?", PROJECT_ID);
        order.verify(transactionManager).commit(transactionStatus);
    }

    @Test
    void aChildRowDeleteThatFailsKeepsItsParentRowsToo() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        allTablesExist();
        when(jdbcTemplate.update(eq("DELETE FROM audit_chain_edge WHERE chain_entity_id IN"
                + " (SELECT id FROM audit_chain WHERE project_id = ?)"), eq(PROJECT_ID)))
                .thenThrow(new DataIntegrityViolationException("lock wait timeout"));
        when(jdbcTemplate.update(eq("DELETE FROM ai_chat_messages WHERE session_id IN"
                + " (SELECT id FROM ai_chat_sessions WHERE project_id = ?)"), eq(PROJECT_ID)))
                .thenThrow(new DataIntegrityViolationException("lock wait timeout"));

        service.purgeProjectArtifacts(PROJECT_ID);

        // 父行不单独删：否则子行删不掉、父行没了，留下更大的孤儿
        verify(transactionManager, times(2)).rollback(transactionStatus);
        verify(jdbcTemplate, never()).update("DELETE FROM audit_chain WHERE project_id = ?", PROJECT_ID);
        verify(aiChatSessionRepository, never()).deleteByProjectId(anyLong());
        // 其余步骤照常
        verify(jdbcTemplate).update("DELETE FROM audit_plan WHERE project_id = ?", PROJECT_ID);
    }

    @Test
    void aMissingChildTableOnlySkipsThatOneStatement() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        allTablesExist();
        when(jdbcTemplate.queryForObject(contains("information_schema.tables"), eq(Integer.class),
                eq("audit_chain_verdict"))).thenReturn(0);

        service.purgeProjectArtifacts(PROJECT_ID);

        verify(jdbcTemplate, never()).update(eq("DELETE FROM audit_chain_verdict WHERE chain_entity_id IN"
                + " (SELECT id FROM audit_chain WHERE project_id = ?)"), anyLong());
        verify(jdbcTemplate).update("DELETE FROM audit_chain_edge WHERE chain_entity_id IN"
                + " (SELECT id FROM audit_chain WHERE project_id = ?)", PROJECT_ID);
        verify(jdbcTemplate).update("DELETE FROM audit_chain WHERE project_id = ?", PROJECT_ID);
    }

    @Test
    void stageEventsOfTasksThatAreAlreadyGoneAreSweptWhenAProjectIsDeleted() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        allTablesExist();

        service.purgeProjectArtifacts(PROJECT_ID);

        // 扫描任务随项目行的事务删除，轮到这里时任务已经没了：它的阶段事件只能按「父任务已不存在」清
        verify(jdbcTemplate).update("DELETE FROM audit_task_stage_events WHERE NOT EXISTS"
                + " (SELECT 1 FROM audit_tasks p WHERE p.id = audit_task_stage_events.audit_task_id)");
        // 其余子行已随各自的父行同一步删除，不在每次删项目时全表顺带
        verify(jdbcTemplate, never()).update(contains("DELETE FROM ai_chat_messages WHERE NOT EXISTS"));
        verify(jdbcTemplate, never()).update(contains("DELETE FROM audit_chain_edge WHERE NOT EXISTS"));
    }

    @Test
    void aTableMissingInThisInstallationIsSkipped() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        allTablesExist();
        when(jdbcTemplate.queryForObject(contains("information_schema.tables"), eq(Integer.class),
                eq("php_graph_snapshots"))).thenReturn(0);

        service.purgeProjectArtifacts(PROJECT_ID);

        verify(jdbcTemplate, never()).update(eq("DELETE FROM php_graph_snapshots WHERE project_id = ?"), anyLong());
        verify(jdbcTemplate).update("DELETE FROM vuln_ai_conclusion_backup WHERE project_id = ?", PROJECT_ID);
    }

    @Test
    void aFailingTableRollsBackAloneAndTheLaterTablesStillRun() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        allTablesExist();
        when(jdbcTemplate.update(eq("DELETE FROM audit_chain WHERE project_id = ?"), eq(PROJECT_ID)))
                .thenThrow(new DataIntegrityViolationException("lock wait timeout"));

        service.purgeProjectArtifacts(PROJECT_ID);

        verify(transactionManager).rollback(transactionStatus);
        verify(jdbcTemplate).update("DELETE FROM audit_plan WHERE project_id = ?", PROJECT_ID);
    }

    @Test
    void orphanDryRunOnlyReports() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        orphans();

        Map<String, Object> result = service.purgeOrphanedProjectData(true);

        assertEquals(true, result.get("dryRun"));
        assertEquals(Arrays.asList(241L, 242L), result.get("orphanProjectIds"));
        Map<String, Long> toDelete = new LinkedHashMap<String, Long>();
        toDelete.put("finding_evidence", 12L);
        toDelete.put("project_knowledge", 1L);
        assertEquals(toDelete, result.get("rowsToDelete"));
        // 事件明细不随项目删除：报数，但不删
        assertEquals(Collections.singletonMap("ai_audit_logs", 30L), result.get("rowsKept"));
        assertEquals(Collections.emptyMap(), result.get("childRowsToDelete"));
        verify(jdbcTemplate, never()).update(anyString(), anyLong());
        verify(jdbcTemplate, never()).update(anyString());
        verify(projectKnowledgeRepository, never()).deleteByProjectId(anyLong());
    }

    @Test
    void orphanDryRunCountsEveryChildRowThatWillGo() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        orphans();
        allTablesExist();
        when(jdbcTemplate.queryForObject(contains("FROM audit_task_stage_events WHERE NOT EXISTS"), eq(Long.class)))
                .thenReturn(35L);
        when(jdbcTemplate.queryForObject(contains("FROM ai_chat_messages WHERE NOT EXISTS"), eq(Long.class)))
                .thenReturn(400L);
        when(jdbcTemplate.queryForObject(contains("ai_chat_messages c JOIN ai_chat_sessions p"), eq(Long.class)))
                .thenReturn(70L);

        Map<String, Object> result = service.purgeOrphanedProjectData(true);

        Map<String, Long> children = new LinkedHashMap<String, Long>();
        children.put("audit_task_stage_events", 35L);
        // 父行已不存在的 400 条 + 父行属于已删项目、会随父行一起删的 70 条：预演报的是会删的全部
        children.put("ai_chat_messages", 470L);
        assertEquals(children, result.get("childRowsToDelete"));
        verify(jdbcTemplate, never()).update(anyString());
    }

    @Test
    void orphanPurgeAlsoSweepsChildRowsWhoseParentIsGone() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        orphans();
        AtomicLong stageEvents = new AtomicLong(35L);
        when(jdbcTemplate.queryForObject(contains("FROM audit_task_stage_events WHERE NOT EXISTS"), eq(Long.class)))
                .thenAnswer((Answer<Long>) invocation -> stageEvents.get());
        when(jdbcTemplate.update("DELETE FROM audit_task_stage_events WHERE NOT EXISTS"
                + " (SELECT 1 FROM audit_tasks p WHERE p.id = audit_task_stage_events.audit_task_id)"))
                .thenAnswer((Answer<Integer>) invocation -> {
                    stageEvents.set(0L);
                    return 35;
                });
        allTablesExist();

        Map<String, Object> result = service.purgeOrphanedProjectData(false);

        // 先按项目清（子行随父行），再顺带父行已不存在的子行
        InOrder order = inOrder(jdbcTemplate);
        order.verify(jdbcTemplate).update("DELETE FROM finding_evidence WHERE project_id = ?", 242L);
        order.verify(jdbcTemplate).update("DELETE FROM audit_task_stage_events WHERE NOT EXISTS"
                + " (SELECT 1 FROM audit_tasks p WHERE p.id = audit_task_stage_events.audit_task_id)");
        order.verify(jdbcTemplate).update("DELETE FROM ai_chat_messages WHERE NOT EXISTS"
                + " (SELECT 1 FROM ai_chat_sessions p WHERE p.id = ai_chat_messages.session_id)");
        order.verify(jdbcTemplate).update("DELETE FROM audit_chain_edge WHERE NOT EXISTS"
                + " (SELECT 1 FROM audit_chain p WHERE p.id = audit_chain_edge.chain_entity_id)");
        order.verify(jdbcTemplate).update("DELETE FROM audit_chain_verdict WHERE NOT EXISTS"
                + " (SELECT 1 FROM audit_chain p WHERE p.id = audit_chain_verdict.chain_entity_id)");
        order.verify(jdbcTemplate).update("DELETE FROM audit_plan_unit WHERE NOT EXISTS"
                + " (SELECT 1 FROM audit_plan p WHERE p.id = audit_plan_unit.plan_id)");
        assertEquals(Collections.singletonMap("audit_task_stage_events", 35L), result.get("childRowsDeleted"));
        assertEquals(Collections.emptyList(), result.get("failures"));
    }

    @Test
    void aSweepThatFailsDuringTheOrphanPurgeIsReportedNotThrown() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        orphans();
        allTablesExist();
        when(jdbcTemplate.update("DELETE FROM audit_chain_edge WHERE NOT EXISTS"
                + " (SELECT 1 FROM audit_chain p WHERE p.id = audit_chain_edge.chain_entity_id)"))
                .thenThrow(new IllegalStateException("lock wait timeout"));

        Map<String, Object> result = service.purgeOrphanedProjectData(false);

        @SuppressWarnings("unchecked")
        java.util.List<String> failures = (java.util.List<String>) result.get("failures");
        assertEquals(Collections.singletonList("audit_chain_edge：lock wait timeout"), failures);
        verify(jdbcTemplate).update("DELETE FROM audit_chain_verdict WHERE NOT EXISTS"
                + " (SELECT 1 FROM audit_chain p WHERE p.id = audit_chain_verdict.chain_entity_id)");
    }

    @Test
    void orphanPurgeDeletesRowsOfEveryOrphanedProjectAndReportsWhatWentAway() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        orphans();
        AtomicLong evidenceRows = new AtomicLong(12L);
        AtomicLong knowledgeRows = new AtomicLong(1L);
        when(jdbcTemplate.queryForObject(contains("FROM finding_evidence"), eq(Long.class)))
                .thenAnswer((Answer<Long>) invocation -> evidenceRows.get());
        when(jdbcTemplate.update(eq("DELETE FROM finding_evidence WHERE project_id = ?"), anyLong()))
                .thenAnswer((Answer<Integer>) invocation -> {
                    evidenceRows.addAndGet(-6L);
                    return 6;
                });
        when(jdbcTemplate.queryForObject(contains("FROM project_knowledge"), eq(Long.class)))
                .thenAnswer((Answer<Long>) invocation -> knowledgeRows.get());
        when(projectKnowledgeRepository.deleteByProjectId(242L)).thenAnswer((Answer<Integer>) invocation -> {
            knowledgeRows.set(0L);
            return 1;
        });
        allTablesExist();

        Map<String, Object> result = service.purgeOrphanedProjectData(false);

        assertEquals(false, result.get("dryRun"));
        verify(jdbcTemplate).update("DELETE FROM finding_evidence WHERE project_id = ?", 241L);
        verify(jdbcTemplate).update("DELETE FROM finding_evidence WHERE project_id = ?", 242L);
        verify(projectKnowledgeRepository).deleteByProjectId(242L);
        Map<String, Long> deleted = new LinkedHashMap<String, Long>();
        deleted.put("finding_evidence", 12L);
        deleted.put("project_knowledge", 1L);
        assertEquals(deleted, result.get("deleted"));
        assertEquals(Collections.emptyList(), result.get("failures"));
        verify(jdbcTemplate, never()).update(contains("ai_audit_logs"), anyLong());
    }

    @Test
    void aStepThatFailsDuringTheOrphanPurgeIsReportedNotThrown() {
        ReflectionTestUtils.setField(service, "jdbcTemplate", jdbcTemplate);
        orphans();
        allTablesExist();
        doThrow(new IllegalStateException("db down")).when(auditReportRepository).deleteByProjectId(241L);

        Map<String, Object> result = service.purgeOrphanedProjectData(false);

        @SuppressWarnings("unchecked")
        java.util.List<String> failures = (java.util.List<String>) result.get("failures");
        assertEquals(1, failures.size());
        assertTrue(failures.get(0).startsWith("audit_report#241"), failures.get(0));
        verify(jdbcTemplate).update("DELETE FROM finding_evidence WHERE project_id = ?", 241L);
    }

    /** 库里带 project_id 的四张表：两张随项目删除，两张保留（其中一张没有孤儿行）。 */
    private void orphans() {
        when(jdbcTemplate.queryForList(contains("information_schema.columns"), eq(String.class)))
                .thenReturn(Arrays.asList("ai_audit_logs", "finding_evidence", "project_knowledge",
                        "webhook_endpoints"));
        when(jdbcTemplate.queryForObject(contains("FROM ai_audit_logs"), eq(Long.class)))
                .thenReturn(30L);
        when(jdbcTemplate.queryForList(contains("FROM ai_audit_logs"), eq(Long.class)))
                .thenReturn(Collections.singletonList(241L));
        when(jdbcTemplate.queryForObject(contains("FROM finding_evidence"), eq(Long.class)))
                .thenReturn(12L);
        when(jdbcTemplate.queryForList(contains("FROM finding_evidence"), eq(Long.class)))
                .thenReturn(Arrays.asList(241L, 242L));
        when(jdbcTemplate.queryForObject(contains("FROM project_knowledge"), eq(Long.class)))
                .thenReturn(1L);
        when(jdbcTemplate.queryForList(contains("FROM project_knowledge"), eq(Long.class)))
                .thenReturn(Collections.singletonList(242L));
        when(jdbcTemplate.queryForObject(contains("FROM webhook_endpoints"), eq(Long.class)))
                .thenReturn(0L);
    }

    private void allTablesExist() {
        when(jdbcTemplate.queryForObject(contains("information_schema.tables"), eq(Integer.class),
                anyString())).thenReturn(1);
    }
}
