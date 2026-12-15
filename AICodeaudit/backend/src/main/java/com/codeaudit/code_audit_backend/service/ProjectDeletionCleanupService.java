package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.report.AuditReportRepository;
import com.codeaudit.code_audit_backend.audit.report.RagKnowledgeBaseService;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentRunRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerificationResultRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerifyJobRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 删除项目时统一清理：上传落地文件、本地 RAG 索引、AI 对话历史及相关库表。
 *
 * <p>本类在项目行的事务提交之后执行（{@code ProjectServiceImpl#runPurgeAfterCommit} 注册的事务回调）。
 * 那时原事务已经结束、资源却还绑在线程上：并入其中的数据库操作不会提交——批量删除语句报
 * {@code TransactionRequiredException}，逐行删除静默无效。所以每个动数据库的步骤都各开一个新事务
 * （{@link #inNewTransaction}），互不影响，单步失败只留该步的孤儿。</p>
 *
 * <p>不随项目删除的表（事件明细 {@code ai_audit_logs} 是操作历史；{@code ci_tokens}、
 * {@code webhook_endpoints}、{@code gate_policies}、{@code project_skill_config}、
 * {@code authorization_policy_pack} 是配置；{@code usage_events} 是计量）不在本类处理。</p>
 *
 * <p>另有一批表没有 {@code project_id}，挂在项目的会话 / 链路 / 审计计划 / 扫描任务下面，与父表之间也没有外键。
 * 父行由本类删的，子行排在同一步、同一个事务里先删；父行在别处删的（扫描任务随项目行的事务删除），
 * 子行只能事后按「父行已不存在」顺带清。</p>
 */
@Service
public class ProjectDeletionCleanupService {

    private static final Logger log = LoggerFactory.getLogger(ProjectDeletionCleanupService.class);

    /**
     * 随项目删除的衍生数据表，此前没有纳入删除范围。表名来自代码常量，按 {@code project_id} 删行；
     * 这些表与 {@code projects} 之间没有外键，所以项目删掉后行会留下来。
     */
    static final String[] DERIVED_ROW_TABLES = {
            "finding_evidence",
            "audit_chain",
            "audit_edge_proposal",
            "audit_evidence_snapshot",
            "audit_plan",
            "audit_unit_assessment",
            "agent_conversation_log",
            "agent_execution_events",
            "analysis_runs",
            "vulnerability_audit_paths",
            "authz_control_coverage",
            "entry_inventory",
            "entry_patrol_results",
            "entry_patrol_jobs",
            "project_scan_context",
            "report_debrief_cache",
            "php_suppressed_findings",
            "php_graph_snapshots",
            "vuln_ai_conclusion_backup",
            // 以下四张正常删除时由各自的清理步骤处理，这里兜底；已删项目的数据重清也靠这里
            "rag_build_history",
            "rag_build_checkpoint",
            "rag_kb_create_config",
            "file_info",
    };

    /** {@code git_configs} 没有 project_id，经 {@code project_configs} 关联到项目，必须排在它前面。 */
    private static final String[][] LINKED_ROW_DELETES = {
            {"git_configs project_configs",
                    "DELETE g FROM git_configs g JOIN project_configs c ON c.git_config_id = g.id WHERE c.project_id = ?"},
            {"project_configs", "DELETE FROM project_configs WHERE project_id = ?"},
    };

    /**
     * 没有 project_id 的子表，以及它们各自挂在哪张父表下面。每条 = {用到的表, 子表, 子表上指向父表的列, 父表}。
     * 与父表之间没有外键，父行删掉后行会留下来：父行由本类删的，子行排在同一步、同一个事务里先删
     * （{@link #childRowDelete}）；父行在别处删的（扫描任务随项目行的事务删除），只能事后按「找不到父行」清。
     * 第一张是项目删除时就会顺带清的；其余几张的全表顺带只在已删项目数据重清时做
     * （audit_chain_edge 行数很多，不逐项目全表扫）。
     */
    static final String[][] CHILD_TABLES = {
            {"audit_task_stage_events audit_tasks", "audit_task_stage_events", "audit_task_id", "audit_tasks"},
            {"ai_chat_messages ai_chat_sessions", "ai_chat_messages", "session_id", "ai_chat_sessions"},
            {"audit_chain_edge audit_chain", "audit_chain_edge", "chain_entity_id", "audit_chain"},
            {"audit_chain_verdict audit_chain", "audit_chain_verdict", "chain_entity_id", "audit_chain"},
            {"audit_plan_unit audit_plan", "audit_plan_unit", "plan_id", "audit_plan"},
    };

    /** 项目删除时顺带清的子表数：只有扫描任务的阶段事件。 */
    private static final int CHILD_TABLES_SWEPT_ON_PROJECT_DELETE = 1;

    /** 「项目已不存在」的行的条件：用在带 project_id 的表上。 */
    private static final String ORPHAN_PROJECT_ROWS =
            "project_id IS NOT NULL AND project_id > 0 AND project_id NOT IN (SELECT id FROM projects)";

    /** 随项目删除、由仓储（而非上面的按表删行）处理的表。孤儿数据预演时据此区分「会删」与「保留」。 */
    private static final Set<String> REPOSITORY_ROW_TABLES = new LinkedHashSet<String>(Arrays.asList(
            "audit_report", "ai_chat_sessions", "ai_audit_batch_jobs",
            "security_agent_findings", "security_agent_runs",
            "security_agent_verify_jobs", "security_agent_verification_results",
            "source_file", "method_block", "code_store_import_state", "project_knowledge"));

    /**
     * 一条删行语句。{@code tables} 是用到的表（空格分隔，兼作日志标签）：本安装里缺任何一张就不执行这条语句。
     */
    private static final class RowDelete {
        private final String tables;
        private final String sql;

        private RowDelete(String tables, String sql) {
            this.tables = tables;
            this.sql = sql;
        }
    }

    /** 子行没有 project_id：经父表的 project_id 找到。语句里只有一个占位符：项目 ID。 */
    private static RowDelete childRowDelete(String[] child) {
        return new RowDelete(child[1], "DELETE FROM " + child[1] + " WHERE " + child[2]
                + " IN (SELECT id FROM " + child[3] + " WHERE project_id = ?)");
    }

    /** 「找不到父行」的条件：用在子表上。 */
    private static String parentGoneCondition(String[] child) {
        return "NOT EXISTS (SELECT 1 FROM " + child[3] + " p WHERE p.id = " + child[1] + "." + child[2] + ")";
    }

    private static String[] childTable(String table) {
        for (String[] child : CHILD_TABLES) {
            if (child[1].equals(table)) {
                return child;
            }
        }
        throw new IllegalArgumentException("不是子表：" + table);
    }

    /**
     * 每步是一组语句，在同一个新事务里执行；每条语句里只有一个占位符：项目 ID。
     * 没有外键的子行（{@link #CHILD_TABLES}）排在删父表之前：子行删不掉，父行也不删——
     * 否则留下的孤儿比留着父行更难发现。
     */
    private static final List<List<RowDelete>> DERIVED_ROW_STEPS = buildDerivedRowSteps();

    private static List<List<RowDelete>> buildDerivedRowSteps() {
        List<List<RowDelete>> steps = new ArrayList<List<RowDelete>>();
        for (String table : DERIVED_ROW_TABLES) {
            List<RowDelete> step = new ArrayList<RowDelete>();
            for (String[] child : CHILD_TABLES) {
                if (child[3].equals(table)) {
                    step.add(childRowDelete(child));
                }
            }
            step.add(new RowDelete(table, "DELETE FROM " + table + " WHERE project_id = ?"));
            steps.add(step);
        }
        for (String[] linked : LINKED_ROW_DELETES) {
            steps.add(Collections.singletonList(new RowDelete(linked[0], linked[1])));
        }
        return steps;
    }

    private final RagKnowledgeBaseService ragKnowledgeBaseService;
    private final UploadStorageCleanupService uploadStorageCleanupService;
    private final AiChatSessionRepository aiChatSessionRepository;
    private final AiAuditBatchJobRepository aiAuditBatchJobRepository;
    private final AuditReportRepository auditReportRepository;
    private final CPGParserEngine cpgParserEngine;
    private final AiAuditRuntimeCacheService aiAuditRuntimeCacheService;
    private final SecurityAgentFindingRepository securityAgentFindingRepository;
    private final SecurityAgentRunRepository securityAgentRunRepository;
    private final SecurityAgentVerifyJobRepository securityAgentVerifyJobRepository;
    private final SecurityAgentVerificationResultRepository securityAgentVerificationResultRepository;
    private final com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository codeStoreSourceFileRepository;
    private final com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository codeStoreMethodBlockRepository;
    private final com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository codeStoreImportStateRepository;
    private final com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStoreFactory codeStoreBlobStoreFactory;

    /** 项目知识（自动沉淀）行；可选装配（分离部署未装配时跳过）。 */
    @Autowired(required = false)
    private com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository projectKnowledgeRepository;

    /** 动数据库的清理步骤各开一个新事务用；未装配（单测直构）时步骤直接执行。 */
    @Autowired(required = false)
    private org.springframework.transaction.PlatformTransactionManager transactionManager;

    /** 补删 {@link #DERIVED_ROW_TABLES} 里的行，以及孤儿数据预演 / 重清；未装配时这两件事都跳过。 */
    @Autowired(required = false)
    private JdbcTemplate jdbcTemplate;

    /** 已确认存在的表，省得每次删除都查一遍元数据。 */
    private final Set<String> knownTables = ConcurrentHashMap.newKeySet();

    public ProjectDeletionCleanupService(RagKnowledgeBaseService ragKnowledgeBaseService,
                                         UploadStorageCleanupService uploadStorageCleanupService,
                                         AiChatSessionRepository aiChatSessionRepository,
                                         AiAuditBatchJobRepository aiAuditBatchJobRepository,
                                         AuditReportRepository auditReportRepository,
                                         CPGParserEngine cpgParserEngine,
                                         AiAuditRuntimeCacheService aiAuditRuntimeCacheService,
                                         SecurityAgentFindingRepository securityAgentFindingRepository,
                                         SecurityAgentRunRepository securityAgentRunRepository,
                                         SecurityAgentVerifyJobRepository securityAgentVerifyJobRepository,
                                         SecurityAgentVerificationResultRepository securityAgentVerificationResultRepository,
                                         com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository codeStoreSourceFileRepository,
                                         com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository codeStoreMethodBlockRepository,
                                         com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository codeStoreImportStateRepository,
                                         com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStoreFactory codeStoreBlobStoreFactory) {
        this.ragKnowledgeBaseService = ragKnowledgeBaseService;
        this.uploadStorageCleanupService = uploadStorageCleanupService;
        this.aiChatSessionRepository = aiChatSessionRepository;
        this.aiAuditBatchJobRepository = aiAuditBatchJobRepository;
        this.auditReportRepository = auditReportRepository;
        this.cpgParserEngine = cpgParserEngine;
        this.aiAuditRuntimeCacheService = aiAuditRuntimeCacheService;
        this.securityAgentFindingRepository = securityAgentFindingRepository;
        this.securityAgentRunRepository = securityAgentRunRepository;
        this.securityAgentVerifyJobRepository = securityAgentVerifyJobRepository;
        this.securityAgentVerificationResultRepository = securityAgentVerificationResultRepository;
        this.codeStoreSourceFileRepository = codeStoreSourceFileRepository;
        this.codeStoreMethodBlockRepository = codeStoreMethodBlockRepository;
        this.codeStoreImportStateRepository = codeStoreImportStateRepository;
        this.codeStoreBlobStoreFactory = codeStoreBlobStoreFactory;
    }

    /**
     * 在项目数据库行删除前调用（实际执行推迟到事务提交后）；各子步骤失败仅记日志，不阻断删项目。
     * 先清外部资源再清库里的行：上传文件、RAG 资源要靠库里还留着的登记找到落地的文件。
     */
    public void purgeProjectArtifacts(Long projectId) {
        if (projectId == null) {
            return;
        }
        step(null, projectId, "本地 RAG 资源", () -> inNewTransaction(
                () -> ragKnowledgeBaseService.purgeProjectKnowledgeResources(projectId)));
        step(null, projectId, "上传落地文件", () -> inNewTransaction(
                () -> uploadStorageCleanupService.purgeProjectStorage(projectId)));
        step(null, projectId, "Neo4j 图数据", () -> purgeNeo4jGraphData(projectId));
        purgeProjectRows(projectId, null);
        purgeOrphanedChildRows(null, false);
        step(null, projectId, "补码内容库 blob", () -> codeStoreBlobStoreFactory.active().deleteProject(projectId));
        aiAuditRuntimeCacheService.evictProject(projectId);
        log.info("[ProjectDeletion] completed artifact purge projectId={}", projectId);
    }

    /** 项目在库里的全部行（不含上传文件、图数据、blob、索引这些外部资源）。 */
    void purgeProjectRows(Long projectId, List<String> failures) {
        step(failures, projectId, "audit_report", () -> inNewTransaction(
                () -> auditReportRepository.deleteByProjectId(projectId)));
        step(failures, projectId, "ai_chat_sessions", () -> inNewTransaction(
                () -> purgeAiChatHistory(projectId)));
        step(failures, projectId, "ai_audit_batch_jobs", () -> inNewTransaction(
                () -> aiAuditBatchJobRepository.deleteByProjectId(projectId)));
        step(failures, projectId, "security_agent_verification_results", () -> inNewTransaction(
                () -> securityAgentVerificationResultRepository.deleteByProjectId(projectId)));
        step(failures, projectId, "security_agent_verify_jobs", () -> inNewTransaction(
                () -> securityAgentVerifyJobRepository.deleteByProjectId(projectId)));
        step(failures, projectId, "security_agent_findings", () -> inNewTransaction(
                () -> securityAgentFindingRepository.deleteByProjectId(projectId)));
        step(failures, projectId, "security_agent_runs", () -> inNewTransaction(
                () -> securityAgentRunRepository.deleteByProjectId(projectId)));
        step(failures, projectId, "补码内容库索引", () -> inNewTransaction(() -> purgeCodeStoreIndex(projectId)));
        step(failures, projectId, "project_knowledge", () -> purgeProjectKnowledge(projectId));
        purgeDerivedRows(projectId, failures);
    }

    /**
     * 清掉「项目已删除、数据还在」的孤儿行。项目删除的提交后清理在旧版本里不生效，历史上删掉的项目
     * 在各表留有数据；修复后用这里一次清完。只删库里的行，不动上传文件、图数据与 blob。
     *
     * @param dryRun true 只统计不删除
     * @return 孤儿项目 ID；{@code rowsToDelete} 是会删的表及行数，{@code rowsKept} 是不随项目删除的表及行数，
     *         {@code childRowsToDelete} 是会删的子行及行数（父行属于已删项目的，或父行已不存在的）；
     *         执行时另带 {@code deleted}、{@code childRowsDeleted}（实际删掉的行数）与 {@code failures}（没清掉的步骤）
     */
    public Map<String, Object> purgeOrphanedProjectData(boolean dryRun) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("dryRun", dryRun);
        if (jdbcTemplate == null) {
            result.put("available", false);
            return result;
        }
        result.put("available", true);
        Set<Long> orphanProjectIds = new TreeSet<Long>();
        Map<String, Long> rowsToDelete = new LinkedHashMap<String, Long>();
        Map<String, Long> rowsKept = new LinkedHashMap<String, Long>();
        for (String table : projectTables()) {
            long orphans = orphanCount(table);
            if (orphans == 0) {
                continue;
            }
            orphanProjectIds.addAll(orphanProjectIds(table));
            (isDeletedWithProject(table) ? rowsToDelete : rowsKept).put(table, orphans);
        }
        result.put("orphanProjectIds", new ArrayList<Long>(orphanProjectIds));
        result.put("rowsToDelete", rowsToDelete);
        Map<String, Long> childRowsToDelete = orphanChildRowCounts();
        result.put("rowsKept", rowsKept);
        result.put("childRowsToDelete", childRowsToDelete);
        if (dryRun) {
            return result;
        }
        List<String> failures = new ArrayList<String>();
        for (Long projectId : orphanProjectIds) {
            purgeProjectRows(projectId, failures);
        }
        // 按项目清完之后，再顺带父行已不存在的子行
        purgeOrphanedChildRows(failures, true);
        Map<String, Long> deleted = new LinkedHashMap<String, Long>();
        for (Map.Entry<String, Long> entry : rowsToDelete.entrySet()) {
            long removed = entry.getValue() - orphanCount(entry.getKey());
            if (removed > 0) {
                deleted.put(entry.getKey(), removed);
            }
        }
        result.put("deleted", deleted);
        Map<String, Long> childRowsDeleted = new LinkedHashMap<String, Long>();
        for (Map.Entry<String, Long> entry : childRowsToDelete.entrySet()) {
            long removed = entry.getValue() - orphanChildRowCount(childTable(entry.getKey()));
            if (removed > 0) {
                childRowsDeleted.put(entry.getKey(), removed);
            }
        }
        result.put("childRowsDeleted", childRowsDeleted);
        result.put("failures", failures);
        log.info("[ProjectDeletion] 已删项目的数据重清完成 projects={} deletedTables={} failures={}",
                orphanProjectIds.size(), deleted.size(), failures.size());
        return result;
    }

    /** 逐表删衍生数据行。表不存在（某些安装形态没启用对应能力）就跳过用到它的那条语句。 */
    private void purgeDerivedRows(Long projectId, List<String> failures) {
        if (jdbcTemplate == null) {
            return;
        }
        for (final List<RowDelete> rowStep : DERIVED_ROW_STEPS) {
            List<RowDelete> applicable = new ArrayList<RowDelete>();
            for (RowDelete delete : rowStep) {
                if (tablesPresent(delete.tables)) {
                    applicable.add(delete);
                }
            }
            if (applicable.isEmpty()) {
                continue;
            }
            // 最后一条是删本表的语句，拿它的表名当这一步的标签
            step(failures, projectId, rowStep.get(rowStep.size() - 1).tables, () -> inNewTransaction(() -> {
                for (RowDelete delete : applicable) {
                    deleteRow(delete, projectId);
                }
            }));
        }
    }

    private void deleteRow(RowDelete delete, Long projectId) {
        int deleted = jdbcTemplate.update(delete.sql, projectId);
        if (deleted > 0) {
            log.info("[ProjectDeletion] deleted {} rows projectId={} count={}", delete.tables, projectId, deleted);
        }
    }

    /**
     * 顺带清找不到父行的子行。项目删除时只清扫描任务的阶段事件（{@link #CHILD_TABLES_SWEPT_ON_PROJECT_DELETE}）；
     * 已删项目数据重清时全部清，兜住存量和失败的步骤。
     */
    private void purgeOrphanedChildRows(List<String> failures, boolean everyTable) {
        if (jdbcTemplate == null) {
            return;
        }
        int limit = everyTable ? CHILD_TABLES.length : CHILD_TABLES_SWEPT_ON_PROJECT_DELETE;
        for (int i = 0; i < limit; i++) {
            final String[] child = CHILD_TABLES[i];
            if (!tablesPresent(child[0])) {
                continue;
            }
            step(failures, null, child[1], () -> inNewTransaction(() -> {
                int deleted = jdbcTemplate.update("DELETE FROM " + child[1] + " WHERE " + parentGoneCondition(child));
                if (deleted > 0) {
                    log.info("[ProjectDeletion] swept orphan rows table={} count={}", child[1], deleted);
                }
            }));
        }
    }

    private Map<String, Long> orphanChildRowCounts() {
        Map<String, Long> counts = new LinkedHashMap<String, Long>();
        for (String[] child : CHILD_TABLES) {
            long orphans = orphanChildRowCount(child);
            if (orphans > 0) {
                counts.put(child[1], orphans);
            }
        }
        return counts;
    }

    /** 会被清掉的子行：父行属于已删项目的（随父行删）+ 父行已不存在的（顺带清）。用到的表缺一张就是 0。 */
    private long orphanChildRowCount(String[] child) {
        if (!tablesPresent(child[0])) {
            return 0L;
        }
        return count("SELECT COUNT(*) FROM " + child[1] + " WHERE " + parentGoneCondition(child))
                + count("SELECT COUNT(*) FROM " + child[1] + " c JOIN " + child[3] + " p ON p.id = c." + child[2]
                        + " WHERE p." + ORPHAN_PROJECT_ROWS);
    }

    /**
     * 动数据库的清理步骤都经这里执行：各开一个新事务，互不影响。未装配事务管理器（单测直构）时直接执行。
     */
    private void inNewTransaction(final Runnable action) {
        if (transactionManager == null) {
            action.run();
            return;
        }
        org.springframework.transaction.support.TransactionTemplate template =
                new org.springframework.transaction.support.TransactionTemplate(transactionManager);
        template.setPropagationBehavior(org.springframework.transaction.TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        template.execute(new org.springframework.transaction.support.TransactionCallback<Void>() {
            @Override
            public Void doInTransaction(org.springframework.transaction.TransactionStatus status) {
                action.run();
                return null;
            }
        });
    }

    /** 单步容错：失败只记日志（给了 failures 就同时记进去），后面的步骤照常执行。 */
    private void step(List<String> failures, Long projectId, String what, Runnable action) {
        try {
            action.run();
        } catch (Exception e) {
            log.warn("[ProjectDeletion] 清理{}失败 projectId={}：{}", what, projectId, e.getMessage());
            if (failures != null) {
                failures.add(projectId != null ? what + "#" + projectId + "：" + e.getMessage()
                        : what + "：" + e.getMessage());
            }
        }
    }

    // ── 孤儿数据的查数 ─────────────────────────────────────────────

    /** 带-project_id 列的全部表（按名排序）。表名取自数据库元数据，只接受小写字母、数字、下划线。 */
    private List<String> projectTables() {
        List<String> tables = jdbcTemplate.queryForList(
                "SELECT table_name FROM information_schema.columns"
                        + " WHERE table_schema = DATABASE() AND column_name = 'project_id' ORDER BY table_name",
                String.class);
        List<String> safe = new ArrayList<String>();
        for (String table : tables) {
            if (table != null && table.matches("[a-z0-9_]+")) {
                safe.add(table);
            }
        }
        return safe;
    }

    /** 某张表里属于「已不存在的项目」的行数。 */
    private long orphanCount(String table) {
        return count("SELECT COUNT(*) FROM " + table + " WHERE " + ORPHAN_PROJECT_ROWS);
    }

    private List<Long> orphanProjectIds(String table) {
        return jdbcTemplate.queryForList("SELECT DISTINCT project_id FROM " + table + " WHERE " + ORPHAN_PROJECT_ROWS,
                Long.class);
    }

    private long count(String sql) {
        Long count = jdbcTemplate.queryForObject(sql, Long.class);
        return count != null ? count : 0L;
    }

    private static boolean isDeletedWithProject(String table) {
        return Arrays.asList(DERIVED_ROW_TABLES).contains(table)
                || table.equals("project_configs") || table.equals("git_configs")
                || REPOSITORY_ROW_TABLES.contains(table);
    }

    // ── 各清理步骤 ────────────────────────────────────────────────

    private boolean tablesPresent(String tables) {
        for (String table : tables.split(" ")) {
            if (!knownTables.contains(table)) {
                Integer found = jdbcTemplate.queryForObject(
                        "SELECT COUNT(*) FROM information_schema.tables"
                                + " WHERE table_schema = DATABASE() AND table_name = ?", Integer.class, table);
                if (found == null || found == 0) {
                    return false;
                }
                knownTables.add(table);
            }
        }
        return true;
    }

    /** 补码内容库索引三表（blob 正文另成一步）。 */
    private void purgeCodeStoreIndex(Long projectId) {
        codeStoreSourceFileRepository.deleteByProjectId(projectId);
        codeStoreMethodBlockRepository.deleteByProjectId(projectId);
        // deleteById 对不存在的行抛 EmptyResultDataAccessException 且会把事务标记 rollback-only
        //（catch 住也回滚）——先探存在性再删
        if (codeStoreImportStateRepository.existsById(projectId)) {
            codeStoreImportStateRepository.deleteById(projectId);
        }
    }

    /** 项目知识（自动沉淀）：知识行随项目删除，不留孤儿数据。 */
    private void purgeProjectKnowledge(Long projectId) {
        if (projectKnowledgeRepository == null) {
            return;
        }
        int deleted = projectKnowledgeRepository.deleteByProjectId(projectId);
        if (deleted > 0) {
            log.info("[ProjectDeletion] deleted project knowledge projectId={} count={}", projectId, deleted);
        }
    }

    private void purgeNeo4jGraphData(Long projectId) {
        cpgParserEngine.clearCPG(projectId);
    }

    private void purgeAiChatHistory(Long projectId) {
        List<AiChatSession> sessions = aiChatSessionRepository.findByProjectId(projectId);
        List<String> sessionKeys = new ArrayList<String>();
        for (AiChatSession session : sessions) {
            if (session.getId() != null) {
                sessionKeys.add(String.valueOf(session.getId()));
            }
        }
        aiAuditRuntimeCacheService.evictSessionQueues(sessionKeys);
        String[] messages = childTable("ai_chat_messages");
        if (jdbcTemplate != null && tablesPresent(messages[0])) {
            deleteRow(childRowDelete(messages), projectId);
        }
        aiChatSessionRepository.deleteByProjectId(projectId);
        log.info("[ProjectDeletion] deleted ai chat sessions projectId={} count={}", projectId, sessions.size());
    }
}
