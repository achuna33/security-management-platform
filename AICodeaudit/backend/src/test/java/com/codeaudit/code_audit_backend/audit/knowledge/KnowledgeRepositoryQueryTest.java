package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob.JobStatus;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityAuditPathRepository;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;

import javax.persistence.EntityManager;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 项目知识蒸馏与失效用到的 4 条新查询在 H2 上跑通——JPQL / 派生查询写错要等到应用启动时才暴露，
 * 单测里的 mock 不会校验；同时锁定取数口径（方案 §4.1 轨道 A 取数、轨道 B 定向加载、§4.3 回扫、§4.4 删除清理）。
 */
class KnowledgeRepositoryQueryTest {

    private static final List<JobStatus> FINISHED = Arrays.asList(JobStatus.success, JobStatus.partial);

    private static SessionFactory factory;

    private EntityManager em;
    private EntryPatrolResultRepository patrolResults;
    private VulnerabilityAuditPathRepository paths;
    private ProjectKnowledgeRepository knowledge;

    @BeforeAll
    static void database() {
        factory = new Configuration()
                .addAnnotatedClass(EntryPatrolJob.class)
                .addAnnotatedClass(EntryPatrolResult.class)
                .addAnnotatedClass(ProjectKnowledge.class)
                // 路径仓储里既有的查询会联到漏洞与项目：建代理时一并校验，需要这些实体在场
                .addAnnotatedClass(Project.class)
                .addAnnotatedClass(AuditTask.class)
                .addAnnotatedClass(Vulnerability.class)
                .addAnnotatedClass(VulnerabilityAuditPath.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url",
                        "jdbc:h2:mem:knowledge_queries;MODE=MySQL;DB_CLOSE_DELAY=-1")
                .setProperty("hibernate.dialect", "org.hibernate.dialect.H2Dialect")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop").buildSessionFactory();
    }

    @AfterAll
    static void closeDatabase() {
        if (factory != null) {
            factory.close();
        }
    }

    @BeforeEach
    void setUp() {
        em = factory.createEntityManager();
        em.getTransaction().begin();
        for (String entity : new String[]{
                "VulnerabilityAuditPath", "Vulnerability", "AuditTask", "ProjectKnowledge",
                "EntryPatrolResult", "EntryPatrolJob", "Project"}) {
            em.createQuery("delete from " + entity).executeUpdate();
        }
        em.getTransaction().commit();
        JpaRepositoryFactory repositories = new JpaRepositoryFactory(em);
        patrolResults = repositories.getRepository(EntryPatrolResultRepository.class);
        paths = repositories.getRepository(VulnerabilityAuditPathRepository.class);
        knowledge = repositories.getRepository(ProjectKnowledgeRepository.class);
    }

    @AfterEach
    void closeEntityManager() {
        if (em.getTransaction().isActive()) {
            em.getTransaction().rollback();
        }
        em.close();
    }

    @Test
    void patrolCorpusTakesTheLatestSuccessOrPartialJobAndTheNewestRowPerEntry() {
        Long failedOld = job(1L, JobStatus.failed);
        Long success = job(1L, JobStatus.success);
        Long partial = job(1L, JobStatus.partial);
        Long failedNew = job(1L, JobStatus.failed);
        Long otherProject = job(2L, JobStatus.success);
        EntryPatrolResult failedOldA = row(failedOld, 1L, "A");
        EntryPatrolResult successA = row(success, 1L, "A");
        EntryPatrolResult successB = row(success, 1L, "B");
        EntryPatrolResult firstPassA = row(partial, 1L, "A");
        EntryPatrolResult b = row(partial, 1L, "B");
        EntryPatrolResult deepAuditA = row(partial, 1L, "A");
        EntryPatrolResult failedNewA = row(failedNew, 1L, "A");
        EntryPatrolResult c = row(otherProject, 2L, "C");
        save(failedOldA, successA, successB, firstPassA, b, deepAuditA, failedNewA, c);

        List<EntryPatrolResult> rows = patrolResults.findLatestSuccessJobResultsByProject(1L, FINISHED);
        // 最新一次 success / partial 是那个 partial 批次；比它更新的 failed 批次不是终态结论
        assertEquals(partial, rows.get(0).getJobId());
        // 同一入口（logicalId）有多行时取最新一行：A 的深审行盖过一审行
        assertEquals(Arrays.asList(b.getId(), deepAuditA.getId()), ids(rows, EntryPatrolResult::getId));

        // 只要 success：取那个 success 批次的全部入口（A、B 各一行）
        assertEquals(Arrays.asList(successA.getId(), successB.getId()), ids(
                patrolResults.findLatestSuccessJobResultsByProject(1L, Collections.singletonList(JobStatus.success)),
                EntryPatrolResult::getId));
        // 取哪些状态由调用方决定：仓储只按传入的状态取最新批次（蒸馏服务恒传 success + partial）
        assertEquals(Collections.singletonList(failedNewA.getId()), ids(
                patrolResults.findLatestSuccessJobResultsByProject(1L, Collections.singletonList(JobStatus.failed)),
                EntryPatrolResult::getId));
        // 没有成功收尾过的项目：空
        assertTrue(patrolResults.findLatestSuccessJobResultsByProject(3L, FINISHED).isEmpty());
        // 不串项目
        assertEquals(Collections.singletonList(c.getId()), ids(
                patrolResults.findLatestSuccessJobResultsByProject(2L, FINISHED), EntryPatrolResult::getId));
    }

    @Test
    void pathsAreLoadedOnlyForTheRequestedDefectsInAStableOrder() {
        VulnerabilityAuditPath firstOfDefect1 = path(1L, 1);
        VulnerabilityAuditPath secondOfDefect1 = path(1L, 2);
        VulnerabilityAuditPath firstOfDefect2 = path(2L, 1);
        VulnerabilityAuditPath secondOfDefect2 = path(2L, 2);
        VulnerabilityAuditPath inactive = path(1L, 3);
        inactive.setActive(false);
        VulnerabilityAuditPath notRequested = path(3L, 1);
        save(secondOfDefect1, secondOfDefect2, inactive, firstOfDefect2, notRequested, firstOfDefect1);

        List<VulnerabilityAuditPath> loaded = paths
                .findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(Arrays.asList(2L, 1L));

        // 只取请求到的缺陷、只取 active 行；按缺陷、路径序号、id 排序，与入参顺序无关
        assertEquals(Arrays.asList(firstOfDefect1.getId(), secondOfDefect1.getId(),
                firstOfDefect2.getId(), secondOfDefect2.getId()), ids(loaded, VulnerabilityAuditPath::getId));
    }

    @Test
    void defectsWithAStoredResultAreToldApartByTheResultFilter() {
        VulnerabilityAuditPath withResult = path(1L, 1);
        withResult.setAiAuditResult("{\"decision\":\"CONFIRMED\"}");
        VulnerabilityAuditPath derivedStub = path(2L, 1);
        derivedStub.setAiAuditResult("{\"derived\":true}");
        VulnerabilityAuditPath blank = path(3L, 1);
        blank.setAiAuditResult("  ");
        VulnerabilityAuditPath noResult = path(4L, 1);
        VulnerabilityAuditPath inactive = path(5L, 1);
        inactive.setAiAuditResult("{\"decision\":\"CONFIRMED\"}");
        inactive.setActive(false);
        VulnerabilityAuditPath notRequested = path(6L, 1);
        notRequested.setAiAuditResult("{}");
        save(withResult, derivedStub, blank, noResult, inactive, notRequested);

        List<Long> withResults = new ArrayList<Long>(paths.findVulnerabilityIdsWithResult(Arrays.asList(4L, 3L, 2L, 1L, 5L)));

        // 只认 active 且结果非空的行（派生行的桩也算有结果）；空白、无结果、已失效、未请求的都不算
        Collections.sort(withResults);
        assertEquals(Arrays.asList(1L, 2L), withResults);
    }

    @Test
    void guardRescanListsActiveRowsInIdOrder() {
        ProjectKnowledge active = knowledgeRow(1L, ProjectKnowledge.Status.ACTIVE);
        ProjectKnowledge stale = knowledgeRow(1L, ProjectKnowledge.Status.STALE);
        ProjectKnowledge activeOfOtherProject = knowledgeRow(2L, ProjectKnowledge.Status.ACTIVE);
        save(active, stale, activeOfOtherProject);

        // 回扫与项目无关：全部 ACTIVE 行，按 id 升序
        assertEquals(Arrays.asList(active.getId(), activeOfOtherProject.getId()), ids(
                knowledge.findByStatusOrderByIdAsc(ProjectKnowledge.Status.ACTIVE), ProjectKnowledge::getId));
    }

    @Test
    void deletingAProjectRemovesOnlyItsKnowledgeRows() {
        ProjectKnowledge first = knowledgeRow(7L, ProjectKnowledge.Status.ACTIVE);
        ProjectKnowledge staleOfSameProject = knowledgeRow(7L, ProjectKnowledge.Status.STALE);
        ProjectKnowledge otherProject = knowledgeRow(8L, ProjectKnowledge.Status.ACTIVE);
        save(first, staleOfSameProject, otherProject);

        em.getTransaction().begin();
        int removed = knowledge.deleteByProjectId(7L);
        em.getTransaction().commit();

        assertEquals(2, removed);
        assertTrue(knowledge.findByProjectIdOrderByUpdatedAtDesc(7L).isEmpty());
        assertEquals(Collections.singletonList(otherProject.getId()), ids(
                knowledge.findByProjectIdOrderByUpdatedAtDesc(8L), ProjectKnowledge::getId));
        em.getTransaction().begin();
        assertEquals(0, knowledge.deleteByProjectId(7L));
        em.getTransaction().commit();
    }

    private Long job(Long projectId, JobStatus status) {
        EntryPatrolJob job = new EntryPatrolJob();
        job.setProjectId(projectId);
        job.setStatus(status);
        em.getTransaction().begin();
        em.persist(job);
        em.getTransaction().commit();
        return job.getId();
    }

    private static EntryPatrolResult row(Long jobId, Long projectId, String logicalId) {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setJobId(jobId);
        row.setProjectId(projectId);
        row.setLogicalId(logicalId);
        row.setRoute("/api/" + logicalId);
        row.setVerdict("confirmed");
        return row;
    }

    private static VulnerabilityAuditPath path(Long vulnerabilityId, int pathIndex) {
        VulnerabilityAuditPath path = new VulnerabilityAuditPath();
        path.setVulnerabilityId(vulnerabilityId);
        path.setProjectId(1L);
        path.setPathIndex(pathIndex);
        path.setPathKeyHash("hash-" + vulnerabilityId + "-" + pathIndex);
        path.setStatus("completed");
        path.setActive(true);
        return path;
    }

    private static ProjectKnowledge knowledgeRow(Long projectId, ProjectKnowledge.Status status) {
        ProjectKnowledge row = new ProjectKnowledge();
        row.setProjectId(projectId);
        // (project_id, kind, title) 唯一：同项目的行靠标题区分
        row.setTitle("t-" + projectId + "-" + status);
        row.setContent("内容");
        row.setStatus(status);
        return row;
    }

    private void save(Object... rows) {
        em.getTransaction().begin();
        for (Object row : rows) {
            em.persist(row);
        }
        em.getTransaction().commit();
    }

    private static <T> List<Long> ids(List<T> rows, Function<T, Long> idOf) {
        List<Long> ids = new ArrayList<Long>();
        for (T row : rows) {
            ids.add(idOf.apply(row));
        }
        return ids;
    }
}
