package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob.JobStatus;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 工作台整改第 27 条：巡检结果行按键取「每个入口最新一行」的查询在 H2 上跑通，并锁定取数口径——
 * 入口 = 逻辑键 + 文件路径。PHP 的逻辑键是「类名@方法」，admin 与 api 两个模块里的 {@code Order@Delete}
 * 是两个入口：改动前这些查询只按逻辑键去重，每个键只留一行，另一个入口被当成「已终态 / 已深审」跳掉。
 * JPQL 写错要等到应用启动时才暴露，mock 仓储的单测不会校验，所以在这里用真查询验证。
 */
class EntryPatrolResultRepositoryQueryTest {

    private static final Long PROJECT = 196L;
    private static final String LOGICAL_ID = "Order@Delete";
    private static final String ADMIN_FILE = "app/admin/controller/Order.php";
    private static final String API_FILE = "app/api/controller/Order.php";
    private static final List<String> DEEP_VERDICTS = Arrays.asList("confirmed", "review");
    private static final List<String> DEEP_CATEGORIES = Collections.singletonList("IDOR");
    private static final List<JobStatus> FINISHED = Arrays.asList(JobStatus.success, JobStatus.partial);

    private static SessionFactory factory;

    private EntityManager em;
    private EntryPatrolResultRepository patrolResults;

    @BeforeAll
    static void database() {
        factory = new Configuration()
                .addAnnotatedClass(EntryPatrolJob.class)
                .addAnnotatedClass(EntryPatrolResult.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url",
                        "jdbc:h2:mem:patrol_result_queries;MODE=MySQL;DB_CLOSE_DELAY=-1")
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
        em.createQuery("delete from EntryPatrolResult").executeUpdate();
        em.createQuery("delete from EntryPatrolJob").executeUpdate();
        em.getTransaction().commit();
        patrolResults = new JpaRepositoryFactory(em).getRepository(EntryPatrolResultRepository.class);
    }

    @AfterEach
    void closeEntityManager() {
        if (em.getTransaction().isActive()) {
            em.getTransaction().rollback();
        }
        em.close();
    }

    @Test
    void 同一批次里同名入口分属两个文件_各取各的最新一行() {
        Long job = job(PROJECT, JobStatus.success);
        EntryPatrolResult adminFailed = row(job, LOGICAL_ID, ADMIN_FILE, "failed");
        EntryPatrolResult adminReview = row(job, LOGICAL_ID, ADMIN_FILE, "review");
        EntryPatrolResult apiConfirmed = row(job, LOGICAL_ID, API_FILE, "confirmed");
        EntryPatrolResult other = row(job, "Cart@Save", "app/api/controller/Cart.php", "rejected");
        save(adminFailed, adminReview, apiConfirmed, other);

        List<EntryPatrolResult> rows = patrolResults.findLatestRowsByJobId(job);

        // admin 那个入口：补跑的结论行盖过首轮失败行；api 的同名入口不被 admin 顶掉（改动前这里只有 2 行）
        assertEquals(Arrays.asList(adminReview.getId(), apiConfirmed.getId(), other.getId()), ids(rows));
    }

    @Test
    void 没有文件路径的行仍按逻辑键归为一组_有文件的与没文件的不混() {
        Long job = job(PROJECT, JobStatus.success);
        EntryPatrolResult flowFailed = row(job, "Flow@unit", null, "failed");
        EntryPatrolResult flowReview = row(job, "Flow@unit", null, "review");
        EntryPatrolResult legacyNoFile = row(job, LOGICAL_ID, null, "confirmed");
        EntryPatrolResult withFile = row(job, LOGICAL_ID, ADMIN_FILE, "review");
        save(flowFailed, flowReview, legacyNoFile, withFile);

        List<EntryPatrolResult> rows = patrolResults.findLatestRowsByJobId(job);

        assertEquals(Arrays.asList(flowReview.getId(), legacyNoFile.getId(), withFile.getId()), ids(rows),
                "两个都没文件路径 → 同一组，取最新；一个有文件一个没有 → 各是各的");
    }

    @Test
    void 清理首轮失败旧行只删同一入口的_另一个文件的同名入口不受影响() {
        Long job = job(PROJECT, JobStatus.success);
        Long otherJob = job(PROJECT, JobStatus.success);
        EntryPatrolResult adminFailed = row(job, LOGICAL_ID, ADMIN_FILE, "failed");
        EntryPatrolResult apiFailed = row(job, LOGICAL_ID, API_FILE, "failed");
        EntryPatrolResult adminReview = row(job, LOGICAL_ID, ADMIN_FILE, "review");
        EntryPatrolResult otherJobFailed = row(otherJob, LOGICAL_ID, ADMIN_FILE, "failed");
        save(adminFailed, apiFailed, adminReview, otherJobFailed);

        em.getTransaction().begin();
        int removed = patrolResults.deleteSupersededFailedRows(job, LOGICAL_ID, ADMIN_FILE);
        em.getTransaction().commit();

        assertEquals(1, removed);
        assertEquals(Arrays.asList(apiFailed.getId(), adminReview.getId()),
                ids(patrolResults.findByJobIdOrderByIdAsc(job)), "admin 的失败旧行已删；api 的失败行和结论行都还在");
        assertEquals(Collections.singletonList(otherJobFailed.getId()),
                ids(patrolResults.findByJobIdOrderByIdAsc(otherJob)), "别的批次不动");
    }

    @Test
    void 入口没有文件路径时只清理文件路径也为空的失败行() {
        Long job = job(PROJECT, JobStatus.success);
        EntryPatrolResult flowFailed = row(job, "Flow@unit", null, "failed");
        EntryPatrolResult withFileFailed = row(job, LOGICAL_ID, ADMIN_FILE, "failed");
        save(flowFailed, withFileFailed);

        em.getTransaction().begin();
        int removed = patrolResults.deleteSupersededFailedRows(job, "Flow@unit", null);
        em.getTransaction().commit();

        assertEquals(1, removed, "与原来只按逻辑键清理一致：没有文件的入口，清掉同为空文件的失败行");
        assertEquals(Collections.singletonList(withFileFailed.getId()),
                ids(patrolResults.findByJobIdOrderByIdAsc(job)));
    }

    @Test
    void 按文件加方法名精确反查_同一位置取最新一行() {
        Long first = job(PROJECT, JobStatus.success);
        Long second = job(PROJECT, JobStatus.success);
        EntryPatrolResult adminFirst = row(first, "UserAddress@Save", ADMIN_FILE.replace("Order", "Useraddress"), "review");
        EntryPatrolResult adminSecond = row(second, "UserAddress@Save", ADMIN_FILE.replace("Order", "Useraddress"), "confirmed");
        EntryPatrolResult apiSecond = row(second, "UserAddress@Save", API_FILE.replace("Order", "Useraddress"), "review");
        adminFirst.setMethodName("Save");
        adminSecond.setMethodName("Save");
        apiSecond.setMethodName("Save");
        save(adminFirst, adminSecond, apiSecond);

        String adminUseraddress = ADMIN_FILE.replace("Order", "Useraddress");
        String apiUseraddress = API_FILE.replace("Order", "Useraddress");

        assertEquals(adminSecond.getId(), patrolResults
                .findLatestByProjectFileAndMethod(PROJECT, adminUseraddress, "Save").getId(), "同一文件同一方法取最新一行");
        assertEquals(apiSecond.getId(), patrolResults
                .findLatestByProjectFileAndMethod(PROJECT, apiUseraddress, "Save").getId(), "同名另一个文件的入口不会被当成它");
        assertNull(patrolResults.findLatestByProjectFileAndMethod(PROJECT, adminUseraddress, "Delete"), "方法名不同：空");
        assertNull(patrolResults.findLatestByProjectFileAndMethod(64L, apiUseraddress, "Save"), "不串项目");
    }

    @Test
    void 深审候选_同名另一个入口没被深审过_它仍是候选() {
        Long job = job(PROJECT, JobStatus.success);
        EntryPatrolResult adminConfirmed = row(job, LOGICAL_ID, ADMIN_FILE, "confirmed");
        adminConfirmed.setCategory("IDOR");
        EntryPatrolResult apiDeepAudited = row(job, LOGICAL_ID, API_FILE, "review");
        apiDeepAudited.setCategory("IDOR");
        apiDeepAudited.setDeepVerdict("NEEDS_REVIEW");
        save(adminConfirmed, apiDeepAudited);

        List<EntryPatrolResult> candidates = patrolResults.findDeepAuditCandidates(PROJECT, DEEP_VERDICTS, DEEP_CATEGORIES);

        // 改动前：同逻辑键只看最新一行（api 那条已深审），admin 那条就永远进不了候选
        assertEquals(Collections.singletonList(adminConfirmed.getId()), ids(candidates));
    }

    @Test
    void 已深审行_每个入口取各自最新的已深审行() {
        Long first = job(PROJECT, JobStatus.success);
        Long second = job(PROJECT, JobStatus.success);
        EntryPatrolResult adminDeep = row(first, LOGICAL_ID, ADMIN_FILE, "confirmed");
        adminDeep.setDeepVerdict("CONFIRMED");
        EntryPatrolResult adminReaudit = row(second, LOGICAL_ID, ADMIN_FILE, "review");
        EntryPatrolResult apiDeep = row(first, LOGICAL_ID, API_FILE, "review");
        apiDeep.setDeepVerdict("NOT_BYPASSABLE");
        save(adminDeep, adminReaudit, apiDeep);

        List<EntryPatrolResult> rows = patrolResults.findDeepAuditedRows(PROJECT);

        assertEquals(Arrays.asList(adminDeep.getId(), apiDeep.getId()), ids(rows),
                "admin 后来重巡的未深审行不顶掉它自己的已深审行；api 的已深审行单独在");
    }

    @Test
    void 跨批次每个入口取最新一行_两个同名入口都拿得到() {
        Long first = job(PROJECT, JobStatus.success);
        Long second = job(PROJECT, JobStatus.success);
        EntryPatrolResult adminFirst = row(first, LOGICAL_ID, ADMIN_FILE, "confirmed");
        EntryPatrolResult adminSecond = row(second, LOGICAL_ID, ADMIN_FILE, "review");
        EntryPatrolResult apiFirst = row(first, LOGICAL_ID, API_FILE, "rejected");
        save(adminFirst, adminSecond, apiFirst);

        List<EntryPatrolResult> rows = patrolResults.findLatestRowsPerLogicalId(PROJECT);

        assertEquals(Arrays.asList(adminSecond.getId(), apiFirst.getId()), ids(rows));
    }

    @Test
    void 最近一次成功收尾的批次_同名两个入口的结果行都在() {
        Long success = job(PROJECT, JobStatus.success);
        Long failed = job(PROJECT, JobStatus.failed);
        EntryPatrolResult admin = row(success, LOGICAL_ID, ADMIN_FILE, "confirmed");
        EntryPatrolResult api = row(success, LOGICAL_ID, API_FILE, "review");
        EntryPatrolResult failedLater = row(failed, LOGICAL_ID, ADMIN_FILE, "rejected");
        save(admin, api, failedLater);

        List<EntryPatrolResult> rows = patrolResults.findLatestSuccessJobResultsByProject(PROJECT, FINISHED);

        // 更新的 failed 批次不算终态结论；成功批次里 admin、api 两个入口各一行（改动前只有 1 行）
        assertEquals(Arrays.asList(admin.getId(), api.getId()), ids(rows));
        assertTrue(patrolResults.findLatestSuccessJobResultsByProject(64L, FINISHED).isEmpty());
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

    private static EntryPatrolResult row(Long jobId, String logicalId, String filePath, String verdict) {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setJobId(jobId);
        row.setProjectId(PROJECT);
        row.setLogicalId(logicalId);
        row.setFilePath(filePath);
        row.setRoute("/" + logicalId);
        row.setMethodName(logicalId.substring(logicalId.indexOf('@') + 1));
        row.setVerdict(verdict);
        return row;
    }

    private void save(Object... rows) {
        em.getTransaction().begin();
        for (Object row : rows) {
            em.persist(row);
        }
        em.getTransaction().commit();
    }

    private static <T> List<Long> ids(List<T> rows) {
        return ids(rows, row -> ((EntryPatrolResult) row).getId());
    }

    private static <T> List<Long> ids(List<T> rows, Function<T, Long> idOf) {
        List<Long> ids = new ArrayList<Long>();
        for (T row : rows) {
            ids.add(idOf.apply(row));
        }
        return ids;
    }
}
