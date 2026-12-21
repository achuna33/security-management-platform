package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.finding.CrossStreamMergeService;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

/**
 * 结果列表按物理入口去重（2026-12-21）：此前的查询同一逻辑键只留最新一行，而 PHP 入口的逻辑键是
 * 「类名@方法名」——不同模块里的同名类共用一个键，作业 127 有 12 条结论（1 条确认、11 条需复核）
 * 因此在页面上看不到，作业 184 是 15 条。去重只为去掉「首轮 failed 旧行」，不该动不同入口的行。
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolJobServiceResultsDedupeTest {

    @Mock private EntryPatrolJobRepository jobRepository;
    @Mock private EntryPatrolResultRepository resultRepository;
    @Mock private EntryPatrolOrchestrator orchestrator;
    @Mock private EntryPatrolSettingsService settingsService;
    @Mock private AiChatSessionService sessionService;
    @Mock private EntryInventoryService inventoryService;
    @Mock private CrossStreamMergeService crossStreamMergeService;
    @Mock private FindingMergeService findingMergeService;
    @Mock private EntryPatrolDeepAuditService deepAuditService;

    private EntryPatrolJobService service;
    private EntryPatrolJob job184;

    @BeforeEach
    void setUp() {
        service = new EntryPatrolJobService(jobRepository, resultRepository, orchestrator, settingsService,
                sessionService, inventoryService, crossStreamMergeService, findingMergeService, deepAuditService);
        job184 = new EntryPatrolJob();
        job184.setId(184L);
        job184.setProjectId(64L);
        job184.setStatus(EntryPatrolJob.JobStatus.success);
        lenient().when(jobRepository.findById(184L)).thenReturn(Optional.of(job184));
        lenient().when(resultRepository.sumTokensByJobId(anyLong())).thenReturn(0L);
    }

    private static EntryPatrolResult row(long id, String logicalId, String file, String verdict) {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setId(id);
        row.setJobId(184L);
        row.setProjectId(64L);
        row.setLogicalId(logicalId);
        row.setFilePath(file);
        row.setVerdict(verdict);
        return row;
    }

    @Test
    void 逻辑键相同但文件不同的两个入口都保留() {
        EntryPatrolResult admin = row(6205, "Group@add", "app/admin/controller/auth/Group.php", "rejected");
        EntryPatrolResult user = row(6212, "Group@add", "app/admin/controller/user/Group.php", "confirmed");

        List<EntryPatrolResult> out = EntryPatrolJobService.latestRowPerEntry(Arrays.asList(user, admin));

        assertEquals(Arrays.asList(admin, user), out, "两条都在，按行号升序");
    }

    @Test
    void 同一物理入口的首轮failed旧行被补跑结论行顶掉() {
        EntryPatrolResult firstFailed = row(100, "Rule@add", "app/admin/controller/auth/Rule.php", "failed");
        EntryPatrolResult redone = row(130, "Rule@add", "app/admin/controller/auth/Rule.php", "rejected");

        assertEquals(Arrays.asList(redone), EntryPatrolJobService.latestRowPerEntry(Arrays.asList(firstFailed, redone)));
        // 入参顺序颠倒也取行号大的那行
        assertEquals(Arrays.asList(redone), EntryPatrolJobService.latestRowPerEntry(Arrays.asList(redone, firstFailed)));
    }

    @Test
    void 旧行排在前被顶掉后_输出仍按行号升序() {
        EntryPatrolResult staleFailed = row(90, "UserAddress@Save", "admin/controller/Useraddress.php", "failed");
        EntryPatrolResult earlier = row(91, "UserAddress@Save", "api/controller/Useraddress.php", "review");
        EntryPatrolResult redone = row(95, "UserAddress@Save", "admin/controller/Useraddress.php", "confirmed");

        assertEquals(Arrays.asList(earlier, redone), EntryPatrolJobService.latestRowPerEntry(
                Arrays.asList(staleFailed, earlier, redone)));
    }

    @Test
    void 同文件同方法的不同路由是两个入口() {
        // 项目 218（Python）：同一个测试函数经两条调用链各成一个入口，route 不同
        EntryPatrolResult viaPlugins = row(3434, "python:saleor/x.py#test_delete_sales",
                "saleor/graphql/discount/tests/mutations/test_sale_bulk_delete.py", "rejected");
        viaPlugins.setRoute("saleor.plugins.manager.PluginsManager.sale_deleted");
        viaPlugins.setHttpMethod("PATCH");
        viaPlugins.setLineNumber(24);
        EntryPatrolResult viaMutations = row(3447, "python:saleor/x.py#test_delete_sales",
                "saleor/graphql/discount/tests/mutations/test_sale_bulk_delete.py", "rejected");
        viaMutations.setRoute("saleor.graphql.discount.mutations.bulk_mutations.get_webhooks_for_event");
        viaMutations.setHttpMethod("PATCH");
        viaMutations.setLineNumber(23);

        assertEquals(2, EntryPatrolJobService.latestRowPerEntry(Arrays.asList(viaPlugins, viaMutations)).size());
    }

    @Test
    void 空入参与单行入参() {
        assertTrue(EntryPatrolJobService.latestRowPerEntry(null).isEmpty());
        EntryPatrolResult only = row(1, "a#1", "A.java", "rejected");
        assertEquals(Arrays.asList(only), EntryPatrolJobService.latestRowPerEntry(Arrays.asList(only)));
    }

    @Test
    void 批次结果接口_同名的确认与控制完备两条都在只有补跑旧行被去掉() {
        EntryPatrolResult staleFailed = row(99, "Group@add", "app/admin/controller/user/Group.php", "failed");
        EntryPatrolResult admin = row(6205, "Group@add", "app/admin/controller/auth/Group.php", "rejected");
        EntryPatrolResult user = row(6212, "Group@add", "app/admin/controller/user/Group.php", "confirmed");
        when(resultRepository.findByJobIdOrderByIdAsc(184L)).thenReturn(Arrays.asList(staleFailed, admin, user));

        Map<String, Object> body = service.getJobResults(184L);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) body.get("results");
        assertEquals(Arrays.asList(6205L, 6212L), Arrays.asList(results.get(0).get("id"), results.get(1).get("id")));
        assertEquals("rejected", results.get(0).get("verdict"));
        assertEquals("confirmed", results.get(1).get("verdict"));
    }

    @Test
    void 项目最新结果接口_取最近一个有结果行的批次并按物理入口去重() {
        lenient().when(jobRepository.findFirstByProjectIdOrderByCreatedAtDescIdDesc(64L)).thenReturn(Optional.of(job184));
        EntryPatrolResult admin = row(6247, "Ajax@area", "app/admin/controller/Ajax.php", "rejected");
        EntryPatrolResult api = row(6294, "Ajax@area", "app/api/controller/Ajax.php", "rejected");
        when(resultRepository.findLatestJobIdWithResults(64L)).thenReturn(184L);
        when(resultRepository.findByJobIdOrderByIdAsc(184L)).thenReturn(Arrays.asList(api, admin));

        Map<String, Object> body = service.getLatestResults(64L);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) body.get("results");
        assertEquals(2, results.size(), "只按逻辑键去重时这里只剩 1 条");
        assertEquals("app/admin/controller/Ajax.php", results.get(0).get("filePath"));
        assertEquals("app/api/controller/Ajax.php", results.get(1).get("filePath"));
    }

    @Test
    void 项目最新结果接口_项目没有任何结果行时返回空列表() {
        when(jobRepository.findFirstByProjectIdOrderByCreatedAtDescIdDesc(64L)).thenReturn(Optional.empty());
        when(resultRepository.findLatestJobIdWithResults(64L)).thenReturn(null);

        Map<String, Object> body = service.getLatestResults(64L);

        assertEquals(Arrays.asList(), body.get("results"));
    }

    /** 列表接口带上最后更新时间（算用时不必再取一次详情）。 */
    @Test
    void 巡检列表_每行带updatedAt() {
        EntryPatrolJob job = new EntryPatrolJob();
        job.setId(184L);
        job.setProjectId(64L);
        job.setStatus(EntryPatrolJob.JobStatus.success);
        job.setCreatedAt(LocalDateTime.of(2026, 12, 16, 16, 7, 51));
        LocalDateTime finished = LocalDateTime.of(2026, 12, 16, 18, 51, 23);
        job.setUpdatedAt(finished);
        when(jobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(64L)).thenReturn(Arrays.asList(job));

        List<Map<String, Object>> rows = service.recentJobs(64L, 3);

        assertEquals(1, rows.size());
        assertEquals(finished, rows.get(0).get("updatedAt"));
        assertSame(job.getCreatedAt(), rows.get(0).get("createdAt"));
    }
}
