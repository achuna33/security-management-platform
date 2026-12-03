package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;

import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 台账回填的项目级互斥与唯一键冲突兜底（结果体验重做 §8.2）：前端开发模式下挂载副作用连跑两次，
 * 两个回填并发新建同一批台账，其中一个撞 uk_pf_project_fp 返回 500。
 */
@ExtendWith(MockitoExtension.class)
class FindingBackfillServiceMutexTest {

    private static final Long PROJECT_ID = 7L;

    @Mock
    private FindingMergeService findingMergeService;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private VulnNumberAssignService vulnNumberAssignService;

    private FindingBackfillService backfillService;

    @BeforeEach
    void setUp() {
        backfillService = new FindingBackfillService(findingMergeService, auditTaskRepository, vulnNumberAssignService);
    }

    @Test
    void concurrentBackfillsOfOneProjectAreSerialized_andTheLatecomerFindsNothingLeftToDo() throws Exception {
        AtomicInteger links = new AtomicInteger();
        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN))
                .thenReturn(Optional.of(task(500L)));
        // 第一次进来快照还没关联；先到者关联完，后到者拿到锁时已经没有要做的
        when(findingMergeService.needsLink(500L)).thenAnswer(invocation -> links.get() == 0);
        when(findingMergeService.linkTaskSnapshot(PROJECT_ID, 500L)).thenAnswer(invocation -> {
            links.incrementAndGet();
            Thread.sleep(300);
            return FindingMergeResult.builder().created(3).build();
        });
        when(findingMergeService.mergePatrolFindings(PROJECT_ID))
                .thenReturn(FindingMergeResult.builder().build());

        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch ready = new CountDownLatch(1);
        try {
            Future<FindingMergeResult> first = pool.submit(() -> {
                ready.await();
                return backfillService.backfillProject(PROJECT_ID, null);
            });
            Future<FindingMergeResult> second = pool.submit(() -> {
                ready.await();
                return backfillService.backfillProject(PROJECT_ID, null);
            });
            ready.countDown();
            FindingMergeResult firstResult = first.get(15, TimeUnit.SECONDS);
            FindingMergeResult secondResult = second.get(15, TimeUnit.SECONDS);

            // 没有互斥时两个线程都会判定「需要关联」并各建一遍台账
            assertEquals(1, links.get(), "同一项目并发的两个回填只能有一个在建台账");
            assertEquals(3, firstResult.getCreated() + secondResult.getCreated());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void uniqueKeyConflictOnPatrolMergeIsTreatedAsAlreadyExisting() {
        when(findingMergeService.needsLink(500L)).thenReturn(false);
        // 第一次撞 uk_pf_project_fp（另一个回填刚提交）；重跑时台账已存在，按已存在关联
        when(findingMergeService.mergePatrolFindings(PROJECT_ID))
                .thenThrow(uniqueKeyConflict())
                .thenReturn(FindingMergeResult.builder().linked(2).build());

        FindingMergeResult result = backfillService.backfillProject(PROJECT_ID, 500L);

        assertEquals(2, result.getLinked());
        verify(findingMergeService, times(2)).mergePatrolFindings(PROJECT_ID);
        verify(findingMergeService, times(0)).linkTaskSnapshot(anyLong(), anyLong());
        verify(vulnNumberAssignService).backfillProject(PROJECT_ID);
    }

    @Test
    void repeatedConflictGivesUpOnPatrolMergeWithoutFailingTheRequest() {
        when(findingMergeService.needsLink(500L)).thenReturn(false);
        when(findingMergeService.mergePatrolFindings(PROJECT_ID)).thenThrow(uniqueKeyConflict());

        FindingMergeResult result = backfillService.backfillProject(PROJECT_ID, 500L);

        // 接口不 500：任务快照的结果照常返回，巡检合并放弃（下次回填补齐）
        assertEquals(0, result.getCreated());
        verify(findingMergeService, times(2)).mergePatrolFindings(PROJECT_ID);
    }

    @Test
    void otherIntegrityViolationsAreRealFailuresAndStillPropagate() {
        when(findingMergeService.needsLink(500L)).thenReturn(false);
        when(findingMergeService.mergePatrolFindings(PROJECT_ID))
                .thenThrow(new DataIntegrityViolationException("Data too long for column 'title'"));

        assertThrows(DataIntegrityViolationException.class, () -> backfillService.backfillProject(PROJECT_ID, 500L));
        verify(findingMergeService, times(1)).mergePatrolFindings(PROJECT_ID);
    }

    @Test
    void uniqueKeyDetectionLooksThroughTheCauseChain() {
        DataIntegrityViolationException nested = new DataIntegrityViolationException("wrapped",
                new RuntimeException("deeper", uniqueKeyConflict()));
        assertTrue(FindingBackfillService.isFindingUniqueKeyConflict(nested));
        assertTrue(!FindingBackfillService.isFindingUniqueKeyConflict(
                new DataIntegrityViolationException("Duplicate entry for key 'vulnerabilities.uk_task_fp'")));
    }

    private static DataIntegrityViolationException uniqueKeyConflict() {
        return new DataIntegrityViolationException("could not execute statement; constraint [project_findings.uk_pf_project_fp]",
                new DuplicateKeyException("Duplicate entry '7-ai-patrol|src/a.go#handler#12|IDOR' "
                        + "for key 'uk_pf_project_fp'"));
    }

    private static AuditTask task(Long id) {
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(new Project());
        return task;
    }
}
