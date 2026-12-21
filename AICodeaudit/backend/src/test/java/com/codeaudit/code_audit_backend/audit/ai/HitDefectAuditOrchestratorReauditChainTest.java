package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

/**
 * P1/P3 修复回归：批量 Agent 审计 → 单发（路径级/整缺陷）重审衔接链路。
 *
 * <ul>
 *   <li>P1：重审参考种子优先级——target 快照（force 重置前捕获）&gt; 路径行自身旧结论 &gt;
 *       缺陷级聚合结论。防错位锚定：路径级重审不再注入其他路径混合出的聚合结论。</li>
 *   <li>P3：同缺陷审计互斥（TTL 租约）——单发与批量并发打同一缺陷时后者跳过并上报。</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
class HitDefectAuditOrchestratorReauditChainTest {

    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private VulnerabilityAuditPathService vulnerabilityAuditPathService;

    private HitDefectAuditOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        CallChainCodeExtractor extractor = new CallChainCodeExtractor();
        orchestrator = new HitDefectAuditOrchestrator(
                vulnerabilityService, projectConfigService, extractor,
                null, null, null, null, null, null, null, null, null, null,
                vulnerabilityAuditPathService, new AuditTargetGrouper(extractor),
                new PathVerdictDeriver(vulnerabilityAuditPathService),
                null, null, null, null, null, null, null, null, null, null, null);
        ReflectionTestUtils.setField(orchestrator, "defectLockTtlMinutes", 30);
    }

    // ── P1：重审种子优先级 ────────────────────────────────────────────────────

    @Test
    void pathScopedReauditSeedsOwnPriorVerdictInsteadOfAggregate() {
        VulnerabilityDTO vuln = vuln(101L, "存在漏洞！"); // 缺陷级聚合（其他路径拉高的）
        VulnerabilityAuditPath path = path(9001L, "不是漏洞！"); // 本路径自身旧结论
        HitDefectAuditOrchestrator.AuditTarget target =
                new HitDefectAuditOrchestrator.AuditTarget(vuln, path, 2);
        // force 重置前捕获的快照即该路径自身旧结论
        target.setPriorVerdict(path.getAiAuditConclusion(), path.getAiAuditResult());

        assertEquals("不是漏洞！",
                HitDefectAuditOrchestrator.resolvePriorVerdict(target, path, vuln));
    }

    @Test
    void priorVerdictFallsBackToPathRowThenAggregate() {
        VulnerabilityDTO vuln = vuln(101L, "需要人工复核");
        VulnerabilityAuditPath path = path(9001L, "不是漏洞！");

        // 非 force（行内结论未清空）：路径行自身优先于缺陷级聚合
        HitDefectAuditOrchestrator.AuditTarget target =
                new HitDefectAuditOrchestrator.AuditTarget(vuln, path, 2);
        assertEquals("不是漏洞！",
                HitDefectAuditOrchestrator.resolvePriorVerdict(target, path, vuln));

        // 无路径目标（SCA/回退）：退回缺陷级聚合结论
        assertEquals("需要人工复核",
                HitDefectAuditOrchestrator.resolvePriorVerdict(
                        new HitDefectAuditOrchestrator.AuditTarget(vuln, null, 1), null, vuln));
    }

    @Test
    void priorVerdictResultFollowsSamePrecedenceChain() {
        VulnerabilityDTO vuln = vuln(101L, "存在漏洞！");
        vuln.setAiAuditResult("{\"decision\":\"ANY_PATH_VULNERABLE\"}");
        VulnerabilityAuditPath path = path(9001L, "不是漏洞！");
        HitDefectAuditOrchestrator.AuditTarget target =
                new HitDefectAuditOrchestrator.AuditTarget(vuln, path, 2);
        target.setPriorVerdict("不是漏洞！", "PATH_OWN_ANSWER");

        assertEquals("PATH_OWN_ANSWER",
                HitDefectAuditOrchestrator.resolvePriorVerdictResult(target, path, vuln));
        assertNull(HitDefectAuditOrchestrator.resolvePriorVerdictResult(
                new HitDefectAuditOrchestrator.AuditTarget(vuln, null, 1), null, null));
    }

    @Test
    void pathScopedForceResetCapturesPriorVerdictIntoTarget() {
        // 路径级 force：resetPathForReaudit 前捕获旧结论挂 target；行内被清空后种子仍可用
        VulnerabilityDTO vuln = vuln(101L, null);
        VulnerabilityAuditPath row = path(9001L, "需要人工复核");
        when(vulnerabilityAuditPathService.materializePaths(any(VulnerabilityDTO.class), eq(false)))
                .thenReturn(Collections.singletonList(row));

        List<HitDefectAuditOrchestrator.AuditTarget> targets = orchestrator.buildAuditTargets(
                Collections.singletonList(vuln), true, 9001L, null);

        assertEquals(1, targets.size());
        assertEquals("需要人工复核", targets.get(0).getPriorVerdictConclusion());
    }

    // ── P3：同缺陷审计互斥（TTL 租约） ────────────────────────────────────────

    @Test
    void defectLockExcludesConcurrentAuditUntilTtlExpiry() {
        assertTrue(orchestrator.tryAcquireDefectLock(101L));
        assertFalse(orchestrator.tryAcquireDefectLock(101L), "活跃租约应拒绝第二个审计任务");
        assertTrue(orchestrator.tryAcquireDefectLock(102L), "不同缺陷不受影响");

        leases().get(101L).deadline = System.currentTimeMillis() - 1; // 模拟租约过期（持有方进程退出）
        assertTrue(orchestrator.tryAcquireDefectLock(101L), "过期租约应可被接管");
    }

    @Test
    void defectLockRefreshExtendsLeaseForLongBatches() {
        assertTrue(orchestrator.tryAcquireDefectLock(101L));
        long nearExpiry = System.currentTimeMillis() + 1000L;
        leases().get(101L).deadline = nearExpiry;
        orchestrator.refreshDefectLock(101L);
        assertTrue(leases().get(101L).deadline > nearExpiry, "派发续期应把租约推远");
    }

    @SuppressWarnings("unchecked")
    private ConcurrentHashMap<Long, HitDefectAuditOrchestrator.DefectLease> leases() {
        return (ConcurrentHashMap<Long, HitDefectAuditOrchestrator.DefectLease>)
                ReflectionTestUtils.getField(orchestrator, "inFlightAuditDefects");
    }

    @Test
    void defectLockIsReleasedWhenTheOwningBatchEnds() {
        // 2026-12-17 现网：#162693 09:19:27 审完后立刻再点名，被「正在被另一审计任务处理」整条跳过——
        // 此前常规批次不释放租约，要等 30 分钟 TTL
        assertTrue(orchestrator.tryAcquireDefectLock(101L, "batch-A"));
        orchestrator.releaseDefectLocks(Collections.singletonList(101L), "batch-A");
        assertTrue(orchestrator.tryAcquireDefectLock(101L, "batch-B"), "批次结束后同缺陷应可立刻再次点名");
    }

    @Test
    void releaseOnlyDropsTheLeaseTheBatchStillOwns() {
        // A 的租约过期后被 B 接管：A 结束时不能把 B 的租约删掉，也不能把它推远
        assertTrue(orchestrator.tryAcquireDefectLock(101L, "batch-A"));
        leases().get(101L).deadline = System.currentTimeMillis() - 1;
        assertTrue(orchestrator.tryAcquireDefectLock(101L, "batch-B"), "过期租约被接管");
        long takenOver = leases().get(101L).deadline;

        orchestrator.releaseDefectLocks(Collections.singletonList(101L), "batch-A");
        orchestrator.refreshDefectLock(101L, "batch-A");

        assertEquals("batch-B", leases().get(101L).owner);
        assertEquals(takenOver, leases().get(101L).deadline, "原持有方既删不掉也推不远接手方的租约");
        assertFalse(orchestrator.tryAcquireDefectLock(101L, "batch-C"), "接手方仍在审");
        orchestrator.releaseDefectLocks(Collections.singletonList(101L), "batch-B");
        assertTrue(orchestrator.tryAcquireDefectLock(101L, "batch-C"));
    }

    @Test
    void sameOwnerReacquiresItsOwnLease() {
        assertTrue(orchestrator.tryAcquireDefectLock(101L, "batch-A"));
        assertTrue(orchestrator.tryAcquireDefectLock(101L, "batch-A"), "同一批次重复获取视为重入");
        assertFalse(orchestrator.tryAcquireDefectLock(101L, "batch-B"));
    }

    @Test
    void releaseWithoutOwnerLeavesLeasesAlone() {
        assertTrue(orchestrator.tryAcquireDefectLock(101L));
        orchestrator.releaseDefectLocks(Collections.singletonList(101L), null);
        assertFalse(orchestrator.tryAcquireDefectLock(101L), "不带持有方的租约只能等 TTL 过期");
    }

    @Test
    void leaseOfACandidateThatYieldsNoTargetIsReleasedRightAway() {
        // 路径级点名没有命中任何路径：候选拿到了租约却没有落成目标，这把锁不该占到批次结束
        when(vulnerabilityAuditPathService.materializePaths(any(VulnerabilityDTO.class), eq(false)))
                .thenReturn(Collections.singletonList(path(9001L, null)));
        Set<Long> skippedInFlight = new HashSet<Long>();

        List<HitDefectAuditOrchestrator.AuditTarget> targets = orchestrator.buildAuditTargets(
                Collections.singletonList(vuln(101L, null)), false, 9002L, null, skippedInFlight, false, "batch-A");

        assertTrue(targets.isEmpty());
        assertTrue(skippedInFlight.isEmpty());
        assertTrue(orchestrator.tryAcquireDefectLock(101L, "batch-B"), "没落成目标的候选不该继续占着锁");
    }

    @Test
    void leaseOfAnAuditedTargetIsHeldUntilTheBatchReleasesIt() {
        when(vulnerabilityAuditPathService.materializePaths(any(VulnerabilityDTO.class), eq(false)))
                .thenReturn(Collections.singletonList(path(9001L, null)));
        Set<Long> skippedInFlight = new HashSet<Long>();

        List<HitDefectAuditOrchestrator.AuditTarget> targets = orchestrator.buildAuditTargets(
                Collections.singletonList(vuln(101L, null)), false, 9001L, null, skippedInFlight, false, "batch-A");

        assertEquals(1, targets.size());
        assertFalse(orchestrator.tryAcquireDefectLock(101L, "batch-B"), "批次还在跑，落成目标的缺陷仍受互斥");
        orchestrator.releaseDefectLocks(HitDefectAuditOrchestrator.touchedDefectIds(targets), "batch-A");
        assertTrue(orchestrator.tryAcquireDefectLock(101L, "batch-B"));
    }

    @Test
    void emptyBatchResultReportsInFlightSkipsInsteadOfZeroZero() {
        // 整批被互斥跳过：此前终态结果一律报 0/0，页面只能提示「未生成新的 AI 审计结果」
        HitDefectAuditBatchResult skipped = HitDefectAuditOrchestrator.emptyBatchDoneResult("s1", 2).build();
        assertEquals(2, skipped.getTotal());
        assertEquals(0, skipped.getProcessed());
        assertEquals(2, skipped.getSkippedCount());
        assertEquals(0, skipped.getFailedCount());
        assertEquals("done", skipped.getStatus(), "跳过不是失败：作业状态与总结卡仍按 done 处理");

        HitDefectAuditBatchResult empty = HitDefectAuditOrchestrator.emptyBatchDoneResult("s1", 0).build();
        assertEquals(0, empty.getTotal());
        assertEquals(0, empty.getSkippedCount());
    }

    @Test
    void planGateFailureMessageBlamesTargetFailuresOnlyWhenThereWereSome() {
        List<String> missing = Collections.singletonList("vuln:162693");
        assertTrue(HitDefectAuditOrchestrator.planGateFailureMessage(missing, 1).contains("由目标审计失败导致"));
        // 2026-12-17 现网：三条审计的目标全部成功，缺的是计划里的孤儿单元——不能再归因到目标失败
        assertTrue(HitDefectAuditOrchestrator.planGateFailureMessage(missing, 0).contains("本批没有目标审计失败"));
        assertFalse(HitDefectAuditOrchestrator.planGateFailureMessage(missing, 0).contains("由目标审计失败导致"));
    }

    @Test
    void buildAuditTargetsSkipsDefectHeldByAnotherAuditAndReportsIt() {
        assertTrue(orchestrator.tryAcquireDefectLock(101L)); // 另一审计任务（如后台批量作业）持有
        VulnerabilityDTO held = vuln(101L, null);
        VulnerabilityDTO free = vuln(102L, null);
        when(vulnerabilityAuditPathService.materializePaths(any(VulnerabilityDTO.class), eq(false)))
                .thenAnswer(invocation -> Collections.singletonList(
                        path(9000L + invocation.getArgument(0, VulnerabilityDTO.class).getId(), null)));

        Set<Long> skippedInFlight = new HashSet<Long>();
        List<HitDefectAuditOrchestrator.AuditTarget> targets = orchestrator.buildAuditTargets(
                Arrays.asList(held, free), false, null, null, skippedInFlight);

        assertEquals(Collections.singleton(101L), skippedInFlight);
        assertEquals(1, targets.size());
        assertEquals(102L, targets.get(0).getVulnerability().getId());
    }

    // ── P2：批次收尾回写的缺陷集合口径（组化目标含派生成员缺陷） ───────────────

    @Test
    void touchedDefectIdsIncludesGroupedMemberDefects() {
        VulnerabilityDTO rep = vuln(101L, null);
        VulnerabilityAuditPath repPath = path(9001L, null);
        HitDefectAuditOrchestrator.AuditTarget solo =
                new HitDefectAuditOrchestrator.AuditTarget(rep, repPath, 2);
        assertNull(solo.getDerivedMembers(), "非组目标无派生成员集合时不计入额外缺陷");
        Set<Long> ids = HitDefectAuditOrchestrator.touchedDefectIds(
                Collections.singletonList(solo));
        assertEquals(Collections.singleton(101L), ids);
    }

    // ── fixtures ──────────────────────────────────────────────────────────────

    private static VulnerabilityDTO vuln(Long id, String conclusion) {
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(id);
        vuln.setProjectId(56L);
        vuln.setType("sql_injection");
        vuln.setFile("Mapper.java");
        vuln.setAiAuditConclusion(conclusion);
        return vuln;
    }

    private static VulnerabilityAuditPath path(Long id, String conclusion) {
        VulnerabilityAuditPath path = new VulnerabilityAuditPath();
        path.setId(id);
        path.setVulnerabilityId(101L);
        path.setProjectId(56L);
        path.setPathIndex(1);
        path.setPathKeyHash("hash-" + id);
        path.setStatus("saved");
        path.setAiAuditConclusion(conclusion);
        path.setAiAuditResult(conclusion);
        path.setActive(true);
        return path;
    }
}
