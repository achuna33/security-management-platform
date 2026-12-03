package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;

import java.util.concurrent.ConcurrentHashMap;

@Slf4j
@Service
@RequiredArgsConstructor
public class FindingBackfillService {

    /** 台账 (project_id, fingerprint) 唯一键；巡检发现并发入库时撞的就是它。 */
    static final String FINDING_UNIQUE_KEY = "uk_pf_project_fp";

    private final FindingMergeService findingMergeService;
    private final AuditTaskRepository auditTaskRepository;
    private final VulnNumberAssignService vulnNumberAssignService;

    /**
     * 项目级回填锁：同一项目同一时刻只允许一个回填在跑，后来的等待——等到锁时台账已由先到者建好，
     * needsLink / needsPatrolMerge 都为假，直接得到「无需回填」的结果（等价于复用先到者的结果）。
     *
     * <p><b>单机语义</b>：ConcurrentHashMap + synchronized 只在单个 JVM 内互斥。<b>多实例部署下不保证</b>——
     * 两个实例仍可能同时回填同一项目，那时的唯一键冲突由 {@link #mergePatrolToleratingConflict} 兜底
     * （按已存在处理、不 500），但两次回填各自上报的计数可能各占一部分。需要跨实例互斥时改用库级锁或分布式锁。</p>
     *
     * <p>背景：前端开发模式下挂载副作用连跑两次，两个回填并发新建同一批台账，其中一个撞
     * {@code project_findings.uk_pf_project_fp} 返回 500。</p>
     * 锁对象按项目常驻（条目数以项目数为上界），不回收：回填是低频操作，回收反而会引入竞态。
     */
    private final ConcurrentHashMap<Long, Object> projectLocks = new ConcurrentHashMap<Long, Object>();

    public FindingMergeResult backfillProject(Long projectId, Long taskId) {
        if (projectId == null) {
            return doBackfill(projectId, taskId);
        }
        Object lock = projectLocks.computeIfAbsent(projectId, id -> new Object());
        synchronized (lock) {
            return doBackfill(projectId, taskId);
        }
    }

    private FindingMergeResult doBackfill(Long projectId, Long taskId) {
        Long resolvedTaskId = taskId;
        if (resolvedTaskId == null) {
            // SCAN 口径（TODO-114）：对话快照任务不作为默认回填任务
            resolvedTaskId = auditTaskRepository
                    .findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                            projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN)
                    .map(AuditTask::getId)
                    .orElse(null);
        }
        // 回填只做关联，不做任何状态流转：历史任务的快照可能已被覆盖清理、当时的扫描可能不完整，
        // 都不满足缺席推断的前提。此前这里复用带自动关闭/回归重开的 mergeTask——打开看板即对选中
        // 任务回填，等于用一份不可信（甚至为空）的快照去改写整个项目的台账。
        // 任务快照全部已关联时直接跳过（看板每次打开都会触发回填）。
        FindingMergeResult result = resolvedTaskId != null && findingMergeService.needsLink(resolvedTaskId)
                ? findingMergeService.linkTaskSnapshot(projectId, resolvedTaskId)
                : FindingMergeResult.builder()
                        .absenceInferenceApplied(false)
                        .guardReasons(java.util.Collections.singletonList("link_only"))
                        .build();
        // TODO-192：巡检行（kind='llm'）与扫描任务无关，随回填一并合并——
        // 看板手动「同步」不漏巡检发现
        FindingMergeResult patrol = mergePatrolToleratingConflict(projectId);
        if (patrol != null && (patrol.getCreated() > 0 || patrol.getLinked() > 0)) {
            result = FindingMergeResult.builder()
                    .created(result.getCreated() + patrol.getCreated())
                    .linked(result.getLinked() + patrol.getLinked())
                    .regressed(result.getRegressed() + patrol.getRegressed())
                    .sastCount(result.getSastCount())
                    .scaCount(result.getScaCount())
                    // 回填从不做缺席推断
                    .absenceInferenceApplied(false)
                    .guardReasons(result.getGuardReasons())
                    .build();
        }
        vulnNumberAssignService.backfillProject(projectId);
        return result;
    }

    /**
     * 巡检发现合并，撞台账唯一键时按「已存在」处理而不是让接口 500。
     *
     * <p>合并是「先查指纹、查不到再新建」，两个并发回填（多实例部署，或本项目锁之外的入口）会同时查不到、
     * 同时插入，后提交的一方撞 {@code uk_pf_project_fp}。能撞键说明另一方已经提交：这里的整个事务已回滚，
     * 重跑一遍即按已存在的台账关联。重跑仍撞键（又有并发在写）则放弃本次巡检合并——台账不会少，
     * 下次回填或巡检收尾会补上。</p>
     *
     * <p>只认这一个键的冲突：其它完整性违例（列超长、非空约束等）是真实故障，照常抛出。</p>
     */
    private FindingMergeResult mergePatrolToleratingConflict(Long projectId) {
        try {
            return findingMergeService.mergePatrolFindings(projectId);
        } catch (DataIntegrityViolationException ex) {
            if (!isFindingUniqueKeyConflict(ex)) {
                throw ex;
            }
            log.warn("巡检发现合并撞台账唯一键（并发回填），按已存在处理并重试一次 projectId={}: {}",
                    projectId, ex.getMostSpecificCause().getMessage());
            try {
                return findingMergeService.mergePatrolFindings(projectId);
            } catch (DataIntegrityViolationException again) {
                if (!isFindingUniqueKeyConflict(again)) {
                    throw again;
                }
                log.warn("巡检发现合并重试仍撞台账唯一键，放弃本次合并（下次回填补齐） projectId={}", projectId);
                return FindingMergeResult.builder().build();
            }
        }
    }

    /** 沿因果链找 MySQL 唯一键冲突报文：Duplicate entry '…' for key 'uk_pf_project_fp'（或显式带约束名）。 */
    static boolean isFindingUniqueKeyConflict(DataIntegrityViolationException ex) {
        Throwable cause = ex;
        for (int depth = 0; cause != null && depth < 16; depth++) {
            String message = cause.getMessage();
            if (message != null && message.contains(FINDING_UNIQUE_KEY)) {
                return true;
            }
            cause = cause.getCause();
        }
        return false;
    }
}
