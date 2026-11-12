package com.codeaudit.code_audit_backend.analysis.plan;

import com.codeaudit.code_audit_backend.model.AuditPlanEntity;
import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import com.codeaudit.code_audit_backend.repository.AuditPlanRepository;
import com.codeaudit.code_audit_backend.repository.AuditPlanUnitRepository;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * S6/TODO-074 深接线：审计计划服务——计划持久化 + loadOrMerge 语义
 * （沿用未完结计划则增量合并新 mandatory 单元）+ 单元状态推进 + INV-1 批末守门。
 * <p>
 * v1 单元源：SAST_FINDING（调用方按其缺陷清单构建，兼容模式 SAST_ONLY 即现状清单的
 * 计划化表达）+ ENTRYPOINT（STRUCTURED 模式且 Neo4j 在场时从 ∪ 图 EntryPoint 读取）；
 * TRUST_BOUNDARY/CALLGRAPH_NEIGHBORHOOD/HIGH_RISK/INCREMENTAL_DIFF 源随配置化入口后续接线。
 */
@Slf4j
@Service
public class AuditPlanService {

    public static final String STATUS_RUNNING = "RUNNING";
    public static final String STATUS_COMPLETED = "COMPLETED";
    public static final String MODE_SAST_ONLY = "SAST_ONLY";
    public static final String MODE_STRUCTURED = "STRUCTURED";

    private static final String ENTRYPOINT_CYPHER =
            "MATCH (e:EntryPoint)-[:EXPOSES]->(m:Method) "
                    + "RETURN m.key AS methodKey, m.logicalId AS logicalId, e.type AS type, e.ref AS ref "
                    + "LIMIT 500";

    private final AuditPlanRepository planRepository;
    private final AuditPlanUnitRepository unitRepository;
    private final ObjectMapper objectMapper;
    private final Neo4jService neo4jService;
    private final HighRiskHeuristicSource highRiskSource;
    private final IncrementalDiffSource incrementalDiffSource;

    public AuditPlanService(AuditPlanRepository planRepository,
                            AuditPlanUnitRepository unitRepository,
                            ObjectMapper objectMapper,
                            @Autowired(required = false) Neo4jService neo4jService,
                            @Autowired(required = false) HighRiskHeuristicSource highRiskSource,
                            @Autowired(required = false) IncrementalDiffSource incrementalDiffSource) {
        this.planRepository = planRepository;
        this.unitRepository = unitRepository;
        this.objectMapper = objectMapper;
        this.neo4jService = neo4jService;
        this.highRiskSource = highRiskSource;
        this.incrementalDiffSource = incrementalDiffSource;
    }

    /**
     * loadOrMerge：存在未完结（RUNNING）计划 → 合并新单元（既有单元状态保留，
     * 新 mandatory 单元增量并入——扫描后新 finding 不漏 INV-1 义务）；否则新建。
     *
     * @param sastUnits SAST finding 单元（兼容与结构模式都有；空则计划为空）
     * @return planId（null 当持久层缺席）
     */
    @Transactional
    public Long beginOrMerge(Long projectId, String scene, String mode,
                             List<AuditPlanUnit> sastUnits) {
        return beginOrMerge(projectId, scene, mode, sastUnits, null, null);
    }

    /**
     * S6 全量源版本：SAST 必选 + ENTRYPOINT（Neo4j）+ HIGH_RISK（文件系统扫描）
     * + INCREMENTAL_DIFF（增量变更文件）。
     * @param projectDir 项目解压根目录（HIGH_RISK 源；null 跳过该源）
     * @param diffFiles 增量变更文件列表（INCREMENTAL_DIFF 源；null/空跳过）
     */
    @Transactional
    public Long beginOrMerge(Long projectId, String scene, String mode,
                             List<AuditPlanUnit> sastUnits,
                             String projectDir, List<String> diffFiles) {
        if (planRepository == null) {
            return null;
        }
        List<AuditPlanUnit> sources = new ArrayList<AuditPlanUnit>();
        if (sastUnits != null) {
            sources.addAll(sastUnits);
        }
        if (MODE_STRUCTURED.equals(mode)) {
            sources.addAll(entryPointUnits(projectId));
            // S6：HIGH_RISK_HEURISTIC 源（文件系统扫描，v1 以关键词+文件大小做 churn 代理）
            if (highRiskSource != null && projectDir != null) {
                try {
                    sources.addAll(highRiskSource.scan(projectDir, 100));
                } catch (Exception e) {
                    log.warn("HIGH_RISK 源扫描失败（跳过该源）projectId={}: {}", projectId, e.getMessage());
                }
            }
            // S6+S7：INCREMENTAL_DIFF 源（增量变更文件，DIFF_ONLY 深度档）
            if (incrementalDiffSource != null && diffFiles != null && !diffFiles.isEmpty()) {
                try {
                    sources.addAll(incrementalDiffSource.build(diffFiles, 200));
                } catch (Exception e) {
                    log.warn("INCREMENTAL_DIFF 源构建失败（跳过该源）projectId={}: {}", projectId, e.getMessage());
                }
            }
        }
        AuditPlan plan = AuditPlanSynthesizer.synthesize(projectId, scene, mode, sources, 0);

        AuditPlanEntity entity = planRepository
                .findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(projectId, scene, STATUS_RUNNING)
                .orElse(null);
        boolean reused = entity != null;
        if (entity == null) {
            entity = new AuditPlanEntity();
            entity.setProjectId(projectId);
            entity.setScene(scene);
            entity.setMode(mode);
            entity.setStatus(STATUS_RUNNING);
        }
        entity.setTotalBeforeCap(Integer.valueOf(plan.getTotalBeforeCap()));
        entity.setTruncated(Boolean.valueOf(plan.isTruncated()));
        entity.setMandatoryCount(Integer.valueOf(plan.mandatoryCount()));
        entity = planRepository.save(entity);

        // 合并语义：unitKey 已存在 → 保留既有状态；新单元写入（多源 origins 归并）
        for (AuditPlanUnit unit : plan.getUnits()) {
            AuditPlanUnitEntity existing = unitRepository.findByPlanIdAndUnitKey(entity.getId(), unit.getUnitKey())
                    .orElse(null);
            if (existing != null) {
                mergeOrigins(existing, unit);
                unitRepository.save(existing);
            } else {
                unitRepository.save(toUnitEntity(entity.getId(), unit));
            }
        }
        log.info("审计计划{} projectId={} planId={} mode={} units={} mandatory={}",
                reused ? "合并" : "新建", projectId, entity.getId(), mode,
                plan.getUnits().size(), plan.mandatoryCount());
        return entity.getId();
    }

    /** 单元状态推进（AUDITED / SKIPPED / DISPATCHED）。 */
    @Transactional
    public void markUnit(Long planId, String unitKey, AuditPlanUnit.UnitStatus status) {
        if (planId == null || !StringUtils.hasText(unitKey) || status == null) {
            return;
        }
        unitRepository.findByPlanIdAndUnitKey(planId, unitKey).ifPresent(unit -> {
            unit.setStatus(status.name());
            unitRepository.save(unit);
        });
    }

    /**
     * 待派发的非 SAST 计划单元（scope 通道：ENTRYPOINT 优先，其次 HIGH_RISK，
     * 再 INCREMENTAL_DIFF/LLM_FINDING）——PENDING 且非 mandatory，按来源偏好与
     * ID 序截取 limit 个。LLM_FINDING 单元（巡检发现）仍交由主轨互证复核，
     * 此处不重复派发。
     */
    public List<AuditPlanUnitEntity> pendingScopeUnits(Long planId, int limit) {
        List<AuditPlanUnitEntity> pending = new ArrayList<AuditPlanUnitEntity>();
        if (planId == null || limit <= 0) {
            return pending;
        }
        for (AuditPlanUnitEntity unit : unitRepository.findByPlanIdOrderByIdAsc(planId)) {
            if (unit.isMandatory()) {
                continue;
            }
            if (unit.getStatus() != null
                    && !AuditPlanUnit.UnitStatus.PENDING.name().equals(unit.getStatus())) {
                continue;
            }
            if (containsOrigin(unit.getOrigins(), AuditPlanOrigin.LLM_FINDING)
                    && !containsOrigin(unit.getOrigins(), AuditPlanOrigin.ENTRYPOINT)
                    && !containsOrigin(unit.getOrigins(), AuditPlanOrigin.HIGH_RISK_HEURISTIC)) {
                continue;
            }
            pending.add(unit);
        }
        pending.sort((a, b) -> Integer.compare(scopeOriginRank(b.getOrigins()), scopeOriginRank(a.getOrigins())));
        return pending.size() > limit ? new ArrayList<AuditPlanUnitEntity>(pending.subList(0, limit)) : pending;
    }

    private static boolean containsOrigin(String origins, AuditPlanOrigin origin) {
        if (origins == null || origins.isEmpty()) {
            return false;
        }
        for (String part : origins.split(",")) {
            if (origin.name().equals(part.trim())) {
                return true;
            }
        }
        return false;
    }

    private static int scopeOriginRank(String origins) {
        if (containsOrigin(origins, AuditPlanOrigin.ENTRYPOINT)) {
            return 3;
        }
        if (containsOrigin(origins, AuditPlanOrigin.HIGH_RISK_HEURISTIC)) {
            return 2;
        }
        if (containsOrigin(origins, AuditPlanOrigin.INCREMENTAL_DIFF)) {
            return 1;
        }
        return 0;
    }

    /** 计划完结。 */
    @Transactional
    public void complete(Long planId) {
        if (planId == null) {
            return;
        }
        planRepository.findById(planId).ifPresent(plan -> {
            plan.setStatus(STATUS_COMPLETED);
            planRepository.save(plan);
        });
    }

    /** INV-1 批末守门：mandatory 单元缺处置（非 AUDITED/SKIPPED）的 unitKey 清单。 */
    public List<String> mandatoryMissing(Long planId) {
        List<String> missing = new ArrayList<String>();
        if (planId == null) {
            return missing;
        }
        for (AuditPlanUnitEntity unit : unitRepository.findByPlanIdAndMandatoryTrue(planId)) {
            if (!AuditPlanUnit.UnitStatus.AUDITED.name().equals(unit.getStatus())
                    && !AuditPlanUnit.UnitStatus.SKIPPED.name().equals(unit.getStatus())) {
                missing.add(unit.getUnitKey());
            }
        }
        return missing;
    }

    public double mandatoryDispositionRate(Long planId) {
        List<String> missing = mandatoryMissing(planId);
        if (missing.isEmpty()) {
            return 1.0;
        }
        int total = unitRepository.findByPlanIdAndMandatoryTrue(planId).size();
        return total == 0 ? 1.0 : (double) (total - missing.size()) / total;
    }

    /** ENTRYPOINT 源（STRUCTURED 模式）：∪ 图 EntryPoint → EXPOSES → Method。 */
    private List<AuditPlanUnit> entryPointUnits(Long projectId) {
        List<AuditPlanUnit> units = new ArrayList<AuditPlanUnit>();
        if (neo4jService == null) {
            return units;
        }
        try {
            List<Map<String, Object>> rows = neo4jService.executeQuery(ENTRYPOINT_CYPHER);
            if (rows == null) {
                return units;
            }
            for (Map<String, Object> row : rows) {
                Object key = row.get("methodKey") != null ? row.get("methodKey") : row.get("logicalId");
                if (key == null || String.valueOf(key).trim().isEmpty()) {
                    continue;
                }
                List<String> evidence = new ArrayList<String>();
                evidence.add("entry:" + (row.get("type") != null ? row.get("type") : "?")
                        + (row.get("ref") != null ? ":" + row.get("ref") : ""));
                units.add(AuditPlanUnit.of(String.valueOf(key), AuditPlanOrigin.ENTRYPOINT,
                        0.6, evidence));
            }
        } catch (Exception e) {
            log.warn("ENTRYPOINT 计划源读取失败（跳过该源）projectId={}: {}", projectId, e.getMessage());
        }
        return units;
    }

    private static void mergeOrigins(AuditPlanUnitEntity existing, AuditPlanUnit incoming) {
        String current = existing.getOrigins() == null ? "" : existing.getOrigins();
        StringBuilder merged = new StringBuilder(current);
        for (AuditPlanOrigin origin : incoming.getOrigins()) {
            String name = origin.name();
            boolean present = false;
            for (String part : current.split(",")) {
                if (name.equals(part.trim())) {
                    present = true;
                    break;
                }
            }
            if (!present) {
                if (merged.length() > 0) {
                    merged.append(',');
                }
                merged.append(name);
            }
        }
        existing.setOrigins(merged.toString());
        if (incoming.isMandatory()) {
            existing.setMandatory(true);
        }
        if (incoming.getPriority() > (existing.getPriority() == null ? 0 : existing.getPriority())) {
            existing.setPriority(Double.valueOf(incoming.getPriority()));
        }
    }

    private AuditPlanUnitEntity toUnitEntity(Long planId, AuditPlanUnit unit) {
        AuditPlanUnitEntity entity = new AuditPlanUnitEntity();
        entity.setPlanId(planId);
        entity.setUnitKey(unit.getUnitKey());
        entity.setOrigins(joinOrigins(unit));
        entity.setMandatory(unit.isMandatory());
        entity.setPriority(Double.valueOf(unit.getPriority()));
        entity.setDepth(resolveDepth(unit));
        entity.setStatus(AuditPlanUnit.UnitStatus.PENDING.name());
        try {
            entity.setEvidenceJson(unit.getEvidenceRefs() == null ? null
                    : objectMapper.writeValueAsString(unit.getEvidenceRefs()));
        } catch (Exception e) {
            entity.setEvidenceJson(null);
        }
        return entity;
    }

    /**
     * S7/TODO-075：RiskScorePolicy 分层决定 depth 落库——mandatory 恒 DEEP（INV-1 义务
     * 优先于预算）、增量 diff 恒 DIFF_ONLY、其余按 riskScore 阈值（v1 以 priority 为
     * 严重度因子载体，显式因子接线随 scope_audit 场景）。
     */
    private static String resolveDepth(AuditPlanUnit unit) {
        boolean diffOnly = unit.getOrigins() != null
                && unit.getOrigins().contains(AuditPlanOrigin.INCREMENTAL_DIFF);
        return new RiskScorePolicy().decideDepth(unit.getPriority(), unit.isMandatory(), diffOnly).name();
    }

    private static String joinOrigins(AuditPlanUnit unit) {
        StringBuilder sb = new StringBuilder();
        for (AuditPlanOrigin origin : unit.getOrigins()) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(origin.name());
        }
        return sb.toString();
    }
}
