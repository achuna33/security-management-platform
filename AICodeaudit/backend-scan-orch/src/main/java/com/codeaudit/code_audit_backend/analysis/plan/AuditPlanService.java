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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.TreeMap;
import java.util.Arrays;
import java.time.LocalDateTime;
import java.nio.charset.StandardCharsets;
import com.codeaudit.code_audit_backend.audit.ai.evidence.*;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.model.AuditUnitAssessmentEntity;
import com.codeaudit.code_audit_backend.repository.AuditEvidenceSnapshotRepository;
import com.codeaudit.code_audit_backend.repository.AuditUnitAssessmentRepository;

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

    /**
     * TODO-227 / W3（INV-P6）：按项目过滤且过滤先于 LIMIT。此前无项目条件、LIMIT 500 先截断——
     * 多项目共库时其他项目的入口占满名额并混入本项目的审计计划（实测 108 个外来单元）。
     */
    private static final String ENTRYPOINT_CYPHER =
            "MATCH (e:EntryPoint)-[:EXPOSES]->(m:Method) "
                    + "WHERE m.projectId = $projectId "
                    + "RETURN m.key AS methodKey, m.logicalId AS logicalId, e.type AS type, e.ref AS ref "
                    + "LIMIT 500";

    private final AuditPlanRepository planRepository;
    private final AuditPlanUnitRepository unitRepository;
    private final ObjectMapper objectMapper;
    private final Neo4jService neo4jService;
    private final HighRiskHeuristicSource highRiskSource;
    private final IncrementalDiffSource incrementalDiffSource;

    @Autowired(required = false)
    private AuditEvidenceSnapshotRepository snapshotRepository;
    @Autowired(required = false)
    private AuditUnitAssessmentRepository assessmentRepository;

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
            if (unit.getV2ExecutionState() != null) {
                throw new IllegalStateException("V2_UNIT_REQUIRES_LEASE");
            }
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
            if (Integer.valueOf(2).equals(plan.getContractVersion())) {
                throw new IllegalStateException("V2_PLAN_REQUIRES_EXPLICIT_CLOSURE");
            }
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

    /**
     * 2026-12-04（批次 #229 实例）：未完结计划中滞留非终态的 mandatory SAST 缺陷 ID
     * （INV-1 债务清单）。批次候选筛选前查询——这些缺陷的行内结论多为失败路径聚合出的
     * 「需要人工复核」，skipAudited=true 的常规入口会永久排除它们，导致计划无法收口
     * （守门毒丸）。查找口径与 {@link #beginOrMerge} 的 loadOrMerge 一致（同项目+场景
     * 最新 RUNNING 计划）；无运行中计划返回空表。
     */
    public List<Long> pendingMandatoryVulnDefectIds(Long projectId, String scene) {
        if (projectId == null || !StringUtils.hasText(scene)) {
            return Collections.emptyList();
        }
        AuditPlanEntity plan = planRepository
                .findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(projectId, scene, STATUS_RUNNING)
                .orElse(null);
        if (plan == null) {
            return Collections.emptyList();
        }
        List<Long> defectIds = new ArrayList<Long>();
        for (String unitKey : mandatoryMissing(plan.getId())) {
            if (unitKey != null && unitKey.startsWith("vuln:")) {
                try {
                    defectIds.add(Long.parseLong(unitKey.substring("vuln:".length())));
                } catch (NumberFormatException ignored) {
                    // 非 defect 型 unitKey（scope 通道）不参与候选补录
                }
            }
        }
        return defectIds;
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
            Map<String, Object> parameters = new HashMap<String, Object>();
            parameters.put("projectId", projectId);
            List<Map<String, Object>> rows = neo4jService.executeQuery(ENTRYPOINT_CYPHER, parameters);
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

    @Transactional
    public Long beginOrResume(AuditRunContext context, String scene, List<AuditPlanUnit> units) {
        String fingerprint = context.fingerprint();
        if (units == null || units.size() > AuditPlanLimits.MAX_V2_PLAN_UNITS || !StringUtils.hasText(scene)
                || snapshotRepository == null || assessmentRepository == null) {
            throw new IllegalArgumentException("INVALID_V2_PLAN");
        }
        AuditEvidenceSnapshot snapshot = snapshotRepository.findByIdAndProjectIdAndState(
                context.getSnapshotId(), context.getProjectId(), "READY")
                .orElseThrow(() -> new IllegalArgumentException("SNAPSHOT_NOT_FOUND"));
        if (!context.getArtifactSha256().equals(snapshot.getArtifactSha256())
                || !context.getArtifactRef().equals(snapshot.getArtifactRef())
                || !context.getFactsDigest().equals(snapshot.getFactsDigest())
                || !context.getInventoryVersion().equals(snapshot.getInventoryVersion())
                || !context.getExtractorVersion().equals(snapshot.getExtractorVersion())) {
            throw new IllegalArgumentException("SNAPSHOT_CONTEXT_MISMATCH");
        }
        Map<String, Object> definitions = new TreeMap<String, Object>();
        for (AuditPlanUnit unit : units) {
            if (unit == null || !StringUtils.hasText(unit.getUnitKey()) || unit.getUnitKey().length() > 512
                    || definitions.containsKey(unit.getUnitKey())) {
                throw new IllegalArgumentException("INVALID_V2_UNIT");
            }
            Map<String, Object> definition = new TreeMap<String, Object>();
            definition.put("evidenceRefs", unit.getEvidenceRefs());
            definition.put("origins", unit.getOrigins());
            definition.put("mandatory", unit.isMandatory());
            definition.put("priority", unit.getPriority());
            if (unit.getScopeDefinition() != null) {
                unit.getScopeDefinition().validate(context.getSnapshotId());
                if (!unit.getUnitKey().equals(unit.getScopeDefinition().unitKey())) {
                    throw new IllegalArgumentException("FLOW_SCOPE_KEY_MISMATCH");
                }
                definition.put("scopeDefinition", unit.getScopeDefinition());
            }
            definitions.put(unit.getUnitKey(), definition);
        }
        String scopeDigest = AuditRunContext.digest(definitions);
        AuditPlanEntity plan = planRepository.findByProjectIdAndOwnerKindAndOwnerIdAndContractVersion(
                context.getProjectId(), context.getOwnerKind(), context.getOwnerId(), 2).orElse(null);
        if (plan != null) {
            assertBinding(plan, context, fingerprint);
            try {
                if (!scopeDigest.equals(objectMapper.readTree(plan.getManifestJson())
                        .path("unitDefinitionsDigest").asText())) {
                    throw new IllegalArgumentException("SCOPE_CHANGED_NEW_OWNER_REQUIRED");
                }
            } catch (java.io.IOException exception) {
                throw new IllegalStateException("PLAN_MANIFEST_INVALID", exception);
            }
            context.setPlanId(plan.getId());
            return plan.getId();
        }
        plan = new AuditPlanEntity();
        plan.setProjectId(context.getProjectId());
        plan.setOwnerKind(context.getOwnerKind());
        plan.setOwnerId(context.getOwnerId());
        plan.setContractVersion(2);
        plan.setSnapshotId(context.getSnapshotId());
        plan.setRunFingerprint(fingerprint);
        plan.setScene(scene);
        plan.setMode(MODE_STRUCTURED);
        plan.setStatus(STATUS_RUNNING);
        plan.setTotalBeforeCap(units.size());
        plan.setTruncated(false);
        plan.setMandatoryCount((int) units.stream().filter(AuditPlanUnit::isMandatory).count());
        Map<String, Object> manifest = new TreeMap<String, Object>();
        manifest.put("runContext", context);
        manifest.put("unitDefinitionsDigest", scopeDigest);
        Map<String, String> scopeHashes = new TreeMap<String, String>();
        for (Map.Entry<String, Object> definition : definitions.entrySet()) {
            scopeHashes.put(definition.getKey(), AuditRunContext.digest(
                    objectMapper.convertValue(definition.getValue(), Object.class)));
        }
        manifest.put("unitScopeDigests", scopeHashes);
        plan.setManifestJson(json(manifest));
        plan = planRepository.saveAndFlush(plan);
        context.setPlanId(plan.getId());
        for (AuditPlanUnit definition : units) {
            AuditPlanUnitEntity unit = toUnitEntity(plan.getId(), definition);
            unit.setUnitKeyHash(SourceEvidenceBundle.sha256(definition.getUnitKey().getBytes(StandardCharsets.UTF_8)));
            unit.setScopeJson(json(definitions.get(definition.getUnitKey())));
            unit.setV2ExecutionState("PENDING");
            unit.setSemanticCoverage("OPEN");
            unit.setAttemptNo(0);
            unit.setLeaseEpoch(0L);
            unitRepository.save(unit);
        }
        return plan.getId();
    }

    @Transactional
    public Optional<AuditUnitLease> claim(AuditRunContext context, Long unitId, String leaseOwner,
            int leaseSeconds, int wallSeconds, int maxAttempts) {
        requirePlan(context);
        if (!StringUtils.hasText(leaseOwner) || leaseOwner.length() > 128 || leaseSeconds < 1
                || wallSeconds < leaseSeconds || wallSeconds > 3600 || maxAttempts < 1 || maxAttempts > 10) {
            throw new IllegalArgumentException("INVALID_LEASE_POLICY");
        }
        AuditPlanUnitEntity unit = unitRepository.findById(unitId).orElse(null);
        if (unit == null || !context.getPlanId().equals(unit.getPlanId()) || unit.getV2ExecutionState() == null) {
            throw new IllegalArgumentException("UNIT_NOT_FOUND");
        }
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime until = now.plusSeconds(leaseSeconds);
        LocalDateTime deadline = now.plusSeconds(wallSeconds);
        int claimed = unitRepository.claimV2(context.getPlanId(), unitId, unit.getVersion(), leaseOwner,
                now, until, deadline, maxAttempts);
        if (claimed != 1) {
            return Optional.empty();
        }
        AuditUnitLease lease = new AuditUnitLease();
        lease.setProjectId(context.getProjectId());
        lease.setPlanId(context.getPlanId());
        lease.setPlanUnitId(unitId);
        lease.setUnitKey(unit.getUnitKey());
        lease.setRunFingerprint(context.fingerprint());
        lease.setLeaseOwner(leaseOwner);
        lease.setLeaseEpoch((unit.getLeaseEpoch() == null ? 0 : unit.getLeaseEpoch()) + 1);
        lease.setAttemptNo((unit.getAttemptNo() == null ? 0 : unit.getAttemptNo()) + 1);
        lease.setPreviousAssessmentId(unit.getCurrentAssessmentId());
        lease.setLeaseUntil(until);
        lease.setAttemptDeadline(deadline);
        return Optional.of(lease);
    }

    @Transactional(readOnly = true)
    public com.codeaudit.code_audit_backend.audit.ai.evidence.AuditScopeDefinition frozenScope(
            AuditRunContext context, Long unitId, String unitKey) {
        AuditPlanEntity plan = planRepository.findById(context.getPlanId())
                .orElseThrow(() -> new IllegalArgumentException("PLAN_NOT_FOUND"));
        assertBinding(plan, context, context.fingerprint());
        AuditPlanUnitEntity unit = unitRepository.findById(unitId)
                .orElseThrow(() -> new IllegalArgumentException("UNIT_NOT_FOUND"));
        if (!plan.getId().equals(unit.getPlanId()) || !unitKey.equals(unit.getUnitKey())) {
            throw new IllegalArgumentException("FLOW_SCOPE_BINDING_MISMATCH");
        }
        try {
            com.fasterxml.jackson.databind.JsonNode definition = objectMapper.readTree(unit.getScopeJson());
            String expected = objectMapper.readTree(plan.getManifestJson()).path("unitScopeDigests").path(unitKey).asText();
            if (expected.isEmpty() || !expected.equals(AuditRunContext.digest(objectMapper.convertValue(definition, Object.class)))) {
                throw new IllegalArgumentException("FLOW_SCOPE_CHANGED");
            }
            com.codeaudit.code_audit_backend.audit.ai.evidence.AuditScopeDefinition scope = objectMapper.treeToValue(
                    definition.path("scopeDefinition"), com.codeaudit.code_audit_backend.audit.ai.evidence.AuditScopeDefinition.class);
            scope.validate(context.getSnapshotId());
            if (!unitKey.equals(scope.unitKey())) throw new IllegalArgumentException("FLOW_SCOPE_KEY_MISMATCH");
            return scope;
        } catch (java.io.IOException | NullPointerException exception) {
            throw new IllegalArgumentException("FLOW_SCOPE_INVALID", exception);
        }
    }

    @Transactional
    public boolean renew(AuditRunContext context, AuditUnitLease lease, int leaseSeconds) {
        requirePlan(context);
        if (leaseSeconds < 1 || leaseSeconds > 3600) {
            throw new IllegalArgumentException("INVALID_LEASE_POLICY");
        }
        AuditPlanUnitEntity unit = unitRepository.lockUnit(context.getPlanId(), lease.getPlanUnitId())
                .orElseThrow(() -> new IllegalArgumentException("UNIT_NOT_FOUND"));
        LocalDateTime now = LocalDateTime.now();
        if (!leaseMatches(context, unit, lease) || unit.getLeaseUntil() == null
                || !unit.getLeaseUntil().isAfter(now) || !unit.getAttemptDeadline().isAfter(now)) {
            return false;
        }
        LocalDateTime until = now.plusSeconds(leaseSeconds);
        unit.setLeaseUntil(until.isBefore(unit.getAttemptDeadline()) ? until : unit.getAttemptDeadline());
        unitRepository.saveAndFlush(unit);
        lease.setLeaseUntil(unit.getLeaseUntil());
        return true;
    }

    @Transactional
    public Long finish(AuditRunContext context, AuditUnitLease lease, AuditUnitAssessment assessment) {
        requirePlan(context);
        if (lease == null || assessment == null) {
            throw new IllegalArgumentException("INVALID_ASSESSMENT_SUBMISSION");
        }
        AuditPlanUnitEntity unit = unitRepository.lockUnit(context.getPlanId(), lease.getPlanUnitId())
                .orElseThrow(() -> new IllegalArgumentException("UNIT_NOT_FOUND"));
        String content = json(assessment);
        String key = AuditRunContext.digest(Arrays.asList(unit.getId(), lease.getAttemptNo(),
                context.fingerprint(), content));
        Optional<AuditUnitAssessmentEntity> previous = assessmentRepository.findByPlanUnitIdAndAttemptNo(
                unit.getId(), lease.getAttemptNo());
        if (previous.isPresent()) {
            if (key.equals(previous.get().getAssessmentKey()) && unit.getCurrentAssessmentId() != null
                    && unit.getCurrentAssessmentId().equals(previous.get().getId())) {
                return previous.get().getId();
            }
            throw new IllegalStateException("ASSESSMENT_ATTEMPT_CONFLICT");
        }
        if (!leaseMatches(context, unit, lease) || unit.getLeaseUntil() == null
                || !java.util.Objects.equals(unit.getCurrentAssessmentId(), lease.getPreviousAssessmentId())
                || !unit.getLeaseUntil().isAfter(LocalDateTime.now())
                || assessment == null || assessment.getContractVersion() != 2
                || !unit.getId().equals(assessment.getPlanUnitId())
                || assessment.getAttemptNo() != lease.getAttemptNo()
                || !context.fingerprint().equals(assessment.getRunFingerprint())
                || !unit.getUnitKey().equals(assessment.getScope())
                || !StringUtils.hasText(assessment.getValidatorVersion())
                || assessment.getExecutionState() == null || assessment.getSemanticCoverage() == null
                || assessment.getExecutionState() == AuditUnitAssessment.ExecutionState.PENDING
                || assessment.getExecutionState() == AuditUnitAssessment.ExecutionState.RUNNING
                || content.length() > 4 * 1024 * 1024
                || assessment.getTokensIn() < 0 || assessment.getTokensOut() < 0
                || assessment.getLlmCalls() < 0 || assessment.getToolCalls() < 0 || assessment.getDurationMs() < 0) {
            throw new IllegalStateException("STALE_LEASE_OR_INVALID_ASSESSMENT");
        }
        return persistV2Assessment(context, unit, assessment, content, key);
    }

    @Transactional
    public Optional<AuditUnitAssessment> currentAssessment(AuditRunContext context, Long unitId) {
        requirePlan(context);
        AuditPlanUnitEntity unit = unitRepository.findById(unitId)
                .filter(record -> context.getPlanId().equals(record.getPlanId()))
                .orElseThrow(() -> new IllegalArgumentException("UNIT_NOT_FOUND"));
        if (unit.getCurrentAssessmentId() == null) return Optional.empty();
        AuditUnitAssessmentEntity record = assessmentRepository.findById(unit.getCurrentAssessmentId())
                .filter(candidate -> context.getProjectId().equals(candidate.getProjectId())
                        && context.getPlanId().equals(candidate.getPlanId())
                        && unitId.equals(candidate.getPlanUnitId())
                        && context.fingerprint().equals(candidate.getRunFingerprint()))
                .orElseThrow(() -> new IllegalStateException("CURRENT_ASSESSMENT_BINDING_INVALID"));
        try {
            AuditUnitAssessment result = objectMapper.readValue(record.getAssessmentJson(), AuditUnitAssessment.class);
            if (result.getContractVersion() != 2 || !context.fingerprint().equals(result.getRunFingerprint())
                    || !unitId.equals(result.getPlanUnitId()) || !unit.getUnitKey().equals(result.getScope())
                    || result.getAttemptNo() != record.getAttemptNo()) {
                throw new IllegalStateException("CURRENT_ASSESSMENT_BINDING_INVALID");
            }
            result.setAssessmentId(record.getId());
            return Optional.of(result);
        } catch (java.io.IOException exception) {
            throw new IllegalStateException("CURRENT_ASSESSMENT_INVALID", exception);
        }
    }

    @Transactional
    public Optional<Long> blockExhaustedV2(AuditRunContext context, Long unitId, int maxAttempts) {
        if (maxAttempts < 1 || maxAttempts > 10) throw new IllegalArgumentException("INVALID_ATTEMPT_LIMIT");
        AuditPlanEntity plan = planRepository.lockForCancellation(context.getPlanId())
                .orElseThrow(() -> new IllegalArgumentException("PLAN_NOT_FOUND"));
        assertBinding(plan, context, context.fingerprint());
        if (!STATUS_RUNNING.equals(plan.getStatus())) return Optional.empty();
        AuditPlanUnitEntity unit = unitRepository.lockUnit(context.getPlanId(), unitId)
                .orElseThrow(() -> new IllegalArgumentException("UNIT_NOT_FOUND"));
        if (unit.getCurrentAssessmentId() != null && !"RUNNING".equals(unit.getV2ExecutionState())) {
            return Optional.of(unit.getCurrentAssessmentId());
        }
        if (!"RUNNING".equals(unit.getV2ExecutionState()) || unit.getAttemptNo() == null
                || unit.getAttemptNo() < maxAttempts || unit.getLeaseUntil() == null
                || unit.getLeaseUntil().isAfter(LocalDateTime.now())) return Optional.empty();
        AuditUnitAssessment assessment = unit.getCurrentAssessmentId() == null ? new AuditUnitAssessment()
                : currentAssessment(context, unitId).orElseThrow(() -> new IllegalStateException("CURRENT_ASSESSMENT_MISSING"));
        assessment.setAssessmentId(null);
        if (unit.getCurrentAssessmentId() != null) {
            AuditUnitAssessment.Continuation continuation = assessment.getContinuation() == null
                    ? new AuditUnitAssessment.Continuation() : assessment.getContinuation();
            if (continuation.getPolicyVersion() == null) continuation.setPolicyVersion("lease-terminalization/2");
            continuation.setPreviousAssessmentId(unit.getCurrentAssessmentId());
            continuation.setInheritedReceiptIds(new ArrayList<String>(assessment.getReceipts()));
            continuation.setDisposition("ATTEMPT_LIMIT_REACHED"); assessment.setContinuation(continuation);
        }
        assessment.setPlanUnitId(unit.getId()); assessment.setAttemptNo(unit.getAttemptNo());
        assessment.setRunFingerprint(context.fingerprint()); assessment.setScope(unit.getUnitKey());
        assessment.setExecutionState(AuditUnitAssessment.ExecutionState.BLOCKED);
        assessment.setSemanticCoverage(AuditUnitAssessment.SemanticCoverage.OPEN);
        assessment.setTokensIn(0); assessment.setTokensOut(0); assessment.setLlmCalls(0);
        assessment.setToolCalls(0); assessment.setDurationMs(0);
        if (assessment.getValidatorVersion() == null) assessment.setValidatorVersion("server-terminal-assessment/2");
        AuditUnitAssessment.Debt debt = new AuditUnitAssessment.Debt();
        debt.setKind("ATTEMPT_LIMIT_REACHED"); debt.setTargetRef(unit.getUnitKey());
        debt.setAttempts(unit.getAttemptNo()); debt.setBlockedBy("LEASE_EXPIRED_AFTER_ATTEMPT_LIMIT");
        debt.setDebtId(AuditRunContext.digest(Arrays.asList(unit.getId(), context.fingerprint(), debt.getKind())));
        assessment.getDebts().add(debt);
        String content = json(assessment);
        String key = AuditRunContext.digest(Arrays.asList(unit.getId(), unit.getAttemptNo(), context.fingerprint(), content));
        unit.setLeaseEpoch((unit.getLeaseEpoch() == null ? 0L : unit.getLeaseEpoch()) + 1);
        return Optional.of(persistV2Assessment(context, unit, assessment, content, key));
    }

    private Long persistV2Assessment(AuditRunContext context, AuditPlanUnitEntity unit,
            AuditUnitAssessment assessment, String content, String key) {
        AuditUnitAssessmentEntity record = new AuditUnitAssessmentEntity();
        record.setProjectId(context.getProjectId());
        record.setPlanId(context.getPlanId());
        record.setPlanUnitId(unit.getId());
        record.setAttemptNo(assessment.getAttemptNo());
        record.setRunFingerprint(context.fingerprint());
        record.setAssessmentKey(key);
        record.setAssessmentJson(content);
        Map<String, Object> publication = new LinkedHashMap<String, Object>();
        for (AuditUnitAssessment.Finding finding : assessment.getFindings()) {
            if (finding == null || !StringUtils.hasText(finding.getFindingKey())
                    || publication.containsKey(finding.getFindingKey())) {
                throw new IllegalArgumentException("INVALID_FINDING_KEY");
            }
            publication.put(finding.getFindingKey(), Collections.singletonMap("state",
                    "SHADOW_V2".equals(context.getPublicationMode()) ? "SHADOW_ONLY" : "PENDING"));
        }
        record.setPublicationJson(json(publication));
        record = assessmentRepository.saveAndFlush(record);
        unit.setCurrentAssessmentId(record.getId());
        unit.setV2ExecutionState(assessment.getExecutionState().name());
        unit.setSemanticCoverage(assessment.getSemanticCoverage().name());
        unit.setStatus(assessment.getExecutionState() == AuditUnitAssessment.ExecutionState.COMPLETED
                ? "AUDITED" : "PENDING");
        unit.setLeaseOwner(null);
        unit.setLeaseUntil(null);
        unitRepository.saveAndFlush(unit);
        return record.getId();
    }

    private AuditPlanEntity requirePlan(AuditRunContext context) {
        if (context == null || context.getPlanId() == null || assessmentRepository == null) {
            throw new IllegalArgumentException("INVALID_V2_PLAN");
        }
        AuditPlanEntity plan = planRepository.lockById(context.getPlanId())
                .orElseThrow(() -> new IllegalArgumentException("PLAN_NOT_FOUND"));
        assertBinding(plan, context, context.fingerprint());
        if (!STATUS_RUNNING.equals(plan.getStatus())) {
            throw new IllegalStateException("PLAN_NOT_RUNNING");
        }
        return plan;
    }

    @Transactional
    public Map<String, Object> settleV2(AuditRunContext context) {
        AuditPlanEntity plan = planRepository.lockForCancellation(context.getPlanId())
                .orElseThrow(() -> new IllegalArgumentException("PLAN_NOT_FOUND"));
        assertBinding(plan, context, context.fingerprint());
        List<AuditPlanUnitEntity> units = unitRepository.findByPlanIdOrderByIdAsc(plan.getId());
        AuditEvidenceSnapshot snapshot = snapshotRepository.findByIdAndProjectIdAndState(
                context.getSnapshotId(), context.getProjectId(), "READY")
                .orElseThrow(() -> new IllegalStateException("SNAPSHOT_UNAVAILABLE"));
        Map<String, AuditUnitAssessment.Review> sampling;
        try {
            sampling = AuditReviewSampling.select(context.getSnapshotId(),
                    com.codeaudit.code_audit_backend.scan.inventory.FrozenEntryInventory.read(snapshot, context.getProjectId(), context.getSnapshotId(), objectMapper));
        } catch (java.io.IOException exception) {
            throw new IllegalStateException("SNAPSHOT_INVENTORY_INVALID", exception);
        }
        Map<String, Integer> states = new TreeMap<String, Integer>();
        int disposed = 0;
        int closed = 0;
        int findings = 0;
        int reviewRequired = 0;
        int reviewExecuted = 0;
        int pendingPublications = 0;
        int openDebts = 0;
        for (AuditPlanUnitEntity unit : units) {
            boolean sampled = sampling.containsKey(unit.getUnitKey()) && sampling.get(unit.getUnitKey()).isSelected()
                    || unit.getOrigins() != null && Arrays.asList(unit.getOrigins().split(",")).contains("BUSINESS_FLOW");
            if (sampled) reviewRequired++;
            String state = unit.getV2ExecutionState() == null ? "PENDING" : unit.getV2ExecutionState();
            states.put(state, states.getOrDefault(state, 0) + 1);
            if (Arrays.asList("COMPLETED", "FAILED", "CANCELLED", "BLOCKED").contains(state)) disposed++;
            if (unit.getCurrentAssessmentId() == null) continue;
            AuditUnitAssessmentEntity record = assessmentRepository.findByIdAndProjectId(
                    unit.getCurrentAssessmentId(), context.getProjectId())
                    .orElseThrow(() -> new IllegalStateException("CURRENT_ASSESSMENT_MISSING"));
            if (!plan.getId().equals(record.getPlanId()) || !unit.getId().equals(record.getPlanUnitId())
                    || !plan.getRunFingerprint().equals(record.getRunFingerprint())) {
                throw new IllegalStateException("CURRENT_ASSESSMENT_BINDING_INVALID");
            }
            try {
                AuditUnitAssessment assessment = objectMapper.readValue(record.getAssessmentJson(), AuditUnitAssessment.class);
                if (assessment.getExecutionState() == AuditUnitAssessment.ExecutionState.COMPLETED
                        && assessment.getSemanticCoverage() == AuditUnitAssessment.SemanticCoverage.CLOSED) closed++;
                findings += assessment.getFindings().size();
                openDebts += assessment.getDebts().size();
                if (assessment.getReview() != null && assessment.getReview().isSelected()) {
                    if (!sampled) reviewRequired++;
                    if (AuditReviewSampling.VERSION.equals(assessment.getReview().getPolicyVersion())
                            && Arrays.asList("AGREED", "CONFLICT", "EVIDENCE_GAP").contains(assessment.getReview().getState())) {
                        reviewExecuted++;
                    }
                }
                java.util.Iterator<com.fasterxml.jackson.databind.JsonNode> publications = objectMapper
                        .readTree(record.getPublicationJson()).elements();
                while (publications.hasNext()) {
                    if (!Arrays.asList("PUBLISHED", "SHADOW_ONLY").contains(publications.next().path("state").asText())) {
                        pendingPublications++;
                    }
                }
            } catch (java.io.IOException exception) {
                throw new IllegalStateException("ASSESSMENT_CONTRACT_INVALID", exception);
            }
        }
        boolean complete = !units.isEmpty() && disposed == units.size() && closed == units.size()
                && reviewRequired == reviewExecuted && pendingPublications == 0
                && "COMPLETE_DECLARED_SCOPE".equals(snapshot.getInventoryCompleteness());
        if (states.getOrDefault("RUNNING", 0) > 0) {
            throw new IllegalStateException("PLAN_HAS_ACTIVE_OR_EXPIRED_LEASES");
        }
        if (STATUS_RUNNING.equals(plan.getStatus())) {
            plan.setStatus(complete ? "COMPLETED" : "PARTIAL");
            planRepository.saveAndFlush(plan);
        }
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("contractVersion", 2);
        summary.put("planId", plan.getId());
        summary.put("snapshotId", context.getSnapshotId());
        summary.put("publicationMode", context.getPublicationMode());
        summary.put("runFingerprint", context.fingerprint());
        summary.put("status", plan.getStatus());
        summary.put("totalUnits", units.size());
        summary.put("executionStates", states);
        summary.put("closedUnits", closed);
        summary.put("findings", findings);
        summary.put("openDebts", openDebts);
        summary.put("pendingPublications", pendingPublications);
        summary.put("reviewRequired", reviewRequired);
        summary.put("reviewExecuted", reviewExecuted);
        summary.put("executionDispositionRate", units.isEmpty() ? null : (double) disposed / units.size());
        summary.put("semanticClosureRate", units.isEmpty() ? null : (double) closed / units.size());
        summary.put("reviewCompletionRate", reviewRequired == 0 ? null : (double) reviewExecuted / reviewRequired);
        summary.put("inventoryCompleteness", snapshot.getInventoryCompleteness());
        summary.put("inventoryLimitationsJson", snapshot.getDebtsJson());
        summary.put("budgetJson", plan.getBudgetJson());
        return summary;
    }

    private static void assertBinding(AuditPlanEntity plan, AuditRunContext context, String fingerprint) {
        if (!Integer.valueOf(2).equals(plan.getContractVersion()) || !context.getProjectId().equals(plan.getProjectId())
                || !context.getOwnerKind().equals(plan.getOwnerKind()) || !context.getOwnerId().equals(plan.getOwnerId())
                || !context.getSnapshotId().equals(plan.getSnapshotId()) || !fingerprint.equals(plan.getRunFingerprint())) {
            throw new IllegalArgumentException("PLAN_CONTEXT_CHANGED_NEW_OWNER_REQUIRED");
        }
    }

    private static boolean leaseMatches(AuditRunContext context, AuditPlanUnitEntity unit, AuditUnitLease lease) {
        return context.getProjectId().equals(lease.getProjectId()) && context.getPlanId().equals(lease.getPlanId())
                && context.fingerprint().equals(lease.getRunFingerprint())
                && unit.getUnitKey().equals(lease.getUnitKey()) && "RUNNING".equals(unit.getV2ExecutionState())
                && lease.getLeaseOwner() != null && lease.getLeaseOwner().equals(unit.getLeaseOwner())
                && Long.valueOf(lease.getLeaseEpoch()).equals(unit.getLeaseEpoch())
                && Integer.valueOf(lease.getAttemptNo()).equals(unit.getAttemptNo());
    }

    private String json(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (com.fasterxml.jackson.core.JsonProcessingException exception) {
            throw new IllegalArgumentException("CONTRACT_SERIALIZATION_ERROR", exception);
        }
    }

    @Transactional
    public void cancelV2(AuditRunContext context) {
        AuditPlanEntity plan = planRepository.lockForCancellation(context.getPlanId())
                .orElseThrow(() -> new IllegalArgumentException("PLAN_NOT_FOUND"));
        assertBinding(plan, context, context.fingerprint());
        if (!STATUS_RUNNING.equals(plan.getStatus())) {
            return;
        }
        plan.setStatus("CANCELLED");
        planRepository.saveAndFlush(plan);
        for (AuditPlanUnitEntity unit : unitRepository.findByPlanIdOrderByIdAsc(plan.getId())) {
            if (!"COMPLETED".equals(unit.getV2ExecutionState())) {
                unit.setV2ExecutionState("CANCELLED");
                unit.setSemanticCoverage("OPEN");
                unit.setLeaseOwner(null);
                unit.setLeaseUntil(null);
                unit.setLeaseEpoch((unit.getLeaseEpoch() == null ? 0 : unit.getLeaseEpoch()) + 1);
                unitRepository.save(unit);
            }
        }
    }
}
