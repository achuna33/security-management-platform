package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.analysis.plan.*;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditConcurrencyGovernor;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.evidence.*;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import java.io.IOException;
import java.nio.file.*;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.*;

@Service
@RequiredArgsConstructor
public class EntryPatrolV2Coordinator {
    private final ProjectConfigRepository configurations;
    private final AuditEvidenceSnapshotRepository snapshots;
    private final EvidenceSnapshotBuilder evidence;
    private final AuditPlanRepository planRepository;
    private final AuditPlanUnitRepository units;
    private final AuditPlanService plans;
    private final AuditUnitExecutionService execution;
    private final AssessmentPublicationDispatcher publisher;
    private final SkillEngineInvoker invoker;
    private final AiAuditConcurrencyGovernor governor;
    private final ObjectMapper mapper;
    private final ConcurrentHashMap<Long, SkillEngineInvoker.FrozenAuditModel> frozenModels = new ConcurrentHashMap<>();

    @Value("${uploadFilePath}")
    private String uploadFilePath;
    /** §17：授权操作单元默认关闭；开启前须完成 D4 纵切验收。 */
    @Value("${audit.authorization-operation-units.enabled:false}")
    private boolean authorizationUnitsEnabled;
    /** 单元审计墙钟秒数（默认保持 120；推理型模型/大输入评测时可调大）。 */
    @Value("${ai.audit.entry-patrol.unit-wall-seconds:120}")
    private int unitWallSeconds;
    /** §12 超限处置选项 2：每入口操作帽档位 32/16/8；被压缩操作计入清单未处理数。 */
    @Value("${audit.authorization-operation-units.per-entry-cap:32}")
    private Integer authorizationPerEntryCap;

    @Data
    public static class FrozenJob {
        private int contractVersion = 2;
        private String mode = "LEGACY";
        private AuditRunContext context;
        private AuditUnitExecutionService.ExecutionPolicy executionPolicy;
        private Map<String, Object> modelDescriptor;
        private String requestedModel;
        private Integer maxEntries;
        private long notAfterEpochMillis;
        private int effectiveConcurrency = 1;
        private String dispatchPolicyVersion;
        private Boolean authorizationUnitsEnabled;
        private Integer authorizationPerEntryCap;
        private String authorizationInventoryDigest;
    }

    public FrozenJob prepare(Long projectId, Long jobId, Long mainTokenBudget, Integer maxEntries) throws IOException {
        ProjectConfig config = configurations.findByProjectId(projectId);
        if (config == null) throw new IllegalArgumentException("PROJECT_CONFIG_NOT_FOUND");
        AuditContractMode mode = AuditContractMode.parse(config.getAiAuditContractMode());
        FrozenJob frozen = new FrozenJob();
        frozen.setMode(mode.name());
        // TODO-228 / W4：LEGACY 契约的巡检不依赖项目「AI 审计」开关（项目巡检开关显式 TRUE 即授权，
        // 见 EntryPatrolAutoListener）；该开关只在 V2 模式下才是硬前置（模型与预算绑定）
        if (mode == AuditContractMode.LEGACY) return frozen;
        if (Boolean.FALSE.equals(config.getAiAuditEnabled())) throw new IllegalStateException("AI_AUDIT_DISABLED");
        frozen.setDispatchPolicyVersion(AuditUnitSchedulingPolicy.VERSION);
        long budget = mode == AuditContractMode.SHADOW_V2
                ? AuditContractMode.shadowBudget(config.getAiAuditShadowTokenBudget())
                : mainTokenBudget == null ? 0 : mainTokenBudget;
        if (budget < 1 || budget > 1000000000L) throw new IllegalArgumentException("V2_REQUIRES_EXPLICIT_BOUNDED_BUDGET");
        if (maxEntries != null && maxEntries < 1) throw new IllegalArgumentException("INVALID_ENTRY_CAP");
        AuditEvidenceSnapshot snapshot = snapshots.findFirstByProjectIdAndStateOrderByIdDesc(projectId, "READY")
                .orElseThrow(() -> new IllegalStateException("READY_SNAPSHOT_REQUIRED"));
        snapshot = evidence.requireReady(projectId, snapshot.getId());
        evidence.freeze(projectId, currentArtifact(config.getFileUuid()), snapshot.getArtifactSha256());
        List<EntryVariant> entries = FrozenEntryInventory.read(snapshot, projectId, snapshot.getId(), mapper);
        if (entries.size() > AuditPlanLimits.MAX_V2_PLAN_UNITS) throw new IllegalArgumentException("SNAPSHOT_UNIT_LIMIT");
        SkillEngineInvoker.FrozenAuditModel model = invoker.freezeAuditModel(config.getAiAuditModel(), null, null);
        AuditUnitExecutionService.ExecutionPolicy policy = new AuditUnitExecutionService.ExecutionPolicy();
        policy.setTokenLimit(budget);
        // 评测/重负载场景：单元墙钟可配置（默认 120s 保持产品行为不变）
        policy.setWallSeconds(unitWallSeconds);
        AuditRunContext context = execution.prepareContext(projectId, "ENTRY_PATROL", jobId, snapshot.getId(), model, policy);
        context.setPublicationMode(mode.name());
        frozen.setMaxEntries(maxEntries);
        frozen.setAuthorizationUnitsEnabled(authorizationUnitsEnabled);
        frozen.setAuthorizationPerEntryCap(authorizationPerEntryCap);
        frozen.setNotAfterEpochMillis(System.currentTimeMillis() + TimeUnit.HOURS.toMillis(1));
        List<AuditPlanUnit> definitions = new ArrayList<AuditPlanUnit>();
        for (EntryVariant entry : entries) {
            definitions.add(AuditPlanUnit.of(entry.getEntryKey(), AuditPlanOrigin.ENTRYPOINT, 1.0,
                    Collections.singletonList(entry.getSourceFile() == null ? "UNRESOLVED_SOURCE" : entry.getSourceFile())));
        }
        List<AuditPlanUnit> flowUnits = execution.flowUnits(context);
        definitions.addAll(flowUnits);
        // §12：操作清单生成后、单元创建前做容量预检；超限显式失败并给出处置建议，不静默截断。
        if (authorizationUnitsEnabled) {
            AuditAuthorizationOperationPlanner.PlannedOperations planned =
                    execution.authorizationUnits(context, flowUnits, authorizationPerEntryCap);
            frozen.setAuthorizationInventoryDigest(planned.getInventory().getInventoryDigest());
            AuditPlanUnit inventoryDebt = authorizationInventoryDebt(context, planned.getInventory());
            int projected = definitions.size() + planned.getUnits().size() + (inventoryDebt == null ? 0 : 1);
            if (projected > AuditPlanLimits.MAX_V2_PLAN_UNITS) {
                throw new IllegalArgumentException("AUTHORIZATION_PLAN_CAPACITY:entriesAndFlows=" + definitions.size()
                        + ",authorizationOperations=" + planned.getUnits().size()
                        + ",cap=" + AuditPlanLimits.MAX_V2_PLAN_UNITS
                        + ",suggestion=" + capacitySuggestion(planned, definitions.size()));
            }
            definitions.addAll(planned.getUnits());
            if (inventoryDebt != null) definitions.add(inventoryDebt);
        }
        if (definitions.size() > AuditPlanLimits.MAX_V2_PLAN_UNITS) throw new IllegalArgumentException("FLOW_PLAN_UNIT_LIMIT");
        // 调度指纹覆盖授权单元组成（开关/操作帽/清单摘要），必须在清单摘要落定后计算。
        context.setSchedulingDigest(schedulingDigest(frozen));
        plans.beginOrResume(context, "entry_patrol", definitions);
        frozen.setContext(context);
        frozen.setExecutionPolicy(policy);
        frozen.setModelDescriptor(model.descriptor());
        frozen.setRequestedModel(config.getAiAuditModel());
        frozenModels.put(jobId, model);
        return frozen;
    }

    public Map<String, Object> run(FrozenJob frozen, Long projectId, Long jobId, AtomicBoolean cancelled,
            BooleanSupplier cancelRequested, BiConsumer<Integer, Integer> progress) throws Exception {
        // 版本检查先于绑定校验：旧版本调度策略的任务必须得到明确的"需要新作业"错误，
        // 而不是落到调度指纹失配（cancel 仍保留对旧版本任务的取消能力）。
        if (!AuditUnitSchedulingPolicy.VERSION.equals(frozen.getDispatchPolicyVersion())) {
            throw new IllegalArgumentException("FROZEN_JOB_SCHEDULING_UNSUPPORTED_NEW_JOB_REQUIRED");
        }
        AuditRunContext context = requireBinding(frozen, projectId, jobId);
        execution.requireAuthorizationContext(context);
        evidence.requireReady(projectId, context.getSnapshotId());
        AuditPlanEntity plan = planRepository.findById(context.getPlanId())
                .orElseThrow(() -> new IllegalArgumentException("PLAN_NOT_FOUND"));
        if (!"RUNNING".equals(plan.getStatus())) return plans.settleV2(context);
        SkillEngineInvoker.FrozenAuditModel model = frozenModels.get(jobId);
        if (model == null) model = invoker.freezeAuditModel(frozen.getRequestedModel(), null, null);
        if (!context.getModelFingerprint().equals(model.fingerprint())
                || !model.fingerprint().equals(AuditRunContext.digest(frozen.getModelDescriptor()))) {
            throw new IllegalStateException("FROZEN_MODEL_CHANGED_NEW_JOB_REQUIRED");
        }
        Set<Long> discovery = new HashSet<Long>();
        List<AuditPlanUnitEntity> population = AuditUnitSchedulingPolicy.order(
                units.findByPlanIdOrderByIdAsc(context.getPlanId()), unit -> {
                    AuditScopeDefinition scope = plans.frozenScope(context, unit.getId(), unit.getUnitKey());
                    if (scope != null && "FLOW_DISCOVERY".equals(scope.getKind()) && !AuditFlowScopePlanner.executableDiscovery(scope)) discovery.add(unit.getId());
                    return scope;
                });
        Semaphore permits = governor.onBatchStart(projectId, "entry-patrol-v2:" + jobId, 1);
        int processed = 0;
        int scoped = 0;
        try {
            for (AuditPlanUnitEntity unit : population) {
                boolean discoveryOnly = discovery.contains(unit.getId());
                int scopeOrdinal = discoveryOnly ? -1 : scoped++;
                if (cancelRequested.getAsBoolean()) cancelled.set(true);
                if (cancelled.get()) {
                    plans.cancelV2(context);
                    break;
                }
                unit = awaitExpiredLease(unit, cancelled, cancelRequested);
                if (cancelled.get()) {
                    plans.cancelV2(context);
                    break;
                }
                if (unit.getCurrentAssessmentId() != null && !"RUNNING".equals(unit.getV2ExecutionState())) {
                    publishCurrent(context, unit.getCurrentAssessmentId());
                    if ((unit.getAttemptNo() != null && unit.getAttemptNo() >= 3)
                            || !execution.canContinue(context, unit.getId(), frozen.getExecutionPolicy())) {
                        progress.accept(++processed, population.size());
                        continue;
                    }
                }
                if (unit.getAttemptNo() != null && unit.getAttemptNo() >= 3) {
                    Optional<Long> terminal = plans.blockExhaustedV2(context, unit.getId(), 3);
                    if (!terminal.isPresent()) throw new IllegalStateException("V2_EXHAUSTED_UNIT_NOT_TERMINALIZABLE");
                    publishCurrent(context, terminal.get());
                    progress.accept(++processed, population.size());
                    continue;
                }
                boolean acquired = false;
                try {
                    while (!discoveryOnly && !cancelled.get() && System.currentTimeMillis() < frozen.getNotAfterEpochMillis()
                            && !(acquired = permits.tryAcquire(200, TimeUnit.MILLISECONDS))) {
                        if (cancelRequested.getAsBoolean()) cancelled.set(true);
                    }
                    if (cancelled.get()) {
                        plans.cancelV2(context);
                        break;
                    }
                    int leaseSeconds = Math.min(3600, frozen.getExecutionPolicy().getWallSeconds() + 30);
                    Optional<AuditUnitLease> claimed = plans.claim(context, unit.getId(), UUID.randomUUID().toString(),
                            leaseSeconds, leaseSeconds, 3);
                    if (!claimed.isPresent()) throw new IllegalStateException("V2_UNIT_NOT_CLAIMABLE");
                    AuditUnitLease lease = claimed.get();
                    Long assessmentId;
                    if (!discoveryOnly && frozen.getMaxEntries() != null && scopeOrdinal >= frozen.getMaxEntries()) {
                        assessmentId = execution.recordFailure(context, lease, "ENTRY_CAP_REACHED");
                    } else if (System.currentTimeMillis() >= frozen.getNotAfterEpochMillis()) {
                        assessmentId = execution.recordFailure(context, lease, "JOB_DEADLINE_REACHED");
                    } else {
                        try {
                            assessmentId = execution.execute(context, lease, model, frozen.getExecutionPolicy(), cancelled);
                        } catch (IOException | RuntimeException exception) {
                            if (cancelRequested.getAsBoolean()) cancelled.set(true);
                            if (cancelled.get()) {
                                plans.cancelV2(context);
                                break;
                            }
                            assessmentId = execution.recordFailure(context, lease, "EXECUTION_START_FAILED");
                        }
                    }
                    publishCurrent(context, assessmentId);
                } finally {
                    if (acquired) permits.release();
                }
                progress.accept(++processed, population.size());
            }
            return plans.settleV2(context);
        } finally {
            governor.onBatchEnd();
            frozenModels.remove(jobId);
        }
    }

    public void cancel(FrozenJob frozen, Long projectId, Long jobId) {
        if (AuditContractMode.parse(frozen.getMode()) != AuditContractMode.LEGACY) {
            plans.cancelV2(requireBinding(frozen, projectId, jobId));
        }
        frozenModels.remove(jobId);
    }

    public void forget(Long jobId) {
        frozenModels.remove(jobId);
    }

    private AuditRunContext requireBinding(FrozenJob frozen, Long projectId, Long jobId) {
        if (frozen == null || frozen.getContractVersion() != 2 || frozen.getContext() == null
                || !projectId.equals(frozen.getContext().getProjectId())
                || !jobId.equals(frozen.getContext().getOwnerId())
                || !"ENTRY_PATROL".equals(frozen.getContext().getOwnerKind())
                || !frozen.getMode().equals(frozen.getContext().getPublicationMode())
                || AuditContractMode.parse(frozen.getMode()) == AuditContractMode.LEGACY
                || frozen.getExecutionPolicy() == null || frozen.getNotAfterEpochMillis() <= 0
                || frozen.getEffectiveConcurrency() != 1) {
            throw new IllegalArgumentException("FROZEN_JOB_CONTEXT_MISMATCH");
        }
        frozen.getExecutionPolicy().validate();
        if (!AuditRunContext.digest(frozen.getExecutionPolicy()).equals(frozen.getContext().getConfigDigest())) {
            throw new IllegalArgumentException("FROZEN_JOB_POLICY_CHANGED");
        }
        if (!schedulingDigest(frozen).equals(frozen.getContext().getSchedulingDigest())) {
            throw new IllegalArgumentException("FROZEN_JOB_SCHEDULING_CHANGED");
        }
        frozen.getContext().fingerprint();
        return frozen.getContext();
    }

    private void publishCurrent(AuditRunContext context, Long assessmentId) throws IOException {
        if ("ENFORCE_V2".equals(context.getPublicationMode())) {
            publisher.publishOrDefer(context.getProjectId(), context.getPlanId(), assessmentId);
        }
    }

    private AuditPlanUnitEntity awaitExpiredLease(AuditPlanUnitEntity unit, AtomicBoolean cancelled,
            BooleanSupplier cancelRequested) throws InterruptedException {
        if (!"RUNNING".equals(unit.getV2ExecutionState()) || unit.getLeaseUntil() == null) return unit;
        while ("RUNNING".equals(unit.getV2ExecutionState())
                && unit.getLeaseUntil() != null && unit.getLeaseUntil().isAfter(LocalDateTime.now()) && !cancelled.get()) {
            if (cancelRequested.getAsBoolean()) cancelled.set(true);
            if (!cancelled.get()) {
                Thread.sleep(200);
                unit = units.findById(unit.getId()).orElseThrow(() -> new IllegalStateException("V2_UNIT_DISAPPEARED"));
            }
        }
        return unit;
    }

    private Path currentArtifact(String fileUuid) throws IOException {
        if (fileUuid == null || fileUuid.trim().isEmpty() || fileUuid.contains("/") || fileUuid.contains("\\")
                || ".".equals(fileUuid) || "..".equals(fileUuid)) throw new IOException("INVALID_CURRENT_ARTIFACT");
        Path root = Paths.get(uploadFilePath).toRealPath();
        List<Path> matches = new ArrayList<Path>();
        Path exact = root.resolve(fileUuid);
        if (Files.isRegularFile(exact)) matches.add(exact);
        else try (DirectoryStream<Path> files = Files.newDirectoryStream(root)) {
            for (Path candidate : files) {
                if (Files.isRegularFile(candidate) && candidate.getFileName().toString().startsWith(fileUuid + ".")) {
                    matches.add(candidate);
                }
            }
        }
        if (matches.size() != 1 || Files.isSymbolicLink(matches.get(0)) || !matches.get(0).toRealPath().startsWith(root)) {
            throw new IOException("CURRENT_ARTIFACT_MISSING_OR_AMBIGUOUS");
        }
        return matches.get(0);
    }

    private static String schedulingDigest(FrozenJob frozen) {
        List<Object> policy = new ArrayList<Object>(Arrays.asList(frozen.getMaxEntries(), frozen.getNotAfterEpochMillis(),
                frozen.getEffectiveConcurrency(), "lease-recovery/2.2", 3,
                AuditAssessmentContinuationPolicy.VERSION));
        if (frozen.getDispatchPolicyVersion() != null) policy.add(frozen.getDispatchPolicyVersion());
        // 计划组成输入（授权单元开关/操作帽/清单摘要）参与调度指纹；变化即要求新作业。
        // 功能关闭（默认）时保持旧公式字节不变，旧版本任务与回归行为不受影响。
        if (Boolean.TRUE.equals(frozen.getAuthorizationUnitsEnabled())) {
            policy.add(Boolean.TRUE);
            policy.add(frozen.getAuthorizationPerEntryCap());
            policy.add(frozen.getAuthorizationInventoryDigest());
        }
        return AuditRunContext.digest(policy);
    }

    /** §12 撞线处置建议：按当前每入口平均操作数反推可容纳入口数。 */
    private static String capacitySuggestion(AuditAuthorizationOperationPlanner.PlannedOperations planned, int entriesAndFlows) {
        int entriesWithOperations = planned.getInventory().getPerEntry().size();
        int operations = planned.getUnits().size();
        int averagePerEntry = entriesWithOperations == 0 ? 1 : Math.max(1, operations / entriesWithOperations);
        int room = AuditPlanLimits.MAX_V2_PLAN_UNITS - entriesAndFlows;
        int suggestedEntries = Math.max(1, room / (1 + averagePerEntry));
        return "reduce-maxEntries-to<=" + suggestedEntries + "-or-lower-per-entry-cap-or-disable-authz-units";
    }

    static AuditPlanUnit authorizationInventoryDebt(AuditRunContext context,
            AuditAuthorizationOperationPlanner.Inventory inventory) {
        if (inventory.getUnprocessedCount() == 0 && inventory.getDebts().isEmpty()) return null;
        AuditScopeDefinition scope = new AuditScopeDefinition();
        scope.setSnapshotId(context.getSnapshotId());
        scope.setKind("FLOW_DISCOVERY");
        scope.setDiscoveryDebts(new ArrayList<String>(inventory.getDebts().subList(0, Math.min(499, inventory.getDebts().size()))));
        if (inventory.getDebts().size() > 499) scope.getDiscoveryDebts().add("AUTHZ_INVENTORY_DEBT_LIMIT:" + inventory.getDebts().size());
        if (scope.getDiscoveryDebts().isEmpty()) scope.getDiscoveryDebts().add("AUTHZ_INVENTORY_INCOMPLETE");
        Map<String, Object> observation = new TreeMap<String, Object>();
        observation.put("kind", "AUTHORIZATION_OPERATION_INVENTORY");
        observation.put("inventory", new ObjectMapper().convertValue(inventory, Map.class));
        scope.getObservations().add(observation);
        scope.validate(context.getSnapshotId());
        AuditPlanUnit unit = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.OBJECT_AUTHORIZATION,
                1.0, Collections.singletonList(inventory.getInventoryDigest()));
        unit.setScopeDefinition(scope);
        return unit;
    }
}
