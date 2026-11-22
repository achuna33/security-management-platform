package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.LinkedHashMap;

/**
 * 逐操作对象授权分析（business-authorization-obligations/1，方案 §5.2/§6/§6.7）。
 *
 * 服务端确定性推导：主体、对象、动作、政策与控制效果的关系及其缺口。
 * 关系成立不等于操作安全；关系被反驳也不直接等于漏洞成立。
 * SUPPORTED/REFUTED/UNRESOLVED 只描述"该条指定关系在声明范围内"的状态。
 * 模型输出不能直接设置这些状态；本分析由服务端构建并以摘要重算防篡改。
 */
@Data
public class AuditAuthorizationAnalysis {
    public static final String VERSION = "business-authorization-obligations/1";
    public static final String BOUNDARY = "RELATION_STATUS_NOT_VULNERABILITY_OR_SAFETY_PROOF";
    public static final int MAX_RELATIONS = 96;
    public static final int MAX_GAPS = 32;
    public static final int MAX_BYTES = 64 * 1024;
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final List<String> GAP_CATEGORIES = Collections.unmodifiableList(Arrays.asList(
            "SUBJECT_SOURCE", "OBJECT_BINDING", "POLICY_SOURCE", "IMPLICIT_CONTROL", "PATH_EFFECT",
            "FRAMEWORK_CAPABILITY", "COLLECTION_AUTHZ"));

    private String version;
    private String boundary;
    private String inputDigest;
    private String operationRef;
    private String analyzerVersion;
    private String supportDomain;
    /** L1：支持域内确定性结论；L2：结构已知、存在定向缺口；L3：域外/失败/预算耗尽。 */
    private String degradation;
    private String policyContextDigest;
    private List<Relation> identityBindings = new ArrayList<Relation>();
    private List<Relation> objectBindings = new ArrayList<Relation>();
    private List<Relation> actionFieldBindings = new ArrayList<Relation>();
    private List<Relation> policyObligations = new ArrayList<Relation>();
    private List<Relation> controlEffectCandidates = new ArrayList<Relation>();
    private List<Relation> counterexampleCandidates = new ArrayList<Relation>();
    private List<Gap> gaps = new ArrayList<Gap>();
    private List<String> debts = new ArrayList<String>();
    private String semanticFactsDigest;
    private Map<String, DimensionGuard> dimensionGuards = new LinkedHashMap<String, DimensionGuard>();

    @Data
    public static class DimensionGuard {
        private String relation = "UNRESOLVED";
        private String counterexampleRelation = "UNRESOLVED";
        private boolean policyApplicable;
        private String reasonCode = "VERIFIED_SEMANTICS_UNAVAILABLE";
        private List<String> sourceRefs = new ArrayList<String>();
        private List<String> conditionRefs = new ArrayList<String>();
    }

    public String verifiedResult(AuditUnitAssessment.Dimension dimension) {
        DimensionGuard guard = dimension == null ? null : dimensionGuards.get(dimension.name());
        if (guard == null || !"IDENTITY".equals(dimension.name()) && !guard.isPolicyApplicable()) return "UNKNOWN";
        if ("SUPPORTED".equals(guard.getRelation())) return "SATISFIED";
        if ("SUPPORTED".equals(guard.getCounterexampleRelation()) && guard.isPolicyApplicable()) return "VIOLATED";
        return "UNKNOWN";
    }

    @Data
    public static class Relation {
        private String relationId;
        private String kind;
        /** SUPPORTED / REFUTED / UNRESOLVED。 */
        private String relation;
        private String reasonCode;
        private List<String> sourceRefs = new ArrayList<String>();
        private List<String> conditionRefs = new ArrayList<String>();
    }

    @Data
    public static class Gap {
        private String gapId;
        private String category;
        private String missingFact;
        private String targetRef;
        private String requestedAction;
        private List<String> affectedRelations = new ArrayList<String>();
    }

    /**
     * 对一个 AUTHORIZATION_OPERATION scope 做确定性推导。
     * policy 为 null 时政策类关系保持 UNRESOLVED（POLICY_SOURCE_UNRESOLVED），不自造政策前提。
     */
    public static AuditAuthorizationAnalysis derive(AuditScopeDefinition scope, AuthorizationPolicyPack policy) {
        if (scope == null || !AuditScopeDefinition.AUTHZ_VERSION.equals(scope.getVersion())
                || !"AUTHORIZATION_OPERATION".equals(scope.getKind())
                || scope.getAuthorizationOperation() == null || scope.getEntryKeys() == null
                || scope.getEntryKeys().size() != 1) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_ANALYSIS_INPUT");
        }
        AuditAuthorizationOperationScope payload = scope.getAuthorizationOperation();
        String entryKey = scope.getEntryKeys().get(0);
        AuditAuthorizationAnalysis result = new AuditAuthorizationAnalysis();
        result.version = VERSION;
        result.boundary = BOUNDARY;
        result.operationRef = payload.operationRef(scope.getSnapshotId(), entryKey);
        result.analyzerVersion = VERSION;
        result.supportDomain = payload.getAdapterVersion();
        result.policyContextDigest = policy == null ? payload.getPolicyContextDigest() : policy.digest();
        Map<String, Object> input = MAPPER.convertValue(scope, Map.class);
        result.inputDigest = AuditRunContext.digest(input);
        result.degradation = "L2";

        deriveIdentityBindings(result, payload);
        deriveObjectBindings(result, scope, payload);
        deriveActionFieldBindings(result, payload, policy);
        derivePolicyObligations(result, payload, policy);
        deriveControlEffects(result, scope, payload, policy);
        deriveCollectionAuthorization(result, payload, policy);

        result.degradation = result.gaps.isEmpty() ? "L1" : "L2";
        for (AuditUnitAssessment.Dimension dimension : AuditUnitAssessment.Dimension.values()) {
            result.dimensionGuards.put(dimension.name(), new DimensionGuard());
        }
        enforceBudget(result);
        if (result.gaps.stream().anyMatch(gap -> "POLICY_SOURCE".equals(gap.getCategory())) && policy == null) {
            result.debts.add("AUTHZ_POLICY_SOURCE_UNRESOLVED");
        }
        return result;
    }

    public static AuditAuthorizationAnalysis derive(AuditScopeDefinition scope, AuthorizationPolicyPack policy,
            Map<String, Object> verifiedSemanticFacts) {
        AuditAuthorizationAnalysis result = derive(scope, policy);
        if (!AuditAuthorizationVerifiedFacts.accepts(verifiedSemanticFacts, scope, policy)) {
            if (verifiedSemanticFacts != null) result.debts.add("AUTHZ_SEMANTIC_FACTS_UNVERIFIED_OR_INPUT_CHANGED");
            return result;
        }
        result.semanticFactsDigest = AuditRunContext.digest(verifiedSemanticFacts);
        result.analyzerVersion = AuditAuthorizationVerifiedFacts.VERSION;
        Object domain = verifiedSemanticFacts.get("supportDomain");
        if (domain instanceof String) result.supportDomain = (String) domain;
        Object rawRelations = verifiedSemanticFacts.get("relations");
        if (rawRelations instanceof List) {
            for (Object raw : (List<?>) rawRelations) {
                if (!(raw instanceof Map)) continue;
                Map<?, ?> fact = (Map<?, ?>) raw;
                String kind = String.valueOf(fact.get("kind"));
                String status = String.valueOf(fact.get("relation"));
                if (!Arrays.asList("SUPPORTED", "REFUTED", "UNRESOLVED").contains(status)) continue;
                List<Relation> target = semanticTarget(result, kind);
                if (target == null) continue;
                Set<String> replaced = new HashSet<String>();
                target.removeIf(previous -> {
                    if (!kind.equals(previous.getKind())) return false;
                    replaced.add(previous.getRelationId());
                    return true;
                });
                result.gaps.removeIf(previous -> !previous.getAffectedRelations().isEmpty()
                        && replaced.containsAll(previous.getAffectedRelations()));
                Relation relation = relation(result, kind, status, String.valueOf(fact.get("reasonCode")));
                relation.sourceRefs.addAll(strings(fact.get("sourceRefs")));
                relation.conditionRefs.addAll(strings(fact.get("conditionRefs")));
                target.add(relation);
                if ("UNRESOLVED".equals(status)) {
                    String category = kind.startsWith("IDENTITY") ? "SUBJECT_SOURCE"
                            : kind.startsWith("OBJECT") ? "OBJECT_BINDING" : "PATH_EFFECT";
                    gap(result, category, relation.reasonCode, result.operationRef,
                            "补充该支持域明确缺失的源码或机器规则前提", relation);
                }
            }
        }
        Object rawGuards = verifiedSemanticFacts.get("dimensionGuards");
        if (rawGuards instanceof Map) {
            for (AuditUnitAssessment.Dimension dimension : AuditUnitAssessment.Dimension.values()) {
                Object raw = ((Map<?, ?>) rawGuards).get(dimension.name());
                if (raw instanceof Map) {
                    DimensionGuard guard = MAPPER.convertValue(raw, DimensionGuard.class);
                    if (policy == null) guard.setPolicyApplicable(false);
                    result.dimensionGuards.put(dimension.name(), guard);
                }
            }
        }
        if (!"VERIFIED".equals(verifiedSemanticFacts.get("status"))) {
            result.debts.add("AUTHZ_SEMANTICS:" + verifiedSemanticFacts.get("reasonCode"));
        }
        result.degradation = result.gaps.isEmpty() ? "L1" : "L2";
        enforceBudget(result);
        return result;
    }

    private static List<Relation> semanticTarget(AuditAuthorizationAnalysis analysis, String kind) {
        if ("IDENTITY_BINDING".equals(kind)) return analysis.identityBindings;
        if (Arrays.asList("OBJECT_BINDING", "OBJECT_INSTANCE_IDENTITY").contains(kind)) return analysis.objectBindings;
        if ("ACTION_FIELD_BINDING".equals(kind)) return analysis.actionFieldBindings;
        if (kind.startsWith("CONTROL_EFFECT")) return analysis.controlEffectCandidates;
        if ("COLLECTION_PER_ITEM_AUTHZ".equals(kind) || "COUNTEREXAMPLE_CANDIDATE".equals(kind)) return analysis.counterexampleCandidates;
        return null;
    }

    private static List<String> strings(Object raw) {
        List<String> result = new ArrayList<String>();
        if (raw instanceof List) for (Object value : (List<?>) raw) if (value instanceof String) result.add((String) value);
        return result;
    }

    /** 防篡改：与按同输入重算的结果逐字节一致才有效。 */
    public void validate(AuditScopeDefinition scope, AuthorizationPolicyPack policy) {
        if (!equals(derive(scope, policy)) || serializedBytes() > MAX_BYTES) {
            throw new IllegalArgumentException("AUTHORIZATION_ANALYSIS_CHANGED");
        }
    }

    public void validate(AuditScopeDefinition scope, AuthorizationPolicyPack policy,
            Map<String, Object> verifiedSemanticFacts) {
        if (!equals(derive(scope, policy, verifiedSemanticFacts)) || serializedBytes() > MAX_BYTES) {
            throw new IllegalArgumentException("AUTHORIZATION_ANALYSIS_CHANGED");
        }
    }

    public List<Relation> allRelations() {
        return allRelations(this);
    }

    private static void deriveIdentityBindings(AuditAuthorizationAnalysis result,
            AuditAuthorizationOperationScope payload) {
        // v1：值来源/依赖事实不证明凭证校验与主体可信（§7）；一律保留缺口交 L2 定向调查。
        Relation relation = relation(result, "IDENTITY_BINDING", "UNRESOLVED",
                "SUBJECT_TRUST_CHAIN_NOT_VERIFIED");
        relation.getSourceRefs().add("/authorizationOperation/operation");
        result.identityBindings.add(relation);
        gap(result, "SUBJECT_SOURCE", "凭证验证实现、成功/失败路径与主体字段来源",
                payload.getOperation().getFile() + ":" + payload.getOperation().getLine(),
                "核实凭证来源 → 验证调用 → 成功结果 → 主体/租户字段链；不以函数名或参数名推定可信",
                relation);
    }

    private static void deriveObjectBindings(AuditAuthorizationAnalysis result, AuditScopeDefinition scope,
            AuditAuthorizationOperationScope payload) {
        boolean declaredKey = payload.getObjectKeys().stream()
                .anyMatch(key -> "DECLARED".equals(key.getResolution()));
        Set<String> keyValueIds = new HashSet<String>();
        for (AuditAuthorizationOperationScope.KeyExpression key : payload.getObjectKeys()) {
            if (key.getValueId() != null) keyValueIds.add(key.getValueId());
        }
        // 检查（谓词）引用的值与操作对象键引用的值是否同链：键绑定 → 谓词输入的 valueId 交集。
        Set<String> predicateValueIds = new HashSet<String>();
        for (BusinessRelationFacts.Predicate predicate : nullSafe(scope.getPredicates())) {
            if (predicate.getInputs() == null) continue;
            for (BusinessRelationFacts.PredicateInput input : predicate.getInputs()) {
                if (input != null && input.getValueId() != null) predicateValueIds.add(input.getValueId());
            }
        }
        boolean sameValueChain = !keyValueIds.isEmpty() && !predicateValueIds.isEmpty()
                && !Collections.disjoint(predicateValueIds, keyValueIds);
        if (declaredKey && sameValueChain) {
            Relation relation = relation(result, "OBJECT_BINDING", "SUPPORTED",
                    "CHECK_AND_OPERATION_SHARE_DECLARED_VALUE_CHAIN");
            relation.getSourceRefs().add("/authorizationOperation/objectKeys");
            relation.getSourceRefs().add("/predicates");
            result.objectBindings.add(relation);
            // 值链相同仍不证明同对象实例：连接域/租户键/父键未闭合时保留限定。
            Relation instance = relation(result, "OBJECT_INSTANCE_IDENTITY", "UNRESOLVED",
                    "CONNECTION_DOMAIN_TENANT_PARENT_KEY_INSTANCE_UNRESOLVED");
            if ("UNRESOLVED".equals(payload.getConnectionDomain())) {
                instance.getConditionRefs().add("connectionDomain=UNRESOLVED");
            }
            result.objectBindings.add(instance);
            gap(result, "OBJECT_BINDING", "Repository/SQL/ORM 参数与返回值的同对象实例连接",
                    payload.getOperation().getFile() + ":" + payload.getOperation().getLine(),
                    "绑定检查对象与最终读写对象为同一实例（连接域、租户键、父键）",
                    instance);
            return;
        }
        Relation relation = relation(result, "OBJECT_BINDING", "UNRESOLVED",
                declaredKey ? "CHECK_TARGET_OPERATION_OBJECT_CONNECTION_UNRESOLVED" : "OBJECT_KEY_DECLARATION_MISSING");
        relation.getSourceRefs().add("/authorizationOperation/objectKeys");
        result.objectBindings.add(relation);
        gap(result, "OBJECT_BINDING", declaredKey ? "检查对象与实际操作目标的值链连接" : "对象键声明本身",
                payload.getOperation().getFile() + ":" + payload.getOperation().getLine(),
                "建立检查、读取、写入指向同一对象的键证据链",
                relation);
    }

    private static void deriveActionFieldBindings(AuditAuthorizationAnalysis result,
            AuditAuthorizationOperationScope payload, AuthorizationPolicyPack policy) {
        String reason = "UNKNOWN".equals(payload.getAction())
                ? "ACTION_KIND_UNRESOLVED_WRITE_CREATE_UPDATE_DISTINCTION_MISSING"
                : policy == null ? "ACTION_POLICY_APPLICABILITY_REQUIRES_POLICY" : null;
        if (reason == null) {
            List<AuthorizationPolicyPack.PolicyStatement> applicable =
                    policy.applicable(payload.getResourceType(), payload.getAction());
            Relation relation = relation(result, "ACTION_FIELD_BINDING", applicable.isEmpty()
                    ? "UNRESOLVED" : "SUPPORTED",
                    applicable.isEmpty() ? "NO_APPLICABLE_POLICY_STATEMENT_FOR_ACTION" : "ACTION_POLICY_APPLICABILITY_DECLARED");
            relation.getSourceRefs().add("/authorizationOperation/action");
            if (!applicable.isEmpty()) {
                for (AuthorizationPolicyPack.PolicyStatement statement : applicable) {
                    relation.getConditionRefs().add("policy:" + statement.getId());
                }
            }
            result.actionFieldBindings.add(relation);
            if (applicable.isEmpty()) {
                gap(result, "POLICY_SOURCE", "覆盖该资源与动作的政策条目",
                        payload.getResourceType(), "确认适用政策或标记政策权威缺失", relation);
            }
            return;
        }
        Relation relation = relation(result, "ACTION_FIELD_BINDING", "UNRESOLVED", reason);
        relation.getSourceRefs().add("/authorizationOperation/action");
        result.actionFieldBindings.add(relation);
        if ("ACTION_KIND_UNRESOLVED_WRITE_CREATE_UPDATE_DISTINCTION_MISSING".equals(reason)) {
            gap(result, "OBJECT_BINDING", "写操作 CREATE/UPDATE 语义区分",
                    payload.getOperation().getFile() + ":" + payload.getOperation().getLine(),
                    "依据实际写入语句区分创建与更新", relation);
        } else {
            gap(result, "POLICY_SOURCE", "已确认政策", payload.getResourceType(),
                    "提供经批准的政策包后重新判定动作适用性", relation);
        }
    }

    private static void derivePolicyObligations(AuditAuthorizationAnalysis result,
            AuditAuthorizationOperationScope payload, AuthorizationPolicyPack policy) {
        if (policy == null) {
            Relation relation = relation(result, "POLICY_OBLIGATION", "UNRESOLVED", "POLICY_SOURCE_UNRESOLVED");
            relation.getSourceRefs().add("/authorizationOperation/resourceType");
            result.policyObligations.add(relation);
            gap(result, "POLICY_SOURCE", "已确认业务政策（主体/租户/对象/动作/例外）",
                    payload.getResourceType(), "提供经批准的政策包；无政策时不判安全也不判越权", relation);
            return;
        }
        List<AuthorizationPolicyPack.PolicyStatement> applicable =
                policy.applicable(payload.getResourceType(), payload.getAction());
        Relation relation = relation(result, "POLICY_OBLIGATION", applicable.isEmpty() ? "UNRESOLVED" : "SUPPORTED",
                applicable.isEmpty() ? "NO_APPLICABLE_POLICY_STATEMENT" : "POLICY_APPLICABILITY_DECLARED");
        for (AuthorizationPolicyPack.PolicyStatement statement : applicable) {
            relation.getConditionRefs().add("policy:" + statement.getId());
        }
        result.policyObligations.add(relation);
        if (applicable.isEmpty()) {
            gap(result, "POLICY_SOURCE", "覆盖该资源类型的政策条目", payload.getResourceType(),
                    "确认政策适用范围或补充政策条目", relation);
        }
    }

    private static void deriveControlEffects(AuditAuthorizationAnalysis result, AuditScopeDefinition scope,
            AuditAuthorizationOperationScope payload, AuthorizationPolicyPack policy) {
        boolean hasControl = nullSafe(scope.getControlBindings()).stream()
                .anyMatch(control -> control.getPredicateId() != null);
        boolean hasPredicate = !nullSafe(scope.getPredicates()).isEmpty();
        boolean pythonCandidate = false;
        for (Map<String, Object> observation : nullSafe(scope.getObservations())) {
            Object rawControl = observation.get("pythonOperationControlRecheck");
            if (rawControl instanceof Map) {
                Map<?, ?> control = (Map<?, ?>) rawControl;
                for (String key : Arrays.asList("necessaryConditions", "preOperationCalls", "executionPaths")) {
                    Object candidates = control.get(key);
                    pythonCandidate |= candidates instanceof List && !((List<?>) candidates).isEmpty();
                }
            }
            Object operation = observation.get("pythonOperation");
            if (operation != null) {
                Map<?, ?> python = operation instanceof Map ? (Map<?, ?>) operation : MAPPER.convertValue(operation, Map.class);
                Object predicates = python.get("predicates");
                pythonCandidate |= predicates instanceof List && !((List<?>) predicates).isEmpty();
            }
        }
        hasPredicate |= pythonCandidate;
        if (!hasControl && !hasPredicate) {
            Relation refuted = relation(result, "CONTROL_EFFECT_CANDIDATE_PRESENCE", "UNRESOLVED",
                    "NO_FROZEN_CANDIDATE_DOES_NOT_PROVE_CONTROL_ABSENCE");
            refuted.getSourceRefs().add("/controlBindings");
            result.controlEffectCandidates.add(refuted);
            Relation counterexample = relation(result, "COUNTEREXAMPLE_CANDIDATE", "UNRESOLVED",
                    "CONTROL_ABSENT_PATH_POLICY_AND_EFFECT_CONFIRMATION_REQUIRED");
            counterexample.getSourceRefs().add("/controlBindings");
            result.counterexampleCandidates.add(counterexample);
            gap(result, "PATH_EFFECT", "可行路径与实际访问/副作用确认",
                    payload.getOperation().getFile() + ":" + payload.getOperation().getLine(),
                    "确认无检查路径可达该实际操作并产生访问或业务效果", counterexample);
            return;
        }
        Relation presence = relation(result, "CONTROL_EFFECT_CANDIDATE_PRESENCE", "SUPPORTED",
                "CONTROL_CANDIDATES_BOUND_TO_OPERATION");
        presence.getSourceRefs().add("/controlBindings");
        result.controlEffectCandidates.add(presence);
        Relation effect = relation(result, "CONTROL_EFFECT_ON_OPERATION", "UNRESOLVED",
                "RETURN_USAGE_FAILURE_PATH_EXCEPTION_AND_TARGET_REASSIGNMENT_UNRESOLVED");
        effect.getSourceRefs().add("/predicates");
        result.controlEffectCandidates.add(effect);
        gap(result, "PATH_EFFECT", "检查返回值使用、失败阻断、异常吞并与目标替换",
                payload.getOperation().getFile() + ":" + payload.getOperation().getLine(),
                "核实检查结果真正约束该操作的同对象同动作（§6.4 七项）", effect);
    }

    private static void deriveCollectionAuthorization(AuditAuthorizationAnalysis result,
            AuditAuthorizationOperationScope payload, AuthorizationPolicyPack policy) {
        if (!Arrays.asList("CREATE", "UPDATE", "DELETE").contains(payload.getAction())) return;
        long declaredKeys = payload.getObjectKeys().stream()
                .filter(key -> "DECLARED".equals(key.getResolution())).count();
        Relation relation = relation(result, "COLLECTION_PER_ITEM_AUTHZ", "UNRESOLVED",
                "BATCH_MEMBERSHIP_AND_PER_ITEM_CHECK_UNRESOLVED");
        relation.getSourceRefs().add("/authorizationOperation/objectKeys");
        relation.getConditionRefs().add("declaredKeys=" + declaredKeys);
        result.counterexampleCandidates.add(relation);
        gap(result, "COLLECTION_AUTHZ", "实际操作集合与已检查集合的逐项关系",
                payload.getOperation().getFile() + ":" + payload.getOperation().getLine(),
                "区分请求集合、查询集合、已检查集合与实际读写集合（§8）", relation);
    }

    private static Relation relation(AuditAuthorizationAnalysis result, String kind, String status, String reason) {
        Relation relation = new Relation();
        relation.setKind(kind);
        relation.setRelation(status);
        relation.setReasonCode(reason);
        relation.setRelationId("authz-relation:" + AuditRunContext.digest(Arrays.asList(VERSION,
                result.operationRef, kind, status, reason)));
        return relation;
    }

    private static void gap(AuditAuthorizationAnalysis result, String category, String missingFact,
            String targetRef, String requestedAction, Relation affected) {
        if (!GAP_CATEGORIES.contains(category) || result.gaps.size() >= MAX_GAPS) return;
        Gap gap = new Gap();
        gap.setCategory(category);
        gap.setMissingFact(missingFact);
        gap.setTargetRef(targetRef);
        gap.setRequestedAction(requestedAction);
        gap.getAffectedRelations().add(affected.getRelationId());
        gap.setGapId("authz-gap:" + AuditRunContext.digest(Arrays.asList(VERSION, result.operationRef,
                category, missingFact, targetRef)));
        result.gaps.add(gap);
    }

    private static void enforceBudget(AuditAuthorizationAnalysis result) {
        List<Relation> relations = new ArrayList<Relation>(allRelations(result));
        if (relations.size() > MAX_RELATIONS) {
            result.debts.add("AUTHZ_RELATION_LIMIT:" + relations.size());
        }
    }

    private static List<Relation> allRelations(AuditAuthorizationAnalysis analysis) {
        List<Relation> result = new ArrayList<Relation>();
        result.addAll(analysis.identityBindings);
        result.addAll(analysis.objectBindings);
        result.addAll(analysis.actionFieldBindings);
        result.addAll(analysis.policyObligations);
        result.addAll(analysis.controlEffectCandidates);
        result.addAll(analysis.counterexampleCandidates);
        return result;
    }

    private static <Type> List<Type> nullSafe(List<Type> values) {
        return values == null ? Collections.<Type>emptyList() : values;
    }

    private int serializedBytes() {
        try {
            return MAPPER.writeValueAsBytes(this).length;
        } catch (JsonProcessingException invalid) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_ANALYSIS_JSON", invalid);
        }
    }
}
