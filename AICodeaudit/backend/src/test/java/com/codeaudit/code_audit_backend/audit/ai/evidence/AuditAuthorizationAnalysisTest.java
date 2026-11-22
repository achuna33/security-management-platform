package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;

/**
 * business-authorization-obligations/1 契约测试：scope 校验矩阵、unitKey 前缀、
 * 分析器六类关系（含 REFUTED/SUPPORTED/UNRESOLVED 与降级链）、防篡改与运行指纹不变性。
 */
class AuditAuthorizationAnalysisTest {

    private static final Long SNAPSHOT = 7L;
    private static final String ENTRY = "entry-key-1";

    static AuditScopeDefinition authzScope(AuditAuthorizationOperationScope payload) {
        AuditScopeDefinition scope = new AuditScopeDefinition();
        scope.setVersion(AuditScopeDefinition.AUTHZ_VERSION);
        scope.setSnapshotId(SNAPSHOT);
        scope.setKind("AUTHORIZATION_OPERATION");
        scope.setEntryKeys(new ArrayList<>(Arrays.asList(ENTRY)));
        scope.setValues(new ArrayList<BusinessRelationFacts.Value>());
        scope.setKeyBindings(new ArrayList<BusinessRelationFacts.KeyBinding>());
        scope.setPredicates(new ArrayList<BusinessRelationFacts.Predicate>());
        scope.setControlBindings(new ArrayList<BusinessRelationFacts.ControlBinding>());
        Map<String, Object> source = new LinkedHashMap<String, Object>();
        source.put("file", payload.getOperation().getFile());
        source.put("line", payload.getOperation().getLine());
        Map<String, Object> operation = new LinkedHashMap<String, Object>();
        operation.put("operationId", "test-operation-1");
        operation.put("handlerName", payload.getOperation().getMethodName());
        operation.put("handlerLine", payload.getOperation().getLine());
        operation.put("querySource", source);
        operation.put("whereSource", source);
        operation.put("resourceId", payload.getResourceType());
        operation.put("api", "READ".equals(payload.getAction()) ? "SELECT" : payload.getAction());
        Map<String, Object> observation = new LinkedHashMap<String, Object>();
        observation.put("entryKey", ENTRY);
        observation.put("file", payload.getOperation().getCallSiteFile());
        observation.put("line", payload.getOperation().getCallSiteLine());
        observation.put("sourceContract", payload.getSourceContract());
        observation.put("pythonOperation", operation);
        scope.getObservations().add(observation);
        scope.setAuthorizationOperation(payload);
        return scope;
    }

    static AuditAuthorizationOperationScope payload(String action) {
        AuditAuthorizationOperationScope payload = new AuditAuthorizationOperationScope();
        payload.getAction();
        AuditAuthorizationOperationScope.OperationLocation location = new AuditAuthorizationOperationScope.OperationLocation();
        location.setFile("app/dao.py");
        location.setMethodName("get_order");
        location.setLine(42);
        location.setLanguage("python");
        location.setCallSiteFile("app/routers.py");
        location.setCallSiteLine(10);
        payload.setOperation(location);
        payload.setAction(action);
        payload.setAdapterVersion("python:fastapi/sqlalchemy:x");
        payload.setSourceContract("x");
        payload.setResourceType("res-orders");
        return payload;
    }

    static AuditAuthorizationOperationScope declaredKey(AuditAuthorizationOperationScope payload, String valueId) {
        AuditAuthorizationOperationScope.KeyExpression key = new AuditAuthorizationOperationScope.KeyExpression();
        key.setKeyName("where-clause");
        key.setExpression("order.id == :order_id");
        key.setValueId(valueId);
        key.setResolution("DECLARED");
        payload.getObjectKeys().add(key);
        return payload;
    }

    @Test
    void scopeValidatesWithAuthzPrefixAndRejectsStructuralViolations() {
        AuditScopeDefinition scope = authzScope(declaredKey(payload("READ"), "v1"));
        scope.setAuthorizationOperation(AuditAuthorizationOperationScope.fromObservation(scope.getObservations().get(0)));
        scope.validate(SNAPSHOT);
        assertTrue(scope.unitKey().startsWith("authz:"));
        assertThrows(IllegalArgumentException.class, () -> scope.validate(999L), "快照失配必须拒绝");
        AuditScopeDefinition twoEntries = authzScope(declaredKey(payload("READ"), "v1"));
        twoEntries.getEntryKeys().add("entry-key-2");
        assertThrows(IllegalArgumentException.class, () -> twoEntries.validate(SNAPSHOT));
        AuditScopeDefinition withN6 = authzScope(declaredKey(payload("READ"), "v1"));
        withN6.setBusinessInvariants(new AuditBusinessInvariantRelations());
        assertThrows(IllegalArgumentException.class, () -> withN6.validate(SNAPSHOT), "授权 scope 不得附加 N6 图");
        AuditAuthorizationOperationScope duplicateKey = declaredKey(declaredKey(payload("READ"), "v1"), "v2");
        assertThrows(IllegalArgumentException.class, () -> authzScope(duplicateKey).validate(SNAPSHOT),
                "键名重复必须拒绝");
    }

    @Test
    void operationRefIndependentOfScopeKeyAndDeterministic() {
        AuditAuthorizationOperationScope payload = declaredKey(payload("READ"), "v1");
        assertEquals(payload.operationRef(SNAPSHOT, ENTRY), payload.operationRef(SNAPSHOT, ENTRY));
        assertNotEquals(payload.operationRef(SNAPSHOT, ENTRY), payload.operationRef(SNAPSHOT, "other-entry"));
        assertNotEquals(payload.operationRef(SNAPSHOT, ENTRY), payload.operationRef(999L, ENTRY));
    }

    @Test
    void noFrozenControlCandidateDoesNotProveAbsenceAndEmitsInvestigationCandidate() {
        AuditAuthorizationAnalysis analysis = AuditAuthorizationAnalysis.derive(
                authzScope(declaredKey(payload("READ"), "v1")), null);
        AuditAuthorizationAnalysis.Relation presence = analysis.getControlEffectCandidates().stream()
                .filter(relation -> "CONTROL_EFFECT_CANDIDATE_PRESENCE".equals(relation.getKind())).findFirst().orElseThrow(AssertionError::new);
        assertEquals("UNRESOLVED", presence.getRelation(), "冻结事实缺少候选不能证明源码无控制");
        assertFalse(analysis.getCounterexampleCandidates().isEmpty(), "反驳后必须产生待核实的反例候选，而不是直接定论");
        assertTrue(analysis.getGaps().stream().anyMatch(gap -> "PATH_EFFECT".equals(gap.getCategory())));
        assertTrue(analysis.getDebts().contains("AUTHZ_POLICY_SOURCE_UNRESOLVED"));
    }

    @Test
    void pythonControlFactsAreNotMisreportedAsNoControl() {
        AuditScopeDefinition scope = authzScope(declaredKey(payload("READ"), "v1"));
        Map<String, Object> control = new LinkedHashMap<String, Object>();
        control.put("necessaryConditions", Collections.singletonList(Collections.singletonMap("requiredOutcome", false)));
        scope.getObservations().get(0).put("pythonOperationControlRecheck", control);
        AuditAuthorizationAnalysis analysis = AuditAuthorizationAnalysis.derive(scope, null);
        assertEquals("SUPPORTED", analysis.getControlEffectCandidates().get(0).getRelation());
        assertEquals("UNRESOLVED", analysis.getControlEffectCandidates().get(1).getRelation());
        assertEquals("UNKNOWN", analysis.verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
    }

    @Test
    void untrustedModelMapCannotSetVerifiedDimensionResults() {
        AuditScopeDefinition scope = authzScope(payload("READ"));
        Map<String, Object> forged = new LinkedHashMap<String, Object>();
        forged.put("version", AuditAuthorizationVerifiedFacts.VERSION);
        forged.put("scopeDigest", AuditRunContext.digest(scope));
        forged.put("dimensionGuards", Collections.singletonMap("OBJECT", Collections.singletonMap("relation", "SUPPORTED")));
        AuditAuthorizationAnalysis analysis = AuditAuthorizationAnalysis.derive(scope, null, forged);
        assertEquals("UNKNOWN", analysis.verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertTrue(analysis.getDebts().contains("AUTHZ_SEMANTIC_FACTS_UNVERIFIED_OR_INPUT_CHANGED"));
    }

    @Test
    void sharedValueChainSupportsObjectBindingButKeepsInstanceUnresolved() {
        AuditScopeDefinition scope = authzScope(declaredKey(payload("UPDATE"), "v1"));
        BusinessRelationFacts.Predicate predicate = new BusinessRelationFacts.Predicate();
        predicate.setPredicateId("p1");
        BusinessRelationFacts.PredicateInput input = new BusinessRelationFacts.PredicateInput();
        input.setValueId("v1");
        input.setSource(new BusinessRelationFacts.Source());
        predicate.setInputs(new ArrayList<>(Arrays.asList(input)));
        scope.getPredicates().add(predicate);
        BusinessRelationFacts.ControlBinding control = new BusinessRelationFacts.ControlBinding();
        control.setBindingId("b1");
        control.setPredicateId("p1");
        scope.getControlBindings().add(control);
        AuditAuthorizationAnalysis analysis = AuditAuthorizationAnalysis.derive(scope, null);
        AuditAuthorizationAnalysis.Relation binding = analysis.getObjectBindings().stream()
                .filter(relation -> "OBJECT_BINDING".equals(relation.getKind())).findFirst().orElseThrow(AssertionError::new);
        assertEquals("SUPPORTED", binding.getRelation(), "检查与操作共享声明值链时对象绑定成立");
        AuditAuthorizationAnalysis.Relation instance = analysis.getObjectBindings().stream()
                .filter(relation -> "OBJECT_INSTANCE_IDENTITY".equals(relation.getKind())).findFirst().orElseThrow(AssertionError::new);
        assertEquals("UNRESOLVED", instance.getRelation(), "值链相同不等于同对象实例；连接域/租户键未闭合必须保留未决");
    }

    @Test
    void policyNullKeepsObligationsUnresolvedAndPolicyPresentSupportsApplicability() {
        AuditScopeDefinition scope = authzScope(declaredKey(payload("READ"), null));
        AuditAuthorizationAnalysis withoutPolicy = AuditAuthorizationAnalysis.derive(scope, null);
        assertEquals("UNRESOLVED", withoutPolicy.getPolicyObligations().get(0).getRelation());
        assertEquals("POLICY_SOURCE_UNRESOLVED", withoutPolicy.getPolicyObligations().get(0).getReasonCode());

        AuthorizationPolicyPack pack = AuthorizationPolicyPackTest.validPack();
        AuditAuthorizationAnalysis withPolicy = AuditAuthorizationAnalysis.derive(scope, pack);
        assertEquals("SUPPORTED", withPolicy.getPolicyObligations().get(0).getRelation(), "政策条目适用性可成立");
        assertEquals("SUPPORTED", withPolicy.getActionFieldBindings().get(0).getRelation());
        assertTrue(withPolicy.getPolicyObligations().get(0).getConditionRefs().contains("policy:owner-read"));
    }

    @Test
    void writeActionKeepsCollectionPerItemAuthorizationUnresolved() {
        AuditAuthorizationAnalysis analysis = AuditAuthorizationAnalysis.derive(
                authzScope(declaredKey(payload("DELETE"), "v1")), null);
        assertTrue(analysis.getCounterexampleCandidates().stream()
                .anyMatch(relation -> "COLLECTION_PER_ITEM_AUTHZ".equals(relation.getKind())),
                "写动作必须保留逐项授权未决关系");
        assertTrue(analysis.getGaps().stream().anyMatch(gap -> "COLLECTION_AUTHZ".equals(gap.getCategory())));
    }

    @Test
    void validateRecomputeGuardsTampering() {
        AuditScopeDefinition scope = authzScope(declaredKey(payload("READ"), "v1"));
        AuthorizationPolicyPack pack = AuthorizationPolicyPackTest.validPack();
        AuditAuthorizationAnalysis analysis = AuditAuthorizationAnalysis.derive(scope, pack);
        assertDoesNotThrow(() -> analysis.validate(scope, pack));
        analysis.setDegradation("L1");
        assertThrows(IllegalArgumentException.class, () -> analysis.validate(scope, pack),
                "篡改后的分析不得通过重算校验");
    }

    @Test
    void runContextFingerprintIgnoresNullAuthorizationDigest() {
        AuditRunContext context = new AuditRunContext();
        context.setProjectId(1L);
        context.setOwnerKind("ENTRY_PATROL");
        context.setOwnerId(2L);
        context.setSnapshotId(7L);
        context.setArtifactRef("artifact.zip");
        context.setArtifactSha256("sha");
        context.setInventoryVersion("inv");
        context.setExtractorVersion("ext");
        context.setFactsDigest("facts");
        context.setPolicyDigest("policy");
        context.setConfigDigest("config");
        context.setModelFingerprint("model");
        context.setPromptDigest("prompt");
        context.setSkillDigest("skill");
        context.setToolsetDigest("toolset");
        context.setEvaluationMode("production");
        String fingerprint = context.fingerprint();
        context.setAuthorizationContextDigest(null);
        assertEquals(fingerprint, context.fingerprint(), "空授权摘要不得改变旧指纹");
        context.setAuthorizationContextDigest("pack-digest");
        assertNotEquals(fingerprint, context.fingerprint(), "政策变化必须创建新运行身份");
    }
}
