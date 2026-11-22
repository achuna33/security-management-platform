package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.AnnotationRouteEntryExtractor;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;
import java.util.zip.ZipFile;

import static org.junit.jupiter.api.Assertions.*;

/**
 * authorization-operation-inventory/1 规划器测试：从冻结 flow 单元展开逐操作授权单元、
 * 去重、操作帽截断留痕、首批支持域外语言可见不静默消失、确定性可重算（方案 §5.1/§12）。
 */
class AuditAuthorizationOperationPlannerTest {

    private static final Long SNAPSHOT = 7L;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static AuditRunContext context() {
        AuditRunContext context = new AuditRunContext();
        context.setProjectId(1L);
        context.setOwnerKind("ENTRY_PATROL");
        context.setOwnerId(2L);
        context.setSnapshotId(SNAPSHOT);
        context.setArtifactRef("artifact.zip");
        context.setArtifactSha256("sha");
        return context;
    }

    private static EntryVariant entry() {
        EntryRecord record = new EntryRecord();
        record.setLogicalId("app.routers:get_order");
        record.setFilePath("app/routers.py");
        record.setMethodName("get_order");
        record.setLine(10);
        record.setFramework("fastapi");
        record.setLanguage("python");
        return EntryVariant.from(SNAPSHOT, record);
    }

    private static Map<String, Object> pythonObservation(String entryKey, int queryLine) {
        Map<String, Object> operation = new TreeMap<String, Object>();
        operation.put("operationId", "op-" + queryLine);
        operation.put("resourceId", "res-orders");
        operation.put("api", "SELECT");
        operation.put("handlerRef", "app.routers:get_order");
        operation.put("handlerName", "get_order");
        operation.put("handlerLine", 10);
        Map<String, Object> querySource = new TreeMap<String, Object>();
        querySource.put("file", "app/dao.py");
        querySource.put("line", queryLine);
        operation.put("querySource", querySource);
        Map<String, Object> observation = new TreeMap<String, Object>();
        observation.put("entryKey", entryKey);
        observation.put("kind", "OBSERVED_PYTHON_AUTHORIZATION");
        observation.put("file", "app/routers.py");
        observation.put("methodName", "get_order");
        observation.put("line", 10);
        observation.put("sourceContract", "python-authorization/17");
        observation.put("pythonOperation", operation);
        return observation;
    }

    private static AuditPlanUnit flowUnit(EntryVariant entry, List<Map<String, Object>> observations) {
        AuditScopeDefinition scope = new AuditScopeDefinition();
        scope.setSnapshotId(SNAPSHOT);
        scope.setKind("FLOW_DISCOVERY");
        scope.setEntryKeys(new ArrayList<String>(Arrays.asList(entry.getEntryKey())));
        scope.setResourceCandidate("python-sa:res-orders");
        scope.getObservations().addAll(observations);
        AuditPlanUnit unit = AuditPlanUnit.of("flow:test", AuditPlanOrigin.BUSINESS_FLOW, 0.9,
                new ArrayList<String>(Arrays.asList(entry.getSourceFile())));
        unit.setScopeDefinition(scope);
        return unit;
    }

    @Test
    void expandsPythonOperationIntoAuthzUnitWithDeterministicKey() {
        EntryVariant entry = entry();
        List<AuditPlanUnit> flowUnits = new ArrayList<AuditPlanUnit>(
                Arrays.asList(flowUnit(entry, new ArrayList<Map<String, Object>>(Arrays.asList(pythonObservation(entry.getEntryKey(), 42))))));
        AuditAuthorizationOperationPlanner.PlannedOperations first =
                AuditAuthorizationOperationPlanner.plan(context(), new ArrayList<>(Arrays.asList(entry)), flowUnits, MAPPER, null, null);
        assertEquals(1, first.getUnits().size());
        AuditPlanUnit unit = first.getUnits().get(0);
        assertTrue(unit.getUnitKey().startsWith("authz:"));
        assertEquals(AuditPlanOrigin.OBJECT_AUTHORIZATION, unit.getOrigins().get(0));
        AuditScopeDefinition scope = unit.getScopeDefinition();
        assertDoesNotThrow(() -> scope.validate(SNAPSHOT));
        assertEquals("READ", scope.getAuthorizationOperation().getAction());
        assertEquals("python", scope.getAuthorizationOperation().getOperation().getLanguage());
        assertEquals("res-orders", scope.getAuthorizationOperation().getResourceType());
        assertTrue(scope.getAuthorizationOperation().getAdapterVersion().startsWith("python:fastapi/sqlalchemy:"));
        assertNotNull(scope.getAuthorizationOperation().getInventoryDigest());
        assertEquals(1, first.getInventory().getIdentifiedCount());
        assertEquals(1, first.getInventory().getProcessedCount());
        assertEquals(0, first.getInventory().getUnprocessedCount());
        // 确定性：同输入重算得到同一 unitKey 与清单。
        AuditAuthorizationOperationPlanner.PlannedOperations second =
                AuditAuthorizationOperationPlanner.plan(context(), new ArrayList<>(Arrays.asList(entry)), flowUnits, MAPPER, null, null);
        assertEquals(unit.getUnitKey(), second.getUnits().get(0).getUnitKey());
    }

    @Test
    void deduplicatesSameOperationAcrossObservations() {
        EntryVariant entry = entry();
        List<Map<String, Object>> observations = new ArrayList<Map<String, Object>>();
        observations.add(pythonObservation(entry.getEntryKey(), 42));
        observations.add(pythonObservation(entry.getEntryKey(), 42));
        AuditAuthorizationOperationPlanner.PlannedOperations planned =
                AuditAuthorizationOperationPlanner.plan(context(), new ArrayList<>(Arrays.asList(entry)),
                        new ArrayList<AuditPlanUnit>(Arrays.asList(flowUnit(entry, observations))), MAPPER, null, null);
        assertEquals(1, planned.getUnits().size(), "同一操作多观察不去重会虚增单元");
    }

    @Test
    void perEntryCapTruncatesWithVisibleUnprocessedRecord() {
        EntryVariant entry = entry();
        List<Map<String, Object>> observations = new ArrayList<Map<String, Object>>();
        for (int line = 1; line <= 10; line++) observations.add(pythonObservation(entry.getEntryKey(), line));
        AuditAuthorizationOperationPlanner.PlannedOperations planned =
                AuditAuthorizationOperationPlanner.plan(context(), new ArrayList<>(Arrays.asList(entry)),
                        new ArrayList<AuditPlanUnit>(Arrays.asList(flowUnit(entry, observations))), MAPPER, null, 8);
        assertEquals(8, planned.getUnits().size());
        assertEquals(10, planned.getInventory().getIdentifiedCount());
        assertEquals(2, planned.getInventory().getUnprocessedCount());
        assertTrue(planned.getInventory().getDebts().stream().anyMatch(debt -> debt.startsWith("AUTHZ_OPERATION_CAP_TRUNCATED:")));
        assertTrue(planned.getInventory().getDebts().contains("AUTHZ_INVENTORY_UNPROCESSED:2"),
                "被压缩操作必须进入未处理记录，不允许静默消失");
    }

    @Test
    void outOfFirstBatchLanguageStaysVisibleAsDebtNotSilentDrop() {
        EntryVariant entry = entry();
        Map<String, Object> observation = pythonObservation(entry.getEntryKey(), 42);
        observation.remove("pythonOperation");
        Map<String, Object> goOperation = new TreeMap<String, Object>();
        goOperation.put("operationId", "go-1");
        observation.put("goSqlOperation", goOperation);
        AuditAuthorizationOperationPlanner.PlannedOperations planned =
                AuditAuthorizationOperationPlanner.plan(context(), new ArrayList<>(Arrays.asList(entry)),
                        new ArrayList<AuditPlanUnit>(Arrays.asList(flowUnit(entry,
                                new ArrayList<Map<String, Object>>(Arrays.asList(observation))))), MAPPER, null, null);
        assertTrue(planned.getUnits().isEmpty());
        assertTrue(planned.getInventory().getDebts().contains("AUTHZ_ADAPTER_OUT_OF_FIRST_BATCH:go"),
                "域外语言在清单层可见，不得静默消失");
    }

    @Test
    void javaRepositoryOperationMapsIntoInventoryWithHonestActionSemantics() {
        EntryVariant entry = entry();
        Map<String, Object> observation = new TreeMap<String, Object>();
        observation.put("entryKey", entry.getEntryKey());
        observation.put("kind", "DECLARED_REPOSITORY_ENTITY_OPERATION");
        observation.put("file", "com/acme/OrderController.java");
        observation.put("methodName", "deleteOrder");
        observation.put("line", 30);
        Map<String, Object> operation = new TreeMap<String, Object>();
        operation.put("operationId", "java-op-1");
        operation.put("resourceId", "OrderEntity");
        operation.put("kind", "WRITE");
        operation.put("methodName", "deleteOrder");
        operation.put("methodLine", 88);
        Map<String, Object> source = new TreeMap<String, Object>();
        source.put("file", "com/acme/OrderRepository.java");
        source.put("line", 88);
        operation.put("source", source);
        operation.put("arguments", new ArrayList<String>(Arrays.asList("orderId")));
        observation.put("operation", operation);
        AuditAuthorizationOperationPlanner.PlannedOperations planned =
                AuditAuthorizationOperationPlanner.plan(context(), new ArrayList<>(Arrays.asList(entry)),
                        new ArrayList<AuditPlanUnit>(Arrays.asList(flowUnit(entry,
                                new ArrayList<Map<String, Object>>(Arrays.asList(observation))))), MAPPER, null, null);
        assertEquals(1, planned.getUnits().size());
        AuditAuthorizationOperationScope payload = planned.getUnits().get(0).getScopeDefinition().getAuthorizationOperation();
        assertEquals("UNKNOWN", payload.getAction(), "WRITE 不区分 CREATE/UPDATE 时保持 UNKNOWN，不虚构动作语义");
        assertEquals("java", payload.getOperation().getLanguage());
        assertEquals("com/acme/OrderRepository.java", payload.getOperation().getFile());
        assertEquals(1, payload.getObjectKeys().size());
        assertEquals("argument:0", payload.getObjectKeys().get(0).getKeyName());
    }

    @Test
    void rejectsInvalidCapChoice() {
        EntryVariant entry = entry();
        assertThrows(IllegalArgumentException.class, () -> AuditAuthorizationOperationPlanner.plan(context(),
                new ArrayList<>(Arrays.asList(entry)), new ArrayList<AuditPlanUnit>(), MAPPER, null, 7));
    }

    private static AuditAuthorizationOperationPlanner.PlannedOperations plan(EntryVariant entry,
            List<Map<String, Object>> observations) {
        return AuditAuthorizationOperationPlanner.plan(context(), Arrays.asList(entry),
                Arrays.asList(flowUnit(entry, observations)), MAPPER, "policy-snapshot", null);
    }

    private static Map<String, Object> javaObservation(EntryVariant entry) {
        Map<String, Object> observation = new TreeMap<String, Object>();
        observation.put("entryKey", entry.getEntryKey());
        observation.put("kind", "DECLARED_REPOSITORY_ENTITY_OPERATION");
        observation.put("file", "Handler.java");
        observation.put("line", 10);
        Map<String, Object> operation = new TreeMap<String, Object>();
        operation.put("operationId", "java-operation");
        operation.put("kind", "READ");
        operation.put("resourceId", "Order");
        operation.put("methodName", "read");
        operation.put("methodLine", 10);
        operation.put("arguments", Arrays.asList("orderId"));
        operation.put("argumentValueRefs", Arrays.asList("order-value"));
        Map<String, Object> source = new TreeMap<String, Object>();
        source.put("file", "Handler.java");
        source.put("line", 11);
        source.put("column", 3);
        source.put("byteStart", 100);
        source.put("byteEndExclusive", 125);
        operation.put("source", source);
        observation.put("operation", operation);
        return observation;
    }

    @Test
    void javaReferencesRetainKeysValuesPredicatesControlsAndPolicyWithoutNullCollections() throws Exception {
        EntryVariant entry = entry();
        Map<String, Object> observation = javaObservation(entry);
        observation.put("valueRefs", Arrays.asList("order-value"));
        observation.put("bindingRefs", Arrays.asList("key-binding"));
        observation.put("controlRefs", Arrays.asList("control"));
        AuditPlanUnit flow = flowUnit(entry, Arrays.asList(observation));
        AuditScopeDefinition original = flow.getScopeDefinition();
        BusinessRelationFacts.Value root = new BusinessRelationFacts.Value();
        root.setValueId("root-value");
        BusinessRelationFacts.Value argument = new BusinessRelationFacts.Value();
        argument.setValueId("order-value");
        argument.setInputs(Arrays.asList("root-value"));
        BusinessRelationFacts.KeyBinding key = new BusinessRelationFacts.KeyBinding();
        key.setBindingId("key-binding");
        key.setOperationId("java-operation");
        key.setValueId("order-value");
        BusinessRelationFacts.Predicate predicate = new BusinessRelationFacts.Predicate();
        predicate.setPredicateId("predicate");
        BusinessRelationFacts.PredicateInput input = new BusinessRelationFacts.PredicateInput();
        input.setValueId("root-value");
        predicate.setInputs(Arrays.asList(input));
        BusinessRelationFacts.ControlBinding control = new BusinessRelationFacts.ControlBinding();
        control.setBindingId("control");
        control.setOperationId("java-operation");
        control.setPredicateId("predicate");
        original.setValues(Arrays.asList(argument, root));
        original.setKeyBindings(Arrays.asList(key));
        original.setPredicates(Arrays.asList(predicate));
        original.setControlBindings(Arrays.asList(control));
        byte[] before = MAPPER.writeValueAsBytes(original);
        AuditScopeDefinition scope = AuditAuthorizationOperationPlanner.plan(context(), Arrays.asList(entry),
                Arrays.asList(flow), MAPPER, "policy-snapshot", null).getUnits().get(0).getScopeDefinition();
        assertDoesNotThrow(() -> scope.validate(SNAPSHOT));
        assertEquals(2, scope.getValues().size());
        assertEquals(Arrays.asList(key), scope.getKeyBindings());
        assertEquals(Arrays.asList(predicate), scope.getPredicates());
        assertEquals(Arrays.asList(control), scope.getControlBindings());
        assertEquals("order-value", scope.getAuthorizationOperation().getObjectKeys().get(0).getValueId());
        assertEquals("DECLARED", scope.getAuthorizationOperation().getObjectKeys().get(0).getResolution());
        assertEquals("policy-snapshot", scope.getAuthorizationOperation().getPolicyContextDigest());
        assertArrayEquals(before, MAPPER.writeValueAsBytes(original));
        AuditScopeDefinition restored = MAPPER.readValue(MAPPER.writeValueAsBytes(scope), AuditScopeDefinition.class);
        assertDoesNotThrow(() -> restored.validate(SNAPSHOT));
        assertEquals(scope.unitKey(), restored.unitKey());
    }

    @Test
    void retainsDistinctSameLineOperationsAndDeduplicatesOnlyTheSameSourceIdentity() {
        EntryVariant entry = entry();
        Map<String, Object> first = pythonObservation(entry.getEntryKey(), 42);
        Map<String, Object> second = MAPPER.convertValue(first, Map.class);
        Map<String, Object> secondOperation = (Map<String, Object>) second.get("pythonOperation");
        secondOperation.put("operationId", "other-operation");
        ((Map<String, Object>) secondOperation.get("querySource")).put("column", 80);
        Map<String, Object> where = new TreeMap<String, Object>();
        where.put("file", "app/dao.py");
        where.put("line", 42);
        where.put("column", 20);
        ((Map<String, Object>) first.get("pythonOperation")).put("whereSource", where);
        AuditAuthorizationOperationPlanner.PlannedOperations result = plan(entry, Arrays.asList(first, second, first));
        assertEquals(2, result.getUnits().size());
        assertEquals(2, result.getInventory().getIdentifiedCount());
        assertEquals(0, result.getInventory().getUnprocessedCount());
        assertNotEquals(result.getUnits().get(0).getUnitKey(), result.getUnits().get(1).getUnitKey());
        assertNotEquals(result.getUnits().get(0).getScopeDefinition().getAuthorizationOperation().operationRef(SNAPSHOT, entry.getEntryKey()),
                result.getUnits().get(1).getScopeDefinition().getAuthorizationOperation().operationRef(SNAPSHOT, entry.getEntryKey()));
    }

    @Test
    void sourceRangesDistinguishOperationsEvenWhenOriginalIdIsMissing() {
        EntryVariant entry = entry();
        Map<String, Object> first = pythonObservation(entry.getEntryKey(), 42);
        ((Map<String, Object>) first.get("pythonOperation")).remove("operationId");
        Map<String, Object> second = MAPPER.convertValue(first, Map.class);
        ((Map<String, Object>) ((Map<String, Object>) second.get("pythonOperation")).get("querySource")).put("column", 80);
        assertEquals(2, plan(entry, Arrays.asList(first, second)).getUnits().size());
    }

    @Test
    void distinctCallPathsRetainSeparateOperationIdentities() {
        EntryVariant entry = entry();
        Map<String, Object> first = javaObservation(entry);
        first.put("callPath", Arrays.asList("Handler#read", "Service#read"));
        Map<String, Object> second = MAPPER.convertValue(first, Map.class);
        second.put("callPath", Arrays.asList("Handler#read", "OtherService#read", "Service#read"));
        assertEquals(2, plan(entry, Arrays.asList(first, second)).getUnits().size());
    }

    @Test
    void rejectsModifiedPayloadEvenWithRecomputedKeyAndOriginalObservation() throws Exception {
        EntryVariant entry = entry();
        AuditScopeDefinition original = plan(entry, Arrays.asList(javaObservation(entry))).getUnits().get(0).getScopeDefinition();
        List<Consumer<AuditAuthorizationOperationScope>> mutations = Arrays.asList(
                payload -> payload.setAction("DELETE"),
                payload -> payload.getObjectKeys().get(0).setExpression("otherId"),
                payload -> payload.getObjectKeys().get(0).setValueId("other-value"),
                payload -> payload.getObjectKeys().get(0).setResolution("UNRESOLVED"),
                payload -> payload.setResourceType("OtherEntity"),
                payload -> payload.getOperation().setLine(99),
                payload -> payload.getOperation().setOperationId("other-operation"),
                payload -> payload.getOperation().setSourceDigest("other-digest"),
                payload -> payload.getOperation().setCallSiteLine(99),
                payload -> payload.setSourceContract("other-contract"),
                payload -> payload.setAdapterVersion("other-adapter"),
                payload -> payload.setConnectionDomain("other-connection"),
                payload -> payload.setEffectCandidates(Arrays.asList("WRITE")),
                payload -> payload.setSupportingFactRefs(Arrays.asList("/observations/1")));
        for (Consumer<AuditAuthorizationOperationScope> mutation : mutations) {
            AuditScopeDefinition modified = MAPPER.readValue(MAPPER.writeValueAsBytes(original), AuditScopeDefinition.class);
            mutation.accept(modified.getAuthorizationOperation());
            modified.getAuthorizationOperation().validate(SNAPSHOT, entry.getEntryKey());
            assertNotEquals(original.unitKey(), modified.unitKey());
            AuditScopeDefinition restored = MAPPER.readValue(MAPPER.writeValueAsBytes(modified), AuditScopeDefinition.class);
            assertEquals(original.getObservations(), restored.getObservations());
            assertThrows(IllegalArgumentException.class, () -> restored.validate(SNAPSHOT));
        }
    }

    @Test
    void rejectsMissingOrWrongEntrySourceAndKeepsNullArgumentReferenceUnresolved() {
        EntryVariant entry = entry();
        Map<String, Object> observation = javaObservation(entry);
        ((Map<String, Object>) observation.get("operation")).put("argumentValueRefs", Arrays.asList((String) null));
        AuditScopeDefinition scope = plan(entry, Arrays.asList(observation)).getUnits().get(0).getScopeDefinition();
        assertNull(scope.getAuthorizationOperation().getObjectKeys().get(0).getValueId());
        assertEquals("UNRESOLVED", scope.getAuthorizationOperation().getObjectKeys().get(0).getResolution());
        scope.getObservations().get(0).put("entryKey", "other-entry");
        assertThrows(IllegalArgumentException.class, () -> scope.validate(SNAPSHOT));
        scope.getObservations().clear();
        assertThrows(IllegalArgumentException.class, () -> scope.validate(SNAPSHOT));
    }

    @Test
    void retainsCompletePythonControlObservationAndResolvesVerifiedSameInputAlias() throws Exception {
        EntryVariant entry = entry();
        Map<String, Object> observation = pythonObservation(entry.getEntryKey(), 42);
        Map<String, Object> control = new TreeMap<String, Object>();
        control.put("version", "python-control/1");
        control.put("status", "PARTIAL");
        Map<String, Object> path = new TreeMap<String, Object>();
        path.put("conditions", Arrays.asList("order.owner_id == current_user.id"));
        path.put("failureEffect", "RAISE");
        control.put("executionPaths", Arrays.asList(path));
        observation.put("pythonOperationControlRecheck", control);
        AuditScopeDefinition direct = plan(entry, Arrays.asList(observation)).getUnits().get(0).getScopeDefinition();
        assertEquals(observation, direct.getObservations().get(0));
        assertNull(direct.getPredicates());
        assertNull(direct.getControlBindings());
        Map<String, Object> alias = new TreeMap<String, Object>();
        alias.put("sourceFactRef", "control-fact");
        alias.put("sourceFactDigest", AuditRunContext.digest(control));
        alias.put("version", control.get("version"));
        alias.put("status", control.get("status"));
        observation.put("pythonOperationControlRecheck", alias);
        AuditPlanUnit flow = flowUnit(entry, Arrays.asList(observation));
        Map<String, Object> table = new TreeMap<String, Object>();
        table.put("control-fact", control);
        flow.getScopeDefinition().setSourceFactTable(table);
        byte[] before = MAPPER.writeValueAsBytes(flow.getScopeDefinition());
        AuditScopeDefinition resolved = AuditAuthorizationOperationPlanner.plan(context(), Arrays.asList(entry),
                Arrays.asList(flow), MAPPER, "policy-snapshot", null).getUnits().get(0).getScopeDefinition();
        assertEquals(control, resolved.getObservations().get(0).get("pythonOperationControlRecheck"));
        assertEquals(direct.unitKey(), resolved.unitKey());
        assertArrayEquals(before, MAPPER.writeValueAsBytes(flow.getScopeDefinition()));
        alias.put("sourceFactDigest", "wrong-digest");
        assertThrows(IllegalArgumentException.class, () -> AuditAuthorizationOperationPlanner.plan(context(), Arrays.asList(entry),
                Arrays.asList(flow), MAPPER, "policy-snapshot", null));
        flow.getScopeDefinition().setSourceFactTable(null);
        assertThrows(IllegalArgumentException.class, () -> AuditAuthorizationOperationPlanner.plan(context(), Arrays.asList(entry),
                Arrays.asList(flow), MAPPER, "policy-snapshot", null));
    }

    @Test
    void inventoryDigestBindsCandidateIdentityEvenAtEqualCountsAndUnprocessedTail() {
        EntryVariant entry = entry();
        List<Map<String, Object>> observations = new ArrayList<Map<String, Object>>();
        for (int line = 1; line <= 10; line++) observations.add(pythonObservation(entry.getEntryKey(), line));
        AuditAuthorizationOperationPlanner.PlannedOperations first = plan(entry, observations);
        String unprocessedIdentity = first.getInventory().getCandidateIdentities().get(entry.getEntryKey()).get(9);
        for (Map<String, Object> observation : observations) {
            AuditAuthorizationOperationScope payload = AuditAuthorizationOperationScope.fromObservation(observation);
            if (unprocessedIdentity.equals(payload.operationRef(SNAPSHOT, entry.getEntryKey()))) {
                ((Map<String, Object>) observation.get("pythonOperation")).put("operationId", "changed-tail-operation");
                break;
            }
        }
        AuditAuthorizationOperationPlanner.PlannedOperations second = plan(entry, observations);
        assertEquals(first.getInventory().getPerEntry(), second.getInventory().getPerEntry());
        assertEquals(first.getInventory().getDebts(), second.getInventory().getDebts());
        assertNotEquals(first.getInventory().getInventoryDigest(), second.getInventory().getInventoryDigest());
        assertEquals(10, first.getInventory().getCandidateIdentities().get(entry.getEntryKey()).size());
        Collections.reverse(observations);
        assertEquals(second.getInventory(), plan(entry, observations).getInventory());
        Map<String, Object> unsupported = new TreeMap<String, Object>();
        unsupported.put("entryKey", entry.getEntryKey());
        unsupported.put("goSqlOperation", Collections.singletonMap("operationId", "go-operation"));
        observations.add(unsupported);
        AuditAuthorizationOperationPlanner.PlannedOperations withDebt = plan(entry, observations);
        assertEquals(second.getInventory().getIdentifiedCount(), withDebt.getInventory().getIdentifiedCount());
        assertNotEquals(second.getInventory().getInventoryDigest(), withDebt.getInventory().getInventoryDigest());
    }

    @Test
    void legacyFlowBytesAndKeyStayUnchangedWhenAuthorizationFieldsAreAbsent() throws Exception {
        String frozen = "{\"version\":\"snapshot-flow-scope/2.11\",\"snapshotId\":7,\"kind\":\"FLOW_DISCOVERY\",\"resourceCandidate\":null,\"entryKeys\":[],\"observations\":[],\"discoveryDebts\":[\"NO_RESOURCE_FACTS_OBSERVED\"]}";
        AuditScopeDefinition legacy = MAPPER.readValue(frozen, AuditScopeDefinition.class);
        assertEquals(frozen, MAPPER.writeValueAsString(legacy));
        assertEquals("flow:" + AuditRunContext.digest(MAPPER.readValue(frozen, Object.class)), legacy.unitKey());
        assertDoesNotThrow(() -> legacy.validate(SNAPSHOT));
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.java.controls.fixtureDir", matches = ".+")
    void actualWorkerReferencesReachAuthorizationPlanningThroughFrozenFlow() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.java.controls.fixtureDir"));
        Path archivePath = directory.resolve("source.zip");
        AnalysisResult worker = MAPPER.readValue(directory.resolve("worker-result.json").toFile(), AnalysisResult.class);
        Map<String, Object> facts = AuditWorkerFacts.combine(worker.getCallGraph(), worker.getBusinessRelationFacts());
        AuditRunContext context = context();
        context.setArtifactRef(archivePath.toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(archivePath)));
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true));
        byte[] handler;
        try (ZipFile archive = new ZipFile(archivePath.toFile()); java.io.InputStream input = archive.getInputStream(archive.getEntry("Handler.java"))) {
            java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int count;
            while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
            handler = output.toByteArray();
        }
        List<EntryVariant> entries = new ArrayList<EntryVariant>();
        for (EntryRecord record : AnnotationRouteEntryExtractor.extract(new String(handler, StandardCharsets.UTF_8), "Handler.java")) {
            record.setLanguage("java");
            entries.add(EntryVariant.from(SNAPSHOT, record));
        }
        assertFalse(entries.isEmpty());
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            List<AuditPlanUnit> flows = AuditFlowScopePlanner.plan(context, session, entries, facts);
            assertTrue(flows.stream().anyMatch(unit -> unit.getScopeDefinition().getValues() != null && !unit.getScopeDefinition().getValues().isEmpty()));
            assertTrue(flows.stream().anyMatch(unit -> unit.getScopeDefinition().getControlBindings() != null && !unit.getScopeDefinition().getControlBindings().isEmpty()));
            AuditAuthorizationOperationPlanner.PlannedOperations result = AuditAuthorizationOperationPlanner.plan(context, entries, flows, MAPPER, "policy-snapshot", null);
            assertFalse(result.getUnits().isEmpty());
            assertTrue(result.getUnits().stream().anyMatch(unit -> unit.getScopeDefinition().getPredicates() != null && !unit.getScopeDefinition().getPredicates().isEmpty()));
            for (AuditPlanUnit unit : result.getUnits()) {
                AuditScopeDefinition scope = MAPPER.readValue(MAPPER.writeValueAsBytes(unit.getScopeDefinition()), AuditScopeDefinition.class);
                assertDoesNotThrow(() -> scope.validate(SNAPSHOT));
                assertFalse(scope.getValues().isEmpty());
                assertFalse(scope.getKeyBindings().isEmpty());
                assertNotNull(scope.getAuthorizationOperation().getObjectKeys().get(0).getValueId());
                assertTrue(scope.getValues().stream().anyMatch(value -> value.getValueId().equals(scope.getAuthorizationOperation().getObjectKeys().get(0).getValueId())));
            }
        }
    }
}
