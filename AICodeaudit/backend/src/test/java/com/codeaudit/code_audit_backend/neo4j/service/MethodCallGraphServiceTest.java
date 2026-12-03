package com.codeaudit.code_audit_backend.neo4j.service;

import com.codeaudit.code_audit_backend.config.ReflectionCallGraphProperties;
import com.codeaudit.code_audit_backend.config.ReflectionCallGraphSettings;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import com.codeaudit.code_audit_backend.utils.callgraph.AstInstructionMethodCallGraphGenerator;
import com.codeaudit.code_audit_backend.utils.callgraph.ReflectionCallGraphEnhancer;
import com.codeaudit.code_audit_backend.utils.callgraph.ThreePassPreScan;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;

class MethodCallGraphServiceTest {

    @Test
    void prescanReconcilesWildcardImportedImplementationRelationAfterAllTypesAreKnown() {
        String contract = "package com.demo.service;\n"
                + "public interface IUserService { void save(String value); }\n";
        String implementation = "package com.demo.service.impl;\n"
                + "import com.demo.service.*;\n"
                + "public class UserServiceImpl implements IUserService {\n"
                + "  public void save(String value) {}\n"
                + "}\n";
        Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
        // 令实现类排在接口之前，覆盖 ZIP/Map 的非确定遍历顺序。
        files.put("com/demo/service/impl/UserServiceImpl.java",
                implementation.getBytes(StandardCharsets.UTF_8));
        files.put("com/demo/service/IUserService.java", contract.getBytes(StandardCharsets.UTF_8));

        MethodCallGraphService service = new MethodCallGraphService(null, null);
        Map<String, String> index = service.preScanAllDeclarations(files);

        assertTrue(MethodCallGraphGenerator.findImplementationMethodTargets(
                        index,
                        "com.demo.service.IUserService",
                        "save",
                        1,
                        "(Ljava/lang/String;)",
                        5)
                        .contains("com.demo.service.impl.UserServiceImpl.save(Ljava/lang/String;)"),
                "全量预扫描后应重建通配符导入的接口实现关系");
    }

    @Test
    void resolveRelationshipSourceMarksJavaAndBytecodeEdges() {
        assertEquals("SOURCE", MethodCallGraphService.resolveRelationshipSource("com/demo/Foo.java"));
        assertEquals("BYTECODE", MethodCallGraphService.resolveRelationshipSource("com/demo/Foo.class"));
    }

    @Test
    void resolveRelationshipSourceMarksCommonSyntheticBytecodeEdges() {
        assertEquals("SYNTHETIC", MethodCallGraphService.resolveRelationshipSource("com/demo/Foo$1.class"));
        assertEquals("SYNTHETIC", MethodCallGraphService.resolveRelationshipSource("com/demo/Foo$$Lambda$42.class"));
        assertTrue(MethodCallGraphService.isSyntheticClassEntry("com/demo/Foo$1$Local.class"));
        assertFalse(MethodCallGraphService.isSyntheticClassEntry("com/demo/Foo$Inner.class"));
    }

    @Test
    void parseCallGraphFileMarksDynamicReflectionFallbackReason() {
        ReflectionCallGraphSettings previous = ReflectionCallGraphSettings.current();
        ReflectionCallGraphSettings enabled = new ReflectionCallGraphSettings();
        ReflectionCallGraphProperties props = new ReflectionCallGraphProperties();
        props.setEnabled(true);
        props.setDynamicMethodNameFallback(true);
        props.setMaxTargetsPerSite(12);
        enabled.apply(props);
        ReflectionCallGraphSettings.overrideInstance(enabled);
        try {
            String targetClass = "com.example.vuln.CommandExecutor";
            String targetSource = "package com.example.vuln;\n"
                    + "public class CommandExecutor {\n"
                    + "    public void run(String cmd) { Runtime.getRuntime().exec(cmd); }\n"
                    + "}\n";
            MethodCallGraphGenerator prescan = new ThreePassPreScan();
            prescan.preScanDeclarations(targetSource.getBytes(StandardCharsets.UTF_8), targetClass);
            AstInstructionMethodCallGraphGenerator generator =
                    new AstInstructionMethodCallGraphGenerator(prescan.getGlobalDeclarationIndex());

            String callerSource = "package com.example.vuln;\n"
                    + "public class ReflectiveCaller {\n"
                    + "    private String userInput;\n"
                    + "    public void reflectCall(String methodName) throws Exception {\n"
                    + "        CommandExecutor.class.getMethod(methodName, String.class)\n"
                    + "            .invoke(null, userInput);\n"
                    + "    }\n"
                    + "}\n";
            MethodCallGraphService service = new MethodCallGraphService(null, null);
            CallGraphFilePayload payload = service.parseCallGraphFile(
                    "com/example/vuln/ReflectiveCaller.java",
                    generator,
                    callerSource.getBytes(StandardCharsets.UTF_8),
                    "com.example.vuln.ReflectiveCaller",
                    100L,
                    false);

            List<Map<String, Object>> relationships = payload.getRelationships();
            boolean found = false;
            for (Map<String, Object> rel : relationships) {
                Object calleeId = rel.get("calleeId");
                if (calleeId != null && String.valueOf(calleeId).contains("CommandExecutor.run")) {
                    found = true;
                    assertEquals(ReflectionCallGraphEnhancer.SYNTHETIC_REASON_DYNAMIC_FALLBACK,
                            rel.get("syntheticReason"));
                    assertTrue(String.valueOf(rel.get("sources")).contains("SYNTHETIC"),
                            "动态反射回退边应标记 SYNTHETIC，实际: " + rel);
                }
            }
            assertTrue(found, "应生成动态反射回退目标边，实际: " + relationships);
        } finally {
            ReflectionCallGraphSettings.overrideInstance(previous);
        }
    }

    @Test
    void persistProjectCallGraphWritesNodesAndRelationshipsInDeterministicOrder() {
        RecordingWriteService writeService = new RecordingWriteService();
        TestableMethodCallGraphService service = new TestableMethodCallGraphService(writeService);

        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        accumulator.merge(new CallGraphFilePayload("Foo.java", "Foo",
                Arrays.asList(node("node-c"), node("node-a"), node("node-b")),
                Arrays.asList(
                        relationship("caller-b", "callee-a", "SOURCE"),
                        relationship("caller-a", "callee-z", "SOURCE"),
                        relationship("caller-a", "callee-a", "SOURCE"))));

        service.persistProjectCallGraph(42L, accumulator);

        assertEquals(Arrays.asList("node-a", "node-b", "node-c"),
                ids(writeService.nodeChunks.get(0), "id"));
        assertEquals(Arrays.asList("caller-a->callee-a", "caller-a->callee-z", "caller-b->callee-a"),
                edgeKeys(writeService.relationshipChunks.get(0)));
    }

    @Test
    void fullBuildStagesPendingBuildIdInsteadOfOverwritingFormalBuildId() {
        RecordingWriteService writeService = new RecordingWriteService();
        TestableMethodCallGraphService service = new TestableMethodCallGraphService(writeService);

        service.persistProjectCallGraph(42L, accumulatorWithOneRelationship(), null, "build-1");

        assertEquals("build-1", writeService.nodeChunks.get(0).get(0).get("pendingGraphBuildId"));
        assertEquals("build-1", writeService.relationshipChunks.get(0).get(0).get("pendingGraphBuildId"));
        assertFalse(writeService.nodeChunks.get(0).get(0).containsKey("graphBuildId"));
        assertFalse(writeService.relationshipChunks.get(0).get(0).containsKey("graphBuildId"));
    }

    @Test
    void cleanupPromotesPendingGraphBeforeRemovingStaleGraphData() {
        com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository repository =
                mock(com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository.class);
        MethodCallGraphService service = new MethodCallGraphService(repository, new RecordingWriteService());

        service.cleanupProjectGraphBuild(42L, "build-1");

        org.mockito.InOrder order = inOrder(repository);
        // Phase2b：清理改分批（Batch 变体，带批次上限）——先提升边/节点，再删旧边/节点
        order.verify(repository).promotePendingCallRelationshipsForGraphBuildBatch(42L, "build-1", 5000);
        order.verify(repository).promotePendingMethodNodesForGraphBuildBatch(42L, "build-1", 5000);
        order.verify(repository).deleteStaleCallRelationshipsForGraphBuildBatch(42L, "build-1", 5000);
        order.verify(repository).deleteStaleMethodNodesForGraphBuildBatch(42L, "build-1", 5000);
    }

    @Test
    void rollbackRemovesNewPendingDataBeforeClearingOldPendingMarks() {
        com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository repository =
                mock(com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository.class);
        MethodCallGraphService service = new MethodCallGraphService(repository, new RecordingWriteService());

        service.rollbackProjectGraphBuild(42L, "build-1");

        org.mockito.InOrder order = inOrder(repository);
        // Phase2b：回滚改分批删除（Batch 变体，带批次上限）——先删关系再删节点
        order.verify(repository).deleteNewPendingCallRelationshipsForGraphBuildBatch(42L, "build-1", 5000);
        order.verify(repository).deleteNewPendingMethodNodesForGraphBuildBatch(42L, "build-1", 5000);
        order.verify(repository).clearPendingCallBuildForProject(42L, "build-1");
        order.verify(repository).clearPendingMethodBuildForProject(42L, "build-1");
    }

    @Test
    void transientRelationshipDeadlockIsRetriedAndCanRecover() {
        RecordingWriteService writeService = new RecordingWriteService();
        writeService.relationshipFailuresRemaining = 1;
        writeService.relationshipFailure =
                new RuntimeException("Neo.TransientError.Transaction.DeadlockDetected");
        TestableMethodCallGraphService service = new TestableMethodCallGraphService(writeService);

        service.persistProjectCallGraph(42L, accumulatorWithOneRelationship());

        assertEquals(2, writeService.relationshipWriteAttempts);
        assertEquals(1, service.retryDelays.size());
        assertTrue(service.retryDelays.get(0) >= 150L);
    }

    @Test
    void nonTransientRelationshipFailureDoesNotRetry() {
        RecordingWriteService writeService = new RecordingWriteService();
        writeService.relationshipFailuresRemaining = 10;
        writeService.relationshipFailure =
                new RuntimeException("Neo.ClientError.Statement.SyntaxError");
        TestableMethodCallGraphService service = new TestableMethodCallGraphService(writeService);

        CallGraphFileSaveException error = assertThrows(CallGraphFileSaveException.class,
                () -> service.persistProjectCallGraph(42L, accumulatorWithOneRelationship()));

        assertTrue(error.getMessage().contains("非瞬态错误"));
        assertEquals(1, writeService.relationshipWriteAttempts);
        assertTrue(service.retryDelays.isEmpty());
    }

    @Test
    void transientRelationshipFailureExhaustionThrowsCallGraphFileSaveException() {
        RecordingWriteService writeService = new RecordingWriteService();
        writeService.relationshipFailuresRemaining = 10;
        writeService.relationshipFailure =
                new RuntimeException("Neo.TransientError.Transaction.DeadlockDetected");
        TestableMethodCallGraphService service = new TestableMethodCallGraphService(writeService);

        CallGraphFileSaveException error = assertThrows(CallGraphFileSaveException.class,
                () -> service.persistProjectCallGraph(42L, accumulatorWithOneRelationship()));

        assertTrue(error.getMessage().contains("重试耗尽"));
        assertEquals(MethodCallGraphService.NEO4J_WRITE_MAX_ATTEMPTS,
                writeService.relationshipWriteAttempts);
        assertEquals(MethodCallGraphService.NEO4J_WRITE_MAX_ATTEMPTS - 1,
                service.retryDelays.size());
    }

    private static CallGraphProjectAccumulator accumulatorWithOneRelationship() {
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        accumulator.merge(new CallGraphFilePayload("Foo.java", "Foo",
                Arrays.asList(node("caller"), node("callee")),
                Collections.singletonList(relationship("caller", "callee", "SOURCE"))));
        return accumulator;
    }

    private static Map<String, Object> node(String id) {
        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", id);
        return node;
    }

    private static Map<String, Object> relationship(String callerId, String calleeId, String source) {
        Map<String, Object> rel = new HashMap<String, Object>();
        rel.put("callerId", callerId);
        rel.put("calleeId", calleeId);
        rel.put("sources", Collections.singletonList(source));
        return rel;
    }

    private static List<String> ids(List<Map<String, Object>> maps, String fieldName) {
        List<String> ids = new ArrayList<String>();
        for (Map<String, Object> map : maps) {
            ids.add(String.valueOf(map.get(fieldName)));
        }
        return ids;
    }

    private static List<String> edgeKeys(List<Map<String, Object>> relationships) {
        List<String> keys = new ArrayList<String>();
        for (Map<String, Object> rel : relationships) {
            keys.add(rel.get("callerId") + "->" + rel.get("calleeId"));
        }
        return keys;
    }

    private static final class TestableMethodCallGraphService extends MethodCallGraphService {
        private final List<Long> retryDelays = new ArrayList<Long>();

        TestableMethodCallGraphService(MethodCallGraphWriteService writeService) {
            super(null, writeService);
        }

        @Override
        void sleepBeforeRetry(Long projectId, String context, long delayMs) {
            retryDelays.add(delayMs);
        }
    }

    private static final class RecordingWriteService extends MethodCallGraphWriteService {
        private final List<List<Map<String, Object>>> nodeChunks =
                new ArrayList<List<Map<String, Object>>>();
        private final List<List<Map<String, Object>>> relationshipChunks =
                new ArrayList<List<Map<String, Object>>>();
        private int relationshipWriteAttempts;
        private int relationshipFailuresRemaining;
        private RuntimeException relationshipFailure;

        RecordingWriteService() {
            super(null);
        }

        @Override
        public void mergeMethodNodes(List<Map<String, Object>> methodNodes) {
            nodeChunks.add(new ArrayList<Map<String, Object>>(methodNodes));
        }

        @Override
        public void mergeCallRelationships(List<Map<String, Object>> relationships) {
            relationshipWriteAttempts++;
            relationshipChunks.add(new ArrayList<Map<String, Object>>(relationships));
            if (relationshipFailuresRemaining > 0) {
                relationshipFailuresRemaining--;
                throw relationshipFailure;
            }
        }

        @Override
        public void mergeCallGraph(List<Map<String, Object>> methodNodes,
                                   List<Map<String, Object>> relationships) {
            mergeMethodNodes(methodNodes);
            mergeCallRelationships(relationships);
        }
    }
}
