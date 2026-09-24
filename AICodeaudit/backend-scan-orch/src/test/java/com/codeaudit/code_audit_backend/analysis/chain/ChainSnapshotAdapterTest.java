package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.chain.adapter.ChainSnapshotAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 存量链快照（UnifiedFinding.chains / ChainSnapshot.toMap 形态）→ AuditChain 回放适配测试。
 * 验收锚点：解析零异常、注解字段（verdict/confidence/brokenHopIndex）不影响身份、重放 id 稳定。
 */
class ChainSnapshotAdapterTest {

    private static Map<String, Object> snapshot(List<String> nodes, String sourceKind,
                                                String verdict, Integer brokenHopIndex) {
        Map<String, Object> map = new LinkedHashMap<String, Object>();
        map.put("nodes", nodes);
        map.put("verdict", verdict);
        map.put("fullyPropagated", brokenHopIndex == null);
        map.put("sinkConfirmed", true);
        map.put("entryAssumed", false);
        if (sourceKind != null) {
            map.put("sourceKind", sourceKind);
        }
        map.put("totalHops", nodes.size() - 1);
        map.put("propagatedHops", nodes.size() - 1 - (brokenHopIndex == null ? 0 : 1));
        if (brokenHopIndex != null) {
            map.put("brokenHopIndex", brokenHopIndex);
        }
        map.put("propagatedFraction", brokenHopIndex == null ? 1.0 : 0.5);
        map.put("confidence", Double.valueOf(0.8));
        return map;
    }

    private static MethodRef sink() {
        return MethodRef.builder().file("src/main/java/Foo.java").method("exec").line(88).build();
    }

    @Test
    void 存量快照转链_结构完整() {
        List<Map<String, Object>> snapshots = Collections.singletonList(snapshot(
                Arrays.asList("com.foo.Controller.handle()V", "com.foo.Service.exec(Ljava/lang/String;)V"),
                "http-param", "PROVEN", null));
        List<AuditChain> chains = ChainSnapshotAdapter.fromSnapshots(snapshots, sink(), "sqli-001", "v3");
        assertEquals(1, chains.size());
        AuditChain chain = chains.get(0);
        assertEquals(1, chain.getEdges().size());
        assertEquals("com.foo.Controller.handle()V", chain.getEdges().get(0).getFrom().getMethod());
        assertEquals(EntryPointType.HTTP_ROUTE, chain.getEntry().getType());
        assertEquals("sqli-001", chain.getRuleKey());
        assertEquals("v3", chain.getRuleVersion());
        assertEquals(CoverageNote.Status.COMPLETE, chain.getCoverage().getStatus());
        assertTrue(chain.getChainId().matches("[0-9a-f]{64}"));
        assertTrue(chain.getEqClassKey().matches("[0-9a-f]{64}"));
        assertEquals(0, chain.getBackEdges().size());
    }

    @Test
    void 注解字段不影响身份_不同verdict同chainId() {
        List<String> nodes = Arrays.asList("com.foo.A.a()V", "com.foo.B.b()V", "com.foo.C.c()V");
        List<Map<String, Object>> healthy = Collections.singletonList(snapshot(nodes, "http-param", "PROVEN", null));
        List<Map<String, Object>> broken = Collections.singletonList(snapshot(nodes, "http-param", "PARTIAL", Integer.valueOf(1)));
        String idHealthy = ChainSnapshotAdapter.fromSnapshots(healthy, sink(), "r", "v").get(0).getChainId();
        String idBroken = ChainSnapshotAdapter.fromSnapshots(broken, sink(), "r", "v").get(0).getChainId();
        assertEquals(idHealthy, idBroken);
    }

    @Test
    void 含环节点_折叠后与直线链同id且留痕() {
        List<String> cyclic = Arrays.asList("com.foo.A.a()V", "com.foo.B.b()V", "com.foo.C.c()V",
                "com.foo.B.b()V", "com.foo.D.d()V");
        List<String> folded = Arrays.asList("com.foo.A.a()V", "com.foo.B.b()V", "com.foo.C.c()V", "com.foo.D.d()V");
        List<AuditChain> fromCyclic = ChainSnapshotAdapter.fromSnapshots(
                Collections.singletonList(snapshot(cyclic, "http-param", "PROVEN", null)), sink(), "r", "v");
        List<AuditChain> fromFolded = ChainSnapshotAdapter.fromSnapshots(
                Collections.singletonList(snapshot(folded, "http-param", "PROVEN", null)), sink(), "r", "v");
        assertEquals(1, fromCyclic.size());
        assertEquals(fromFolded.get(0).getChainId(), fromCyclic.get(0).getChainId());
        assertEquals(1, fromCyclic.get(0).getBackEdges().size());
        assertEquals(0, fromFolded.get(0).getBackEdges().size());
        // 边序列已归一化：折叠后 A→B→C→D 共 3 条边（含折叠边 C→B 不进 edges）
        assertEquals(3, fromCyclic.get(0).getEdges().size());
        assertEquals(3, fromFolded.get(0).getEdges().size());
    }

    @Test
    void 重放稳定_同批快照两轮转换id一致() {
        List<Map<String, Object>> snapshots = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < 5; i++) {
            snapshots.add(snapshot(Arrays.asList("com.foo.E.entry" + i + "()V", "com.foo.S.sink()V"),
                    "http-param", "PROVEN", null));
        }
        List<AuditChain> first = ChainSnapshotAdapter.fromSnapshots(snapshots, sink(), "r", "v");
        List<AuditChain> second = ChainSnapshotAdapter.fromSnapshots(snapshots, sink(), "r", "v");
        assertEquals(first.size(), second.size());
        for (int i = 0; i < first.size(); i++) {
            assertEquals(first.get(i).getChainId(), second.get(i).getChainId());
        }
        // 不同链之间 id 互异
        for (int i = 1; i < first.size(); i++) {
            assertNotEquals(first.get(0).getChainId(), first.get(i).getChainId());
        }
    }

    @Test
    void 脏数据防御_nodes缺失或单节点跳过不抛异常() {
        Map<String, Object> noNodes = new LinkedHashMap<String, Object>();
        noNodes.put("verdict", "PROVEN");
        Map<String, Object> singleNode = snapshot(
                Collections.singletonList("com.foo.Only.one()V"), "http-param", "PROVEN", null);
        Map<String, Object> notAList = new LinkedHashMap<String, Object>();
        notAList.put("nodes", "com.foo.A.a()V->com.foo.B.b()V");
        Map<String, Object> nullSnapshot = null;

        List<AuditChain> chains = ChainSnapshotAdapter.fromSnapshots(
                Arrays.asList(noNodes, singleNode, notAList, nullSnapshot), sink(), "r", "v");
        assertTrue(chains.isEmpty());
        assertTrue(ChainSnapshotAdapter.fromSnapshots(null, sink(), "r", "v").isEmpty());
    }
}
