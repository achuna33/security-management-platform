package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.chain.adapter.ChainSnapshotAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.identity.ChainIdentity;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 链身份唯一函数测试（TODO-153/PR-A，INV-7 terminal 口径）。
 * 验收锚点：① snapshot 与枚举同链 chainId 相等；② 单节点链（terminalKey）；
 * ③ terminal 与 finding sink 不同仍稳定（sink 无关性）；④ identityKey 优先；
 * ⑤ 坏节点不抛（保留原值）；⑥ normalize 幂等；⑦ 行号变化不改身份。
 */
class ChainIdentityTest {

    private static final List<String> LOGICAL_NODES = Arrays.asList(
            "com.foo.Controller.handle()V",
            "com.foo.Service.exec(Ljava/lang/String;)V",
            "com.foo.Dao.query(Ljava/lang/String;)V");

    /** snapshot 路径：ChainSnapshotAdapter 产物。 */
    private static AuditChain snapshotChain(MethodRef findingSink) {
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("nodes", LOGICAL_NODES);
        snapshot.put("verdict", "PROVEN");
        snapshot.put("sourceKind", "http-param");
        List<AuditChain> chains = ChainSnapshotAdapter.fromSnapshots(
                Collections.singletonList(snapshot), findingSink, "sqli-001", "v3");
        assertEquals(1, chains.size());
        return chains.get(0);
    }

    /** 枚举路径：与 UnionGraphChainEnumerator.toChain 同构（节点 method=identityKey=key）。 */
    private static AuditChain enumerationChain() {
        MethodRef[] nodes = new MethodRef[LOGICAL_NODES.size()];
        for (int i = 0; i < LOGICAL_NODES.size(); i++) {
            nodes[i] = MethodRef.builder()
                    .method(LOGICAL_NODES.get(i)).identityKey(LOGICAL_NODES.get(i)).build();
        }
        AuditChainEdge[] edges = new AuditChainEdge[nodes.length - 1];
        for (int i = 1; i < nodes.length; i++) {
            edges[i - 1] = AuditChainEdge.builder()
                    .from(nodes[i - 1]).to(nodes[i])
                    .kind(ChainEdgeKind.UNKNOWN).origin(EdgeOrigin.SAST_SEEDED).build();
        }
        return ChainIdentity.normalize(AuditChain.builder()
                .sink(MethodRef.builder().file("src/Dao.java").method("query").line(9).build())
                .terminalKey(LOGICAL_NODES.get(LOGICAL_NODES.size() - 1))
                .edges(Arrays.asList(edges))
                .build());
    }

    @Test
    void 跨源同链_chainId相等_INV7() {
        AuditChain fromSnapshot = snapshotChain(
                MethodRef.builder().file("src/Dao.java").method("query").line(9).build());
        AuditChain fromEnumeration = enumerationChain();
        assertNotNull(fromSnapshot.getChainId());
        assertEquals(fromSnapshot.getChainId(), fromEnumeration.getChainId(),
                "同一物理链 snapshot 与枚举两来源 chainId 必须相等（INV-7/terminal 口径）");
        assertEquals(fromSnapshot.getTerminalKey(), fromEnumeration.getTerminalKey());
    }

    @Test
    void terminal与FindingSink不同_chainId仍稳定() {
        AuditChain sinkA = snapshotChain(
                MethodRef.builder().file("src/Dao.java").method("query").line(9).build());
        AuditChain sinkB = snapshotChain(
                MethodRef.builder().file("other/Never.java").method("elsewhere").line(1).build());
        assertEquals(sinkA.getChainId(), sinkB.getChainId(),
                "finding sink（展示口径）变化不得改变链身份");
    }

    @Test
    void 单节点链_terminalKey口径_identity成立() {
        String logicalId = "com.foo.Dao.query(Ljava/lang/String;)V";
        AuditChain single = ChainIdentity.normalize(AuditChain.builder()
                .terminalKey(logicalId)
                .sink(MethodRef.builder().file("src/Dao.java").method("query").build())
                .edges(Collections.<AuditChainEdge>emptyList())
                .build());
        assertEquals(logicalId, single.getTerminalKey());
        assertEquals(ChainNormalizer.chainId(
                        MethodRef.builder().method(logicalId).build(),
                        Collections.singletonList(MethodRef.builder().method(logicalId).build())),
                single.getChainId(),
                "单节点链身份 = chainId(terminal, [terminal])");
        assertEquals(Collections.singletonList(logicalId), ChainIdentity.nodeKeys(single));
    }

    @Test
    void identityKey优先于FileMethod与LogicalId直通() {
        MethodRef ref = MethodRef.builder()
                .file("src/Foo.java").method("bar").identityKey("engine:native/key").build();
        assertEquals("engine:native/key", ChainNormalizer.canonicalMethodKey(ref));
        // 空白 identityKey 回退 file#method；无 file 时 logicalId 直通
        assertEquals("src/foo.java#bar",
                ChainNormalizer.canonicalMethodKey(MethodRef.builder()
                        .file("src/Foo.java").method("bar").identityKey("  ").build()));
        assertEquals("com.foo.B.baz()V",
                ChainNormalizer.canonicalMethodKey(MethodRef.builder()
                        .method("com.foo.B.baz()V").build()));
    }

    @Test
    void 坏节点不抛_保留原值() {
        AuditChain broken = AuditChain.builder()
                .chainId("original-id")
                .sink(MethodRef.builder().file("src/A.java").method("a").build())
                .edges(Arrays.asList(AuditChainEdge.builder()
                        .from(MethodRef.builder().method("x()V").build())
                        .to(MethodRef.builder().file("no-method").build()) // method 空 → 不可解析
                        .build()))
                .build();
        // 不抛异常；chainId 保留原值
        assertEquals("original-id", ChainIdentity.chainId(broken));
        assertSame(broken, ChainIdentity.normalize(broken));
        // nodeKeys 对不可解析节点记 "?"
        assertTrue(ChainIdentity.nodeKeys(broken).contains("?"));
        // null 安全
        assertNull(ChainIdentity.chainId(null));
        assertNull(ChainIdentity.terminalKey(null));
        assertTrue(ChainIdentity.nodes(null).isEmpty());
    }

    @Test
    void normalize幂等_已归一链二轮不变() {
        AuditChain once = ChainIdentity.normalize(enumerationChain());
        AuditChain twice = ChainIdentity.normalize(once);
        assertSame(once, twice, "已归一的链应短路返回同一实例");
        assertEquals(enumerationChain().getChainId(), once.getChainId());
    }

    @Test
    void 行号变化不改变chainId() {
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("nodes", LOGICAL_NODES);
        snapshot.put("verdict", "PROVEN");
        AuditChain line9 = ChainSnapshotAdapter.fromSnapshots(
                Collections.singletonList(snapshot),
                MethodRef.builder().file("src/Dao.java").method("query").line(9).build(), "r", "v").get(0);
        AuditChain line99 = ChainSnapshotAdapter.fromSnapshots(
                Collections.singletonList(snapshot),
                MethodRef.builder().file("src/Dao.java").method("query").line(99).build(), "r", "v").get(0);
        assertEquals(line9.getChainId(), line99.getChainId());
    }

    @Test
    void 异链异id_路径或终点不同() {
        AuditChain a = snapshotChain(MethodRef.builder().file("A.java").method("a").build());
        Map<String, Object> other = new LinkedHashMap<String, Object>();
        other.put("nodes", Arrays.asList("com.foo.C.handle()V", "com.foo.Dao.query()V"));
        other.put("verdict", "PROVEN");
        AuditChain b = ChainSnapshotAdapter.fromSnapshots(
                Collections.singletonList(other),
                MethodRef.builder().file("A.java").method("a").build(), "r", "v").get(0);
        assertNotEquals(a.getChainId(), b.getChainId());
    }
}
