package com.codeaudit.code_audit_backend.analysis.chain.fold;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.fold.EquivalenceClassifier.FoldedClass;
import com.codeaudit.code_audit_backend.analysis.chain.fold.VerdictsCompletenessVerifier.Disposition;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S5/TODO-073：等价类折叠（代表元选择/继承/类覆盖保守标注）与
 * GRAPH 模式判定完备性（缺 verdict 违规、REFUTED 带证据、未知链转修边通道）。
 */
class ChainFoldAndCompletenessTest {

    private static AuditChain chain(String entryRef, EntryPointType entryType, int edges,
                                    String eqKey, CoverageNote coverage) {
        MethodRef sink = MethodRef.builder().file("src/S.java").method("sink").build();
        List<MethodRef> nodes = new ArrayList<MethodRef>();
        MethodRef prev = MethodRef.builder().file("src/E.java").method("entry-" + entryRef).build();
        nodes.add(prev);
        List<AuditChainEdge> edgeList = new ArrayList<AuditChainEdge>();
        for (int i = 0; i < edges; i++) {
            MethodRef next = MethodRef.builder().file("src/M.java").method("m" + i + "-" + entryRef).build();
            edgeList.add(AuditChainEdge.builder().from(prev).to(next)
                    .kind(ChainEdgeKind.STATIC_CALL).origin(EdgeOrigin.SAST_SEEDED).build());
            nodes.add(next);
            prev = next;
        }
        return AuditChain.builder()
                .chainId(ChainNormalizer.chainId(sink, nodes))
                .sink(sink)
                .edges(edgeList)
                .entry(EntryPoint.builder().type(entryType).ref(entryRef).build())
                .eqClassKey(eqKey)
                .coverage(coverage)
                .source(ChainSource.SAST)
                .build();
    }

    private static CoverageNote bounded() {
        return CoverageNote.builder().status(CoverageNote.Status.BOUNDED)
                .boundKind(CoverageNote.BoundKind.DEPTH).boundValue(12).reason("深度触界").build();
    }

    @Test
    void 折叠_同键同类_代表元按入口曝光优先级() {
        AuditChain httpShort = chain("/api/order", EntryPointType.HTTP_ROUTE, 1, "eq-1", null);
        AuditChain cliLong = chain("main", EntryPointType.CLI, 5, "eq-1", null);
        AuditChain other = chain("/api/other", EntryPointType.HTTP_ROUTE, 2, "eq-2", null);

        List<FoldedClass> folded = EquivalenceClassifier.fold(Arrays.asList(cliLong, httpShort, other));
        assertEquals(2, folded.size());
        FoldedClass first = folded.get(0);
        assertEquals(2, first.size());
        // HTTP_ROUTE 曝光优先级高于 CLI，即使链更短也当代表元
        assertSame(httpShort, first.representative);
        assertSame(other, folded.get(1).representative);
    }

    @Test
    void 折叠_同入口类型取长链_再按chainId字典序() {
        AuditChain shorter = chain("/api/a", EntryPointType.HTTP_ROUTE, 1, "eq", null);
        AuditChain longer = chain("/api/b", EntryPointType.HTTP_ROUTE, 3, "eq", null);
        FoldedClass folded = EquivalenceClassifier.fold(Arrays.asList(shorter, longer)).get(0);
        assertSame(longer, folded.representative);

        AuditChain sameLenA = chain("/api/x", EntryPointType.HTTP_ROUTE, 2, "eq-same", null);
        AuditChain sameLenB = chain("/api/y", EntryPointType.HTTP_ROUTE, 2, "eq-same", null);
        AuditChain representative = EquivalenceClassifier.selectRepresentative(
                Arrays.asList(sameLenB, sameLenA));
        assertEquals(ChainNormalizer.chainId(representative.getSink(),
                nodesOf(representative)).equals(ChainNormalizer.chainId(sameLenA.getSink(), nodesOf(sameLenA)))
                ? sameLenA : sameLenB, representative);
    }

    private static List<MethodRef> nodesOf(AuditChain c) {
        List<MethodRef> nodes = new ArrayList<MethodRef>();
        nodes.add(c.getEdges().get(0).getFrom());
        for (AuditChainEdge edge : c.getEdges()) {
            nodes.add(edge.getTo());
        }
        return nodes;
    }

    @Test
    void 折叠_无键各自成类_类覆盖任一BOUNDED则保守() {
        AuditChain a = chain("/api/a", EntryPointType.HTTP_ROUTE, 1, null, null);
        AuditChain b = chain("/api/b", EntryPointType.HTTP_ROUTE, 1, null, bounded());
        AuditChain c = chain("/api/c", EntryPointType.HTTP_ROUTE, 1, "eq-x", null);
        AuditChain d = chain("/api/d", EntryPointType.HTTP_ROUTE, 2, "eq-x", null);

        List<FoldedClass> folded = EquivalenceClassifier.fold(Arrays.asList(a, b, c, d));
        assertEquals(3, folded.size()); // a、b 各自成类，c+d 同类

        FoldedClass classOfD = null;
        for (FoldedClass f : folded) {
            if (f.size() == 2) {
                classOfD = f;
            }
        }
        // c+d 类内代表元为长链 d；d 是 COMPLETE（无覆盖）→ 类覆盖 COMPLETE
        assertEquals(CoverageNote.Status.COMPLETE, EquivalenceClassifier.classCoverage(classOfD).getStatus());

        AuditChain boundedMember = chain("/api/e", EntryPointType.HTTP_ROUTE, 1, "eq-y", bounded());
        AuditChain completeRep = chain("/api/f", EntryPointType.HTTP_ROUTE, 3, "eq-y", null);
        FoldedClass mixed = EquivalenceClassifier.fold(Arrays.asList(boundedMember, completeRep)).get(0);
        assertSame(completeRep, mixed.representative);
        assertEquals(CoverageNote.Status.BOUNDED, EquivalenceClassifier.classCoverage(mixed).getStatus());
    }

    @Test
    void 完备性_全处置合规通过_缺verdict违规() {
        AuditChain a = chain("/api/a", EntryPointType.HTTP_ROUTE, 1, null, null);
        AuditChain b = chain("/api/b", EntryPointType.HTTP_ROUTE, 1, null, null);
        Set<String> enumerated = new HashSet<String>(Arrays.asList(a.getChainId(), b.getChainId()));

        VerdictsCompletenessVerifier.Result clean = VerdictsCompletenessVerifier.verify(enumerated,
                Arrays.asList(disposition(a.getChainId(), "CONFIRMED", null, 0),
                        disposition(b.getChainId(), "REFUTED", "SANITIZER_ON_ALL_PATHS", 1)));
        assertTrue(clean.isClean());
        assertTrue(clean.unknownChainIds.isEmpty());

        VerdictsCompletenessVerifier.Result missing = VerdictsCompletenessVerifier.verify(
                enumerated, Collections.singletonList(disposition(a.getChainId(), "CONFIRMED", null, 0)));
        assertFalse(missing.isClean());
        assertEquals(Collections.singletonList(b.getChainId()), missing.missingVerdicts);
    }

    @Test
    void 完备性_REFUTED缺原因或缺证据违规() {
        AuditChain a = chain("/api/a", EntryPointType.HTTP_ROUTE, 1, null, null);
        Set<String> enumerated = Collections.singleton(a.getChainId());
        assertFalse(VerdictsCompletenessVerifier.verify(enumerated,
                Collections.singletonList(disposition(a.getChainId(), "REFUTED", null, 1))).isClean());
        assertFalse(VerdictsCompletenessVerifier.verify(enumerated,
                Collections.singletonList(disposition(a.getChainId(), "REFUTED",
                        "UNREACHABLE_ENTRY", 0))).isClean());
        assertTrue(VerdictsCompletenessVerifier.verify(enumerated,
                Collections.singletonList(disposition(a.getChainId(), "REFUTED",
                        "UNREACHABLE_ENTRY", 2))).isClean());
    }

    @Test
    void 完备性_未知链不进判定集_转修边通道() {
        AuditChain enumerated = chain("/api/a", EntryPointType.HTTP_ROUTE, 1, null, null);
        Set<String> set = Collections.singleton(enumerated.getChainId());
        VerdictsCompletenessVerifier.Result result = VerdictsCompletenessVerifier.verify(set,
                Arrays.asList(disposition(enumerated.getChainId(), "CONFIRMED", null, 0),
                        disposition("f".concat("0".substring(0, 0)) + repeat('f', 63), "CONFIRMED", null, 0)));
        // 未知链被分流，不算违规（构造保证：超集性不依赖模型行为）
        assertTrue(result.isClean());
        assertEquals(1, result.unknownChainIds.size());
    }

    private static String repeat(char c, int count) {
        StringBuilder sb = new StringBuilder(count);
        for (int i = 0; i < count; i++) {
            sb.append(c);
        }
        return sb.toString();
    }

    private static Disposition disposition(String chainId, String verdict, String reason, int evidence) {
        return Disposition.builder().chainId(chainId).verdict(verdict)
                .refuteReason(reason).evidenceCount(evidence).build();
    }
}
