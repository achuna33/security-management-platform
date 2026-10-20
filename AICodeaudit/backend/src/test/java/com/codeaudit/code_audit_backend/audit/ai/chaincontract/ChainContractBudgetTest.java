package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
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
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-153/PR-C：注入/校验同源预算——cap 确定性/顺序保持/缺失兜底优先/入口优先级/0 与越界。
 */
class ChainContractBudgetTest {

    private static AuditChain chain(String sinkMethod, EntryPointType entryType) {
        MethodRef entry = MethodRef.builder().file("src/E.java").method("entry").build();
        MethodRef sink = MethodRef.builder().file("src/S.java").method(sinkMethod).build();
        return AuditChain.builder()
                .chainId(ChainNormalizer.chainId(sink, Arrays.asList(entry, sink)))
                .sink(sink)
                .ruleKey("r").ruleVersion("v")
                .edges(Collections.singletonList(AuditChainEdge.builder()
                        .from(entry).to(sink)
                        .kind(ChainEdgeKind.STATIC_CALL).origin(EdgeOrigin.SAST_SEEDED).build()))
                .entry(EntryPoint.builder().type(entryType).ref("/api/x").build())
                .source(ChainSource.SAST)
                .build();
    }

    /** 缺失兜底链（PR-B 口径：BOUNDED + SAST_CHAIN_NOT_ENUMERATED reason）。 */
    private static AuditChain missingFallback(String sinkMethod) {
        AuditChain chain = chain(sinkMethod, EntryPointType.INTERNAL);
        chain.setCoverage(CoverageNote.builder()
                .status(CoverageNote.Status.BOUNDED)
                .boundKind(CoverageNote.BoundKind.CHAINS).boundValue(1)
                .reason(ChainEnumerationAuditor.MISSING_COVERAGE_REASON_PREFIX + "NO_ENTRY_REACHABLE")
                .build());
        return chain;
    }

    @Test
    void cap确定性_同输入两轮逐元素一致() {
        List<AuditChain> all = new ArrayList<AuditChain>();
        for (int i = 0; i < 50; i++) {
            all.add(chain("m" + i, i % 2 == 0 ? EntryPointType.HTTP_ROUTE : EntryPointType.UNKNOWN));
        }
        List<AuditChain> first = ChainContractBudget.cap(all, 40);
        List<AuditChain> second = ChainContractBudget.cap(all, 40);
        assertEquals(40, first.size());
        assertEquals(first.size(), second.size());
        for (int i = 0; i < first.size(); i++) {
            assertTrue(first.get(i) == second.get(i), "确定性 cap：同输入同输出（对象级一致）");
        }
        assertEquals(10, ChainContractBudget.droppedCount(all, 40));
    }

    @Test
    void cap保持原相对顺序() {
        List<AuditChain> all = Arrays.asList(
                chain("a", EntryPointType.UNKNOWN),       // 入口优先级低
                chain("b", EntryPointType.HTTP_ROUTE),    // 入口优先级高
                chain("c", EntryPointType.CLI));
        // cap=2：保留 b、c（入口优先级高者），输出仍按原相对顺序 b 在 a 之后
        List<AuditChain> capped = ChainContractBudget.cap(all, 2);
        assertEquals(2, capped.size());
        assertEquals("b", capped.get(0).getSink().getMethod());
        assertEquals("c", capped.get(1).getSink().getMethod());
    }

    @Test
    void 缺失兜底链优先保留_绝不静默() {
        List<AuditChain> all = new ArrayList<AuditChain>();
        for (int i = 0; i < 40; i++) {
            all.add(chain("m" + i, EntryPointType.HTTP_ROUTE));
        }
        all.add(missingFallback("fallback")); // 第 41 条：INTERNAL（最低优先级）但属缺失兜底
        List<AuditChain> capped = ChainContractBudget.cap(all, 40);
        assertEquals(40, capped.size());
        AuditChain kept = capped.get(capped.size() - 1);
        assertEquals("fallback", kept.getSink().getMethod(),
                "缺失兜底链必须优先保留（被 cap 掉等于把丢链静默化）");
        List<String> dropped = ChainContractBudget.droppedChainIds(all, 40, 5);
        assertEquals(1, dropped.size());
        assertFalse(dropped.contains(kept.getChainId()));
    }

    @Test
    void 入口优先级_http高于unknown() {
        List<AuditChain> all = Arrays.asList(
                chain("u1", EntryPointType.UNKNOWN),
                chain("u2", EntryPointType.UNKNOWN),
                chain("h1", EntryPointType.HTTP_ROUTE));
        List<AuditChain> capped = ChainContractBudget.cap(all, 2);
        assertEquals(2, capped.size());
        boolean keptHttp = false;
        for (AuditChain chain : capped) {
            if ("h1".equals(chain.getSink().getMethod())) {
                keptHttp = true;
            }
        }
        assertTrue(keptHttp, "HTTP_ROUTE 入口优先于 UNKNOWN 保留（内容按优先级选取，顺序保持原序）");
    }

    @Test
    void max零或负数不截断_未超量原样返回() {
        List<AuditChain> all = Arrays.asList(chain("a", EntryPointType.HTTP_ROUTE),
                chain("b", EntryPointType.CLI));
        assertEquals(2, ChainContractBudget.cap(all, 0).size());
        assertEquals(2, ChainContractBudget.cap(all, -1).size());
        assertEquals(2, ChainContractBudget.cap(all, 5).size());
        assertEquals(0, ChainContractBudget.droppedCount(all, 0));
        assertTrue(ChainContractBudget.droppedChainIds(all, 5, 5).isEmpty());
        // null 安全
        assertEquals(0, ChainContractBudget.cap(null, 40).size());
        assertEquals(0, ChainContractBudget.droppedCount(null, 40));
    }
}
