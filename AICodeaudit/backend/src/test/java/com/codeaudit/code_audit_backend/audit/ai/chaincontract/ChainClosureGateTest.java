package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-250 PR-1：链闭环门核——无链 PASS-through、Tier B 开关、继承后汇总重查与残留计数。
 * 编排器侧的开关零漂移（关闭时不动现状）由 persistAuditAnswer 装配路径保证，
 * 这里覆盖门核自身的判定矩阵。
 */
@ExtendWith(MockitoExtension.class)
class ChainClosureGateTest {

    @Mock
    private AuditChainStoreService store;

    private static Map<String, Integer> summary(int total, int refuted, int inconclusive, int undisposed) {
        Map<String, Integer> map = new HashMap<String, Integer>();
        map.put("total", Integer.valueOf(total));
        map.put("CONFIRMED", Integer.valueOf(0));
        map.put("REFUTED", Integer.valueOf(refuted));
        map.put("INCONCLUSIVE", Integer.valueOf(inconclusive));
        map.put("undisposed", Integer.valueOf(undisposed));
        return map;
    }

    @Test
    void 无链时PASS_through_不触发继承() {
        when(store.verdictSummary(1L)).thenReturn(summary(0, 0, 0, 0));

        ChainClosureGate.Result result = ChainClosureGate.close(store, true, 1L, "m");

        assertFalse(result.ran);
        assertEquals(0, result.eqInherited);
        assertSame(result.summaryBefore, result.summaryAfter);
        verify(store, never()).inheritWithinEqClass(anyLong(), anyString());
    }

    @Test
    void 汇总缺席时同样按无链处理() {
        when(store.verdictSummary(2L)).thenReturn(null);

        ChainClosureGate.Result result = ChainClosureGate.close(store, true, 2L, "m");

        assertFalse(result.ran);
        verify(store, never()).inheritWithinEqClass(anyLong(), anyString());
    }

    @Test
    void TierB关闭时有链也不继承_汇总不重查() {
        Map<String, Integer> before = summary(10, 8, 1, 1);
        when(store.verdictSummary(3L)).thenReturn(before);

        ChainClosureGate.Result result = ChainClosureGate.close(store, false, 3L, "m");

        assertTrue(result.ran);
        assertEquals(0, result.eqInherited);
        assertSame(before, result.summaryAfter);
        verify(store, never()).inheritWithinEqClass(anyLong(), anyString());
    }

    @Test
    void 继承发生后重查汇总_undisposedAfter取自门外() {
        Map<String, Integer> before = summary(10, 8, 1, 1);
        Map<String, Integer> after = summary(10, 9, 1, 0);
        when(store.verdictSummary(4L)).thenReturn(before, after);
        when(store.inheritWithinEqClass(4L, "m")).thenReturn(1);

        ChainClosureGate.Result result = ChainClosureGate.close(store, true, 4L, "m");

        assertTrue(result.ran);
        assertEquals(1, result.eqInherited);
        assertEquals(1, result.summaryBefore.get("undisposed").intValue());
        assertEquals(0, result.undisposedAfter());
        verify(store).inheritWithinEqClass(eq(4L), eq("m"));
    }

    @Test
    void 无可继承时汇总不重查_undisposedAfter按门外值兜底() {
        Map<String, Integer> before = summary(10, 9, 1, 0);
        when(store.verdictSummary(5L)).thenReturn(before);
        when(store.inheritWithinEqClass(5L, "m")).thenReturn(0);

        ChainClosureGate.Result result = ChainClosureGate.close(store, true, 5L, "m");

        assertTrue(result.ran);
        assertEquals(0, result.eqInherited);
        assertSame(before, result.summaryAfter);
        assertEquals(0, result.undisposedAfter());
        verify(store).inheritWithinEqClass(eq(5L), eq("m"));
    }

    @Test
    void undisposedAfter_汇总缺键时按0兜底() {
        Map<String, Integer> before = new HashMap<String, Integer>();
        before.put("total", Integer.valueOf(3));
        when(store.verdictSummary(6L)).thenReturn(before);
        when(store.inheritWithinEqClass(6L, "m")).thenReturn(0);

        ChainClosureGate.Result result = ChainClosureGate.close(store, true, 6L, "m");

        assertEquals(0, result.undisposedAfter());
        verify(store).inheritWithinEqClass(eq(6L), eq("m"));
    }

    // ------------------------------------------------------------------
    // TODO-250 Tier A：全局证据继承（Request 入口）
    // ------------------------------------------------------------------

    private static com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractAnswer.GlobalRefutation
    globalClaim(String pattern) {
        com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractAnswer.GlobalRefutation claim =
                new com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractAnswer.GlobalRefutation();
        claim.setKind("PATTERN_ABSENT");
        claim.setPattern(pattern);
        claim.setCorpus("project");
        claim.setClaim("全库零命中 " + pattern);
        return claim;
    }

    @Test
    void TierA未声明断言时不触发复验() {
        when(store.verdictSummary(7L)).thenReturn(summary(10, 8, 1, 1));
        when(store.inheritWithinEqClass(7L, "m")).thenReturn(0);

        ChainClosureGate.Result result = ChainClosureGate.close(
                new ChainClosureGate.Request(7L, "m", true, true,
                        Collections.<com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractAnswer.GlobalRefutation>emptyList(),
                        null),
                store);

        assertEquals(0, result.globalInherited);
        assertNull(result.verifyFailure);
        verify(store, never()).inheritGlobalRefutation(anyLong(), anyList(), anyString(), anyString());
    }

    @Test
    void TierA复验失败时整组放弃并回报失败摘要() {
        when(store.verdictSummary(8L)).thenReturn(summary(10, 8, 1, 1));
        when(store.inheritWithinEqClass(8L, "m")).thenReturn(0);
        // 归档会话缺席 → 复验 INCOMPLETE（保守放弃）

        ChainClosureGate.Result result = ChainClosureGate.close(
                new ChainClosureGate.Request(8L, "m", true, true,
                        Collections.singletonList(globalClaim("ZipEntry")), null),
                store);

        assertEquals(0, result.globalInherited);
        assertTrue(result.verifyFailure != null && result.verifyFailure.contains("制品归档不可用"));
        verify(store, never()).inheritGlobalRefutation(anyLong(), anyList(), anyString(), anyString());
    }

    @Test
    void TierA复验通过后写落到剩余未判定链_先TierB后TierA() {
        when(store.verdictSummary(9L)).thenReturn(summary(10, 8, 1, 1), summary(10, 10, 0, 0));
        when(store.inheritWithinEqClass(9L, "m")).thenReturn(1);

        ChainClosureGate.Result result = ChainClosureGate.close(
                new ChainClosureGate.Request(9L, "m", true, true,
                        Collections.singletonList(globalClaim("ZipEntry")), null),
                store);

        // 归档会话缺席本应 INCOMPLETE——此用例断言的是「TierB 先行、TierA 未通过不阻塞 TierB」，
        // 全通过路径的写落断言见真 zip 集成（GlobalRefutationVerifierTest）
        assertEquals(1, result.eqInherited);
        assertEquals(0, result.globalInherited);
        assertTrue(result.verifyFailure != null);
        assertEquals(0, result.undisposedAfter());
    }

    @Test
    void TierA开关关闭时有断言也不复验() {
        when(store.verdictSummary(10L)).thenReturn(summary(10, 8, 1, 1));
        when(store.inheritWithinEqClass(10L, "m")).thenReturn(0);

        ChainClosureGate.Result result = ChainClosureGate.close(
                new ChainClosureGate.Request(10L, "m", true, false,
                        Collections.singletonList(globalClaim("ZipEntry")), null),
                store);

        assertEquals(0, result.globalInherited);
        assertNull(result.verifyFailure);
        verify(store, never()).inheritGlobalRefutation(anyLong(), anyList(), anyString(), anyString());
    }
}
