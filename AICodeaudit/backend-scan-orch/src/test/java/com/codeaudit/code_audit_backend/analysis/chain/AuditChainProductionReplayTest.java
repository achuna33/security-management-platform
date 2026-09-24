package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.ChainSnapshotAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.PhpMapperChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.audit.cpg.taint.ChainTrace;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintConfidencePolicy.ChainTraceSummary;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * S1/TODO-069 PR-3 生产路径回放（Java 通道）：链的产出走**生产代码**真实通道——
 * ChainTrace → TaintTrackingReport.recordTrace → lookupChainSnapshots（SastRuleNeo4jEngine 同通道）
 * → ChainSnapshotAdapter。
 * 验收锚点：≥20 条链回放零异常、chainId 重放稳定、同批 id 互异。
 * （PHP 通道回放见 analysis.php.PHpChainProductionReplayTest；DB 内 ≥20 条真实扫描链的回放
 * 属测试服务器环境门槛，见 TODO-069 台账标注。）
 */
class AuditChainProductionReplayTest {

    // ------------------------------------------------------------------
    // Java 通道（Neo4j SAST 链快照，生产同路径）
    // ------------------------------------------------------------------

    @Test
    void java链快照生产路径回放_20条以上_零异常且id稳定() {
        Map<String, ChainTraceSummary> summaries = new HashMap<String, ChainTraceSummary>();
        List<String> findingKeys = new ArrayList<String>();
        int chainCount = 0;
        for (int i = 0; i < 12; i++) {
            String findingKey = "java-fk-" + i;
            findingKeys.add(findingKey);
            // 每个 finding 1~3 条链（MAX_CHAIN_SNAPSHOTS=10 之内），合计 ≥20
            int chains = 1 + (i % 3);
            for (int c = 0; c < chains; c++) {
                ChainTrace trace = new ChainTrace(29L, findingKey, 4);
                trace.setChainNodes(Arrays.asList(
                        "com.foo.Controller" + i + ".handle()V",
                        c > 0 ? "com.foo.Mid" + c + ".relay(Ljava/lang/String;)V" : "com.foo.Util.escape()V",
                        // 环：第二条起带一个回跳，验证折叠在生产通道同样生效
                        c == 1 ? "com.foo.Controller" + i + ".handle()V" : "com.foo.Svc.check()V",
                        "com.foo.Dao.execQuery(Ljava/lang/String;)V"));
                for (int hop = 0; hop < 3; hop++) {
                    trace.markHopPropagated();
                }
                if (c == 2) {
                    trace.markBroken(2);
                }
                trace.setVerdict(c == 2 ? FindingVerdict.CANDIDATE : FindingVerdict.PROVEN);
                trace.setSourceKind("http-param");
                TaintTrackingReport.recordTrace(summaries, trace);
                chainCount++;
            }
        }
        assertTrue(chainCount >= 20, "回放链数应 ≥20，实际 " + chainCount);

        Map<String, Boolean> emptyLegacy = Collections.emptyMap();
        Map<String, FindingVerdict> emptyVerdicts = Collections.emptyMap();
        Map<String, String> emptyReasons = Collections.emptyMap();
        TaintTrackingReport report = new TaintTrackingReport(
                emptyLegacy, emptyVerdicts, emptyReasons, summaries, null);
        // 生产用法：逐 finding 查快照（SastRuleNeo4jEngine 持该 finding 的 vulnKeys 调用），此处逐 key 累积
        List<Map<String, Object>> snapshots = new ArrayList<Map<String, Object>>();
        for (String findingKey : findingKeys) {
            snapshots.addAll(report.lookupChainSnapshots(29L, Collections.singletonList(findingKey)));
        }
        MethodRef sink = MethodRef.builder()
                .file("src/main/java/com/foo/Dao.java").method("execQuery").line(88).build();
        List<AuditChain> first = ChainSnapshotAdapter.fromSnapshots(snapshots, sink, "sqli-29", "v3");

        assertEquals(chainCount, first.size(), "快照数与轨迹数一致（回放零丢失）");
        // 重放第二轮：id 逐条稳定
        List<Map<String, Object>> snapshotsReplay = new ArrayList<Map<String, Object>>();
        for (String findingKey : findingKeys) {
            snapshotsReplay.addAll(report.lookupChainSnapshots(29L, Collections.singletonList(findingKey)));
        }
        List<AuditChain> second = ChainSnapshotAdapter.fromSnapshots(snapshotsReplay, sink, "sqli-29", "v3");
        assertEquals(first.size(), second.size());
        Set<String> ids = new HashSet<String>();
        for (int i = 0; i < first.size(); i++) {
            assertEquals(first.get(i).getChainId(), second.get(i).getChainId(), "重放 chainId 漂移 @" + i);
            assertTrue(first.get(i).getChainId().matches("[0-9a-f]{64}"));
            ids.add(first.get(i).getChainId());
        }
        assertEquals(first.size(), ids.size(), "同批不同链 chainId 应互异");
    }

}
