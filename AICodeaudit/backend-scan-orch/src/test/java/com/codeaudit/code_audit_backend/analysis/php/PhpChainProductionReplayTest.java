package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.PhpMapperChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * S1/TODO-069 PR-3 生产路径回放（PHP 通道）：worker 图 + entryReach →
 * {@code PhpFindingPersistenceService.toFindingCallGraphJson}（真实投影，本包可访）→
 * PhpMapperChainAdapter → AuditChain。
 * 验收锚点：≥20 条链（ENTRY_REACH_CAP=8 × 多 finding）回放零异常、chainId 重放稳定、同批互异。
 */
class PhpChainProductionReplayTest {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    @Test
    void phpMapper链生产路径回放_20条以上_零异常且id稳定() throws Exception {
        PhpFindingPersistenceService phpService = new PhpFindingPersistenceService(
                mock(com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService.class),
                OBJECT_MAPPER);
        Map<String, Object> workerGraph = phpWorkerGraph();

        List<AuditChain> all = new ArrayList<AuditChain>();
        List<AuditChain> allReplay = new ArrayList<AuditChain>();
        // ENTRY_REACH_CAP=8：3 个 finding × 8 条 reach = 24 条链
        for (int f = 0; f < 3; f++) {
            MethodRef sink = MethodRef.builder()
                    .file("vul/sqli/rce.php").method("run").line(70).build();
            all.addAll(PhpMapperChainAdapter.fromCallGraphJson(
                    phpService.toFindingCallGraphJson(workerGraph, phpFinding(f, f == 0)),
                    sink, "php-rce-eval", "v7"));
            allReplay.addAll(PhpMapperChainAdapter.fromCallGraphJson(
                    phpService.toFindingCallGraphJson(workerGraph, phpFinding(f, f == 0)),
                    sink, "php-rce-eval", "v7"));
        }
        assertTrue(all.size() >= 20, "PHP 回放链数应 ≥20，实际 " + all.size());
        assertEquals(all.size(), allReplay.size());
        Set<String> ids = new HashSet<String>();
        for (int i = 0; i < all.size(); i++) {
            assertEquals(all.get(i).getChainId(), allReplay.get(i).getChainId(), "重放 chainId 漂移 @" + i);
            ids.add(all.get(i).getChainId());
        }
        assertEquals(all.size(), ids.size(), "同批不同链 chainId 应互异");
    }

    private static UnifiedFinding phpFinding(int index, boolean withSanitizers) {
        UnifiedFinding.UnifiedFindingBuilder builder = UnifiedFinding.builder()
                .ruleCode("php-rce-eval")
                .type("RCE")
                .severity("critical")
                .proofStatus(FindingVerdict.PROVEN)
                .file("vul/sqli/rce.php")
                .line(70)
                .evidence(Collections.<com.codeaudit.code_audit_backend.analysis.EvidenceStep>emptyList())
                .entryReach(phpReaches(index));
        if (withSanitizers) {
            builder.sanitizers(Collections.singletonList("htmlspecialchars"));
        }
        return builder.build();
    }

    private static List<Map<String, Object>> phpReaches(int index) {
        List<Map<String, Object>> reaches = new ArrayList<Map<String, Object>>();
        String entry = "php:vul/sqli/rce.php#file-scope";
        String mid = "php:vul/sqli/handler" + index + ".php#dispatch";
        String sink = "php:vul/sqli/rce.php#run";
        for (int r = 0; r < 8; r++) {
            Map<String, Object> reach = new LinkedHashMap<String, Object>();
            reach.put("entryType", r % 2 == 0 ? "file" : "http");
            reach.put("entryLogicalId", entry);
            reach.put("sinkLogicalId", sink);
            if (r % 2 == 0) {
                reach.put("nodes", Arrays.asList(entry, "php:vul/sqli/mid" + r + ".php#step", mid, sink));
            } else {
                reach.put("nodes", Arrays.asList(entry, mid, "php:vul/sqli/mid" + r + ".php#step", sink));
            }
            reach.put("depth", Integer.valueOf(3));
            reach.put("polymorphic", Boolean.FALSE);
            reaches.add(reach);
        }
        return reaches;
    }

    private static Map<String, Object> phpWorkerGraph() {
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>();
        nodes.add(phpNode("php:vul/sqli/rce.php#file-scope", "file-scope", "vul/sqli/rce.php", 1));
        nodes.add(phpNode("php:vul/sqli/handler0.php#dispatch", "dispatch", "vul/sqli/handler0.php", 9));
        nodes.add(phpNode("php:vul/sqli/handler1.php#dispatch", "dispatch", "vul/sqli/handler1.php", 9));
        nodes.add(phpNode("php:vul/sqli/handler2.php#dispatch", "dispatch", "vul/sqli/handler2.php", 9));
        for (int r = 0; r < 8; r++) {
            nodes.add(phpNode("php:vul/sqli/mid" + r + ".php#step", "step", "vul/sqli/mid" + r + ".php", 20 + r));
        }
        nodes.add(phpNode("php:vul/sqli/rce.php#run", "run", "vul/sqli/rce.php", 70));
        graph.put("nodes", nodes);
        graph.put("edges", Collections.<Map<String, Object>>emptyList());
        return graph;
    }

    private static Map<String, Object> phpNode(String logicalId, String name, String file, int startLine) {
        Map<String, Object> n = new LinkedHashMap<String, Object>();
        n.put("logicalId", logicalId);
        n.put("name", name);
        n.put("className", file);
        n.put("signature", logicalId);
        n.put("language", "php");
        n.put("file", file);
        n.put("startLine", Integer.valueOf(startLine));
        return n;
    }
}
