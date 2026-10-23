package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.ChainSnapshotAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainEnvelopeBuilder;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.zip.GZIPInputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 多语言链证据方案 §12.3 Go 灰度实证（真实项目 go_vuln，90 个 .go / gin+net/http+sql）：
 * go-analysis-worker scanlocal 实际扫描产物（go-vuln-real-result.json.gz）喂入
 * scan-orch v2 数据面（flag 开启路径：WorkerChainEnvelopeBuilder → WorkerChainAdapter），
 * 按 §8.2 指标口径验收。存量快照通路（flag 关闭）作 A/B 对照。
 */
class GoRealProjectChainEvidenceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static AnalysisResult result;

    @BeforeAll
    static void loadRealScanResult() throws Exception {
        try (InputStream in = new GZIPInputStream(
                GoRealProjectChainEvidenceTest.class.getResourceAsStream(
                        "/chain/go-vuln-real-result.json.gz"))) {
            result = MAPPER.readValue(in, AnalysisResult.class);
        }
        assertTrue(result.getFindings() != null && !result.getFindings().isEmpty(),
                "真实扫描结果应携带 findings");
        assertTrue(result.getCallGraph() != null && !result.getCallGraph().isEmpty(),
                "真实扫描结果应携带 callGraph");
    }

    @Test
    void 真实项目v2数据面指标验收() throws Exception {
        int total = result.getFindings().size();
        int proven = 0;
        int provenWithChains = 0;
        int overallWithChains = 0;
        int envelopeChainsTotal = 0;
        int materializedChainsTotal = 0;
        int singleNodeMaterialized = 0;
        int entryNotUnknown = 0;
        int entryTotal = 0;
        int pathVisible = 0;
        List<Long> envelopeBytes = new ArrayList<Long>();

        for (UnifiedFinding finding : result.getFindings()) {
            boolean isProven = "PROVEN".equals(String.valueOf(finding.getProofStatus()));
            if (isProven) {
                proven++;
            }
            MethodRef sink = MethodRef.builder()
                    .file(finding.getFile())
                    .method(finding.getMethodName() == null ? "unknown-sink" : finding.getMethodName())
                    .line(finding.getLine())
                    .build();
            // flag 开启路径（GoDeepFindingPersistenceService 同款组装）
            String envelopeJson = MAPPER.writeValueAsString(WorkerChainEnvelopeBuilder.buildEnvelope(
                    result.getCallGraph(), finding, "go", "GO_DEEP", null));
            envelopeBytes.add(Long.valueOf(envelopeJson.getBytes("UTF-8").length));
            JsonNode envelope = MAPPER.readTree(envelopeJson);
            assertEquals("worker-call-graph/v2", envelope.path("schemaVersion").asText());

            List<AuditChain> materialized = WorkerChainAdapter.fromCallGraphJson(
                    envelopeJson, sink, finding.getRuleCode(), finding.getRuleVersion());
            envelopeChainsTotal += envelope.path("chains").size();
            materializedChainsTotal += materialized.size();
            if (envelope.path("chains").size() > 0) {
                overallWithChains++;
                if (isProven) {
                    provenWithChains++;
                }
            }
            for (AuditChain chain : materialized) {
                entryTotal++;
                if (chain.getEntry() != null && chain.getEntry().getType() != EntryPointType.UNKNOWN) {
                    entryNotUnknown++;
                }
                if (chain.getEdges() == null || chain.getEdges().isEmpty()) {
                    singleNodeMaterialized++;
                }
            }
            // AI 可见性：链在场时 paths[]（现版 CallChainCodeExtractor 多链入口）非空
            if (envelope.path("chains").size() > 0) {
                assertTrue(envelope.path("paths").isArray()
                                && envelope.path("paths").size() > 0,
                        "有链信封必须带 paths[] 投影: " + finding.getRuleCode());
                assertTrue(envelope.has("relationship"));
                pathVisible++;
            }
            // 兼容投影硬约束：顶层 relationship 引用键的 properties 值全字符串
            String relationship = envelope.path("relationship").asText(null);
            if (relationship != null) {
                for (String key : relationship.split("->")) {
                    JsonNode properties = envelope.path(key.trim()).path("properties");
                    properties.fields().forEachRemaining(field ->
                            assertTrue(field.getValue().isTextual(),
                                    "投影属性必须全字符串: " + key + "." + field.getKey()));
                }
            }
        }

        // §8.2 指标门禁
        assertEquals(proven, provenWithChains, "PROVEN 有链率必须 100%");
        assertTrue(overallWithChains * 100 >= total * 70, "整体有链率 ≥70%: "
                + overallWithChains + "/" + total);
        assertTrue(entryTotal == 0 || entryNotUnknown * 100 >= entryTotal * 60,
                "entry 非 UNKNOWN 率 ≥60%: " + entryNotUnknown + "/" + entryTotal);
        assertTrue(envelopeChainsTotal == materializedChainsTotal,
                "adapter 坏链率必须为 0（<1%）: envelope=" + envelopeChainsTotal
                        + " materialized=" + materializedChainsTotal);
        assertTrue(singleNodeMaterialized > 0, "同帧单节点链应被物化（G3 修复真实生效）");
        assertEquals(overallWithChains, pathVisible, "AI paths[] 可见率 100%");

        // 信封体积 P95 ≤ 32KB（§4.2 硬约束 4）
        Collections.sort(envelopeBytes);
        int p95Index = (int) Math.min(envelopeBytes.size() - 1,
                Math.ceil(envelopeBytes.size() * 0.95) - 1);
        long p95 = envelopeBytes.get(p95Index).longValue();
        assertTrue(p95 <= 32 * 1024, "单信封 P95 ≤32KB: " + p95);

        System.out.println("[go_vuln 真实项目链证据指标] findings=" + total
                + " PROVEN=" + proven
                + " 整体有链率=" + overallWithChains + "/" + total
                + " (" + (overallWithChains * 100 / total) + "%)"
                + " 物化链=" + materializedChainsTotal
                + " 同帧单节点链=" + singleNodeMaterialized
                + " entry非UNKNOWN=" + entryNotUnknown + "/" + entryTotal
                + " (" + (entryTotal == 0 ? 0 : entryNotUnknown * 100 / entryTotal) + "%)"
                + " 信封P95=" + p95 + "B"
                + " AI_paths可见=" + pathVisible + "/" + overallWithChains);
    }

    /** flag 关闭 A/B：存量快照通路只物化 nodes≥2 的链——同帧链被丢（行为等价回归锚点）。 */
    @Test
    void 存量快照通路作对照_同帧链仍被丢弃() {
        int snapshotChains = 0;
        int snapshotSingleNode = 0;
        for (UnifiedFinding finding : result.getFindings()) {
            if (finding.getChains() == null || finding.getChains().isEmpty()) {
                continue;
            }
            MethodRef sink = MethodRef.builder()
                    .file(finding.getFile())
                    .method(finding.getMethodName() == null ? "unknown-sink" : finding.getMethodName())
                    .line(finding.getLine())
                    .build();
            List<AuditChain> chains = ChainSnapshotAdapter.fromSnapshots(
                    finding.getChains(), sink, finding.getRuleCode(), finding.getRuleVersion());
            snapshotChains += chains.size();
            for (AuditChain chain : chains) {
                if (chain.getEdges() == null || chain.getEdges().isEmpty()) {
                    snapshotSingleNode++;
                }
            }
        }
        assertTrue(snapshotChains > 0, "存量通路跨函数链应可物化");
        assertEquals(0, snapshotSingleNode, "存量通路丢弃同帧链（flag 关闭行为等价的锚点断言）");
    }
}
