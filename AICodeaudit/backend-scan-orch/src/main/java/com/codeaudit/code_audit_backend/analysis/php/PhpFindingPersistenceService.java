package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.FindingVerdictGate;
import com.codeaudit.code_audit_backend.analysis.SastSinkDedupGate;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.UnifiedFindingFingerprint;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * PHP UnifiedFinding 落库（verdict 闸门 + php-call-graph/v1 证据 envelope，镜像 GoDeep）。
 *
 * <p>闸门口径与 docs/php-commercial-grade-sast-execution-guide.md §8.1/§10.1 一致：
 * 否定/INCONCLUSIVE 只落证据；非 PROVEN 的 SQL 注入只落证据（精度闸门）。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class PhpFindingPersistenceService {

    private static final String PHP_CALL_GRAPH_SCHEMA = "php-call-graph/v1";

    private final FindingEvidencePersistenceService findingEvidencePersistenceService;
    private final ObjectMapper objectMapper;

    /** 否定判定（SANITIZED/NOT_REACHABLE）只落证据不落漏洞行（对齐 go-deep evidence-only-verdicts）。 */
    @Value("${analysis.php.evidence-only-verdicts:true}")
    private boolean evidenceOnlyVerdicts = true;

    /** TODO-249：同任务重复链路的无损折叠闸门；未装配时等价于 off。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private SastSinkDedupGate sinkDedupGate;

    public int persist(AnalysisRequest request, AnalysisResult result) {
        return persistDetailed(request, result).attempts;
    }

    /**
     * M6.3 三值对账：attempts=证据落库尝试数（原 persistedFindingCount 口径）/
     * evidenceRows=同 run 同 findingKey 去重后的实际证据行数 /
     * vulnerabilityRows=verdict 闸门后实际写入 vulnerabilities 的行数。
     * 三值此前混用一个 persistedFindingCount，metrics 与 finding_evidence/project_findings 对不上账。
     */
    public PersistStats persistDetailed(AnalysisRequest request, AnalysisResult result) {
        PersistStats stats = new PersistStats();
        if (request == null || result == null || result.getFindings() == null) {
            return stats;
        }
        List<UnifiedFinding> findings = result.getFindings();
        // TODO-249：通道内同 type 同链的无损折叠——先对全部 finding 定保留行，再逐行落库。
        // 折叠判定只读类型/位置/证据/判定，不依赖 applyDefaults 补的默认值：默认值仍在原位（逐行、try 之外）
        // 填充，某条填默认值抛异常时「前面的行已落、其后不再处理」与接入前一致
        SastSinkDedupGate.ChannelPlan<UnifiedFinding> dedupPlan = SastSinkDedupGate.planFindingsIfPresent(
                sinkDedupGate, SastSinkDedupGate.CHANNEL_PHP, findings, this::persistVulnerability);
        java.util.Set<String> evidenceKeys = new java.util.HashSet<String>();
        // 被折叠的行只有在其保留行确实落库成功后才丢弃；保留行落库失败时它们回退为各自落库
        SastSinkDedupGate.persistAll(dedupPlan, findings, finding -> {
            applyDefaults(request, result, finding);
            if (FindingVerdictGate.isEvidenceOnly(finding.getProofStatus()) && !evidenceOnlyVerdicts) {
                return false;
            }
            SastSinkDedupGate.applySeverityFloor(dedupPlan, finding);
            try {
                String callGraphJson = toFindingCallGraphJson(result.getCallGraph(), finding);
                boolean vulnerabilityRow = persistVulnerability(finding);
                Long vulnerabilityId = findingEvidencePersistenceService.persist(
                        request.getAnalysisRunId(), finding, callGraphJson, vulnerabilityRow);
                stats.attempts++;
                if (vulnerabilityRow) {
                    stats.vulnerabilityRows++;
                }
                if (StringUtils.hasText(finding.getFindingKey())) {
                    evidenceKeys.add(finding.getFindingKey());
                }
                return vulnerabilityRow && vulnerabilityId != null;
            } catch (Exception e) {
                log.warn("[PHP_SAST] 漏洞候选入库失败 analysisRunId={} ruleCode={} file={} line={} reason={}",
                        request.getAnalysisRunId(), finding.getRuleCode(),
                        finding.getFile(), finding.getLine(), e.getMessage());
                return false;
            }
        });
        stats.evidenceRows = evidenceKeys.size();
        SastSinkDedupGate.recordStageMetrics(result, dedupPlan);
        return stats;
    }

    /** M6.3：三值对账产物（public 字段保持与现有 persist 返回 int 的风格一致）。 */
    public static final class PersistStats {
        public int attempts;
        public int evidenceRows;
        public int vulnerabilityRows;
    }

    private boolean persistVulnerability(UnifiedFinding finding) {
        // 全引擎统一闸门：负判定只落证据 + SQL 注入精度闸门
        return FindingVerdictGate.shouldPersistVulnerability(
                finding.getProofStatus(), isSqlInjectionFinding(finding));
    }

    private static boolean isSqlInjectionFinding(UnifiedFinding finding) {
        String type = finding.getType() == null ? ""
                : finding.getType().trim().replace('-', '_').toUpperCase(Locale.ROOT);
        if ("SQL_INJECTION".equals(type) || "SQLI".equals(type)) {
            return true;
        }
        String ruleCode = finding.getRuleCode() == null ? "" : finding.getRuleCode().toLowerCase(Locale.ROOT);
        return ruleCode.contains("sql") && ruleCode.contains("injection");
    }

    private void applyDefaults(AnalysisRequest request, AnalysisResult result, UnifiedFinding finding) {
        finding.setProjectId(request.getProjectId());
        finding.setAuditTaskId(request.getTaskId());
        if (!StringUtils.hasText(finding.getEngine())) {
            finding.setEngine(AnalysisEngineCodes.PHP_SAST);
        }
        if (!StringUtils.hasText(finding.getEngineVersion())) {
            finding.setEngineVersion(defaultText(result.getAnalyzerVersion(), "php-analysis-worker/unknown"));
        }
        if (!StringUtils.hasText(finding.getAlgorithmVersion())) {
            finding.setAlgorithmVersion("php-taint-lite/1");
        }
        if (!StringUtils.hasText(finding.getRuleVersion())) {
            finding.setRuleVersion(result.getModelPackVersion());
        }
        if (finding.getProofStatus() == null) {
            finding.setProofStatus(FindingVerdict.CANDIDATE);
        }
        // confidence fill/caps happen in FindingEvidencePersistenceService.persist
        if (!StringUtils.hasText(finding.getDegradationReason())) {
            finding.setDegradationReason(result.getDegradedReason());
        }
        if (!StringUtils.hasText(finding.getFindingKey())) {
            finding.setFindingKey(UnifiedFindingFingerprint.compute(finding));
        }
    }

    private static final String MAPPER_CALLER_GRAPH_SCHEMA = "mapper-caller-graph/v1";
    private static final int ENTRY_REACH_CAP = 8;
    /** P3 存储瘦身：workerGraph 子图边数帽（entryReach 链闭包内正常远低于此）。 */
    private static final int SUBGRAPH_EDGE_CAP = 400;

    /**
     * Worker 原始 nodes/edges + 按 entryReach 投影 relationship / mapperCallerGraph.chains。
     * 权威源是 entryReach.nodes，不是 evidence logicalId 序列。
     *
     * <p>P3 存储瘦身：全图（数千节点/边 × 每条漏洞一份）改为 per-finding 子图——
     * entryReach 链 + 证据步节点闭包内的节点与边；全图真身在 Neo4j（graphBuildId 隔离），
     * 字段结构与 schema 不变（workerGraph={nodes,edges}），消费方零改动。
     */
    String toFindingCallGraphJson(Map<String, Object> callGraph, UnifiedFinding finding) {
        if (callGraph == null || callGraph.isEmpty()) {
            return null;
        }
        Map<String, Object> envelope = new LinkedHashMap<String, Object>();
        envelope.put("schemaVersion", PHP_CALL_GRAPH_SCHEMA);
        envelope.put("language", "php");
        Map<String, Object> subgraph = findingSubgraph(callGraph, finding);
        envelope.put("workerGraph", subgraph);
        // §15.2 Sanitizer 判断：名单 + 生效状态（SANITIZED=该名单截断了污点；其余 verdict=链上遇到但未覆盖该 Sink 档）
        if (finding != null && finding.getSanitizers() != null && !finding.getSanitizers().isEmpty()) {
            envelope.put("sanitizers", finding.getSanitizers());
            envelope.put("sanitizerStatus",
                    finding.getProofStatus() == FindingVerdict.SANITIZED ? "EFFECTIVE" : "INSUFFICIENT");
        }
        if (finding != null && finding.getEntryReach() != null && !finding.getEntryReach().isEmpty()) {
            envelope.put("entryReach", finding.getEntryReach());
        }

        List<EvidenceStep> evidence = finding != null && finding.getEvidence() != null
                ? finding.getEvidence() : Collections.<EvidenceStep>emptyList();
        List<Map<String, Object>> nodes = graphNodes(callGraph.get("nodes"));
        Map<String, Map<String, Object>> nodeByLogicalId = new HashMap<String, Map<String, Object>>();
        for (Map<String, Object> node : nodes) {
            String logicalId = text(node.get("logicalId"));
            if (StringUtils.hasText(logicalId)) {
                nodeByLogicalId.put(logicalId, node);
            }
        }

        boolean truncated = finding != null && Boolean.TRUE.equals(finding.getEntryReachTruncated());
        List<Map<String, Object>> reaches = finding != null && finding.getEntryReach() != null
                ? finding.getEntryReach() : Collections.<Map<String, Object>>emptyList();
        if (reaches.size() > ENTRY_REACH_CAP) {
            truncated = true;
        }

        List<Map<String, Object>> chains = new ArrayList<Map<String, Object>>();
        int reachIndex = 0;
        for (Map<String, Object> reach : reaches) {
            if (reachIndex >= ENTRY_REACH_CAP) {
                truncated = true;
                break;
            }
            reachIndex++;
            if (reach == null) {
                continue;
            }
            List<String> lids = reachNodes(reach.get("nodes"));
            List<Map<String, Object>> phpNodes = new ArrayList<Map<String, Object>>();
            String sinkLid = text(reach.get("sinkLogicalId"));
            boolean entryPlaced = false;
            for (String lid : lids) {
                Map<String, Object> source = nodeByLogicalId.get(lid);
                if (source == null) {
                    continue;
                }
                boolean isEntry = !entryPlaced;
                boolean isSink = StringUtils.hasText(sinkLid) && sinkLid.equals(lid);
                phpNodes.add(projectNode(source, lid, reach, finding, evidence, isEntry, isSink));
                entryPlaced = true;
            }
            if (phpNodes.isEmpty()) {
                continue;
            }
            chains.add(selfContainedChain(phpNodes));
        }

        if (!chains.isEmpty()) {
            Map<String, Object> winner = selectWinner(chains);
            promoteWinner(envelope, winner);
            Map<String, Object> mapper = new LinkedHashMap<String, Object>();
            mapper.put("schemaVersion", MAPPER_CALLER_GRAPH_SCHEMA);
            mapper.put("pathCount", Integer.valueOf(chains.size()));
            mapper.put("limit", Integer.valueOf(ENTRY_REACH_CAP));
            mapper.put("truncated", Boolean.valueOf(truncated));
            mapper.put("chains", chains);
            envelope.put("mapperCallerGraph", mapper);
            int relationshipNodes = relationshipLength(text(envelope.get("relationship")));
            log.info("[PHP_SAST] callGraph projected relationshipNodes={} chains={} entryReachEmpty=false findingKey={}",
                    relationshipNodes, chains.size(), finding != null ? finding.getFindingKey() : null);
            return writeEnvelope(envelope);
        }

        // 分支 B：CANDIDATE 或 PROVEN 空/不可投影 entryReach → 最多单节点 sink
        String sinkLid = sinkLogicalIdFromEvidence(evidence);
        Map<String, Object> sinkSource = sinkLid != null ? nodeByLogicalId.get(sinkLid) : null;
        if (sinkSource != null) {
            Map<String, Object> properties = projectNode(
                    sinkSource, sinkLid, null, finding, evidence, false, true);
            envelope.put("relationship", "php0");
            Map<String, Object> nodeEnvelope = new LinkedHashMap<String, Object>();
            nodeEnvelope.put("properties", properties);
            envelope.put("php0", nodeEnvelope);
            log.info("[PHP_SAST] callGraph projected relationshipNodes=1 chains=0 entryReachEmpty=true sinkNode=1 findingKey={}",
                    finding != null ? finding.getFindingKey() : null);
            return writeEnvelope(envelope);
        }

        log.info("[PHP_SAST] callGraph projected relationshipNodes=0 chains=0 entryReachEmpty=true sinkNode=0 findingKey={}",
                finding != null ? finding.getFindingKey() : null);
        return writeEnvelope(envelope);
    }

    private String writeEnvelope(Map<String, Object> envelope) {
        try {
            return objectMapper.writeValueAsString(envelope);
        } catch (JsonProcessingException e) {
            log.warn("[PHP_SAST] 调用图证据序列化失败: {}", e.getMessage());
            return null;
        }
    }

    /**
     * P3 存储瘦身：全图 → per-finding 子图。
     * 种子节点 = entryReach 链节点 ∪ sink 证据节点；边 = 种子闭包内的 caller→callee 边
     *（边帽 {@link #SUBGRAPH_EDGE_CAP}）；节点 = 种子 ∪ 保留边端点（保证边端点闭包）。
     * 附 workerGraphStats 保留全图规模可观测性。
     */
    private Map<String, Object> findingSubgraph(Map<String, Object> callGraph, UnifiedFinding finding) {
        List<Map<String, Object>> nodes = graphNodes(callGraph.get("nodes"));
        Set<String> seeds = new java.util.HashSet<String>();
        if (finding != null) {
            if (finding.getEntryReach() != null) {
                for (Map<String, Object> reach : finding.getEntryReach()) {
                    if (reach == null) {
                        continue;
                    }
                    addAllText(seeds, reach.get("nodes"));
                    addTextIfPresent(seeds, reach.get("entryLogicalId"));
                    addTextIfPresent(seeds, reach.get("sinkLogicalId"));
                }
            }
            if (finding.getEvidence() != null) {
                for (EvidenceStep step : finding.getEvidence()) {
                    if (step != null) {
                        addTextIfPresent(seeds, step.getLogicalId());
                    }
                }
            }
        }
        Map<String, Map<String, Object>> nodeByLogicalId = new HashMap<String, Map<String, Object>>();
        for (Map<String, Object> node : nodes) {
            String logicalId = text(node.get("logicalId"));
            if (StringUtils.hasText(logicalId)) {
                nodeByLogicalId.put(logicalId, node);
            }
        }
        Set<String> keep = new java.util.HashSet<String>(seeds);
        List<Map<String, Object>> keptEdges = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> edges = graphNodes(callGraph.get("edges"));
        for (Map<String, Object> edge : edges) {
            if (keptEdges.size() >= SUBGRAPH_EDGE_CAP) {
                break;
            }
            String caller = text(edge.get("callerId"));
            String callee = text(edge.get("calleeId"));
            if (keep.contains(caller) && keep.contains(callee)) {
                keptEdges.add(edge);
            }
        }
        // 边端点闭包：保留边引用但不在种子中的端点（如扇出 extraNodes）一并保留
        for (Map<String, Object> edge : keptEdges) {
            addTextIfPresent(keep, edge.get("callerId"));
            addTextIfPresent(keep, edge.get("calleeId"));
        }
        List<Map<String, Object>> keptNodes = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> node : nodes) {
            String logicalId = text(node.get("logicalId"));
            if (logicalId != null && keep.contains(logicalId)) {
                keptNodes.add(node);
            }
        }
        Map<String, Object> subgraph = new LinkedHashMap<String, Object>();
        subgraph.put("nodes", keptNodes);
        subgraph.put("edges", keptEdges);
        Map<String, Object> stats = new LinkedHashMap<String, Object>();
        stats.put("totalNodes", Integer.valueOf(nodes.size()));
        stats.put("totalEdges", Integer.valueOf(edges.size()));
        stats.put("subgraphNodes", Integer.valueOf(keptNodes.size()));
        stats.put("subgraphEdges", Integer.valueOf(keptEdges.size()));
        subgraph.put("workerGraphStats", stats);
        return subgraph;
    }

    private static void addTextIfPresent(Set<String> target, Object value) {
        if (value != null && StringUtils.hasText(String.valueOf(value))) {
            target.add(String.valueOf(value));
        }
    }

    private static void addAllText(Set<String> target, Object values) {
        if (!(values instanceof Iterable)) {
            return;
        }
        for (Object value : (Iterable<?>) values) {
            addTextIfPresent(target, value);
        }
    }

    private Map<String, Object> projectNode(Map<String, Object> source,
                                            String logicalId,
                                            Map<String, Object> reach,
                                            UnifiedFinding finding,
                                            List<EvidenceStep> evidence,
                                            boolean isEntry,
                                            boolean isSink) {
        Map<String, Object> properties = new LinkedHashMap<String, Object>();
        for (Map.Entry<String, Object> entry : source.entrySet()) {
            if ("startLine".equals(entry.getKey())) {
                continue;
            }
            properties.put(entry.getKey(), entry.getValue());
        }
        properties.put("logicalId", logicalId);
        properties.put("id", logicalId);
        properties.put("language", "php");
        if (!StringUtils.hasText(text(properties.get("name")))) {
            properties.put("name", logicalIdSuffix(logicalId));
        }
        if (!StringUtils.hasText(text(properties.get("className")))
                && StringUtils.hasText(text(properties.get("file")))) {
            properties.put("className", text(properties.get("file")));
        }
        String line = null;
        if (isSink && finding != null && finding.getLine() != null) {
            line = String.valueOf(finding.getLine());
        } else if (source.get("startLine") != null) {
            line = String.valueOf(source.get("startLine"));
        } else {
            EvidenceStep matched = matchingEvidence(evidence, logicalId);
            if (matched != null && matched.getLine() != null) {
                line = String.valueOf(matched.getLine());
            }
        }
        if (line != null) {
            properties.put("line", line);
        }
        if (isEntry && reach != null) {
            copyIfPresent(properties, reach, "entryType");
            copyIfPresent(properties, reach, "routeUri");
            copyIfPresent(properties, reach, "routeHttpMethod");
            copyIfPresent(properties, reach, "routeFramework");
            if (reach.get("polymorphic") != null) {
                properties.put("polymorphic", reach.get("polymorphic"));
            }
        }
        return properties;
    }

    private static void copyIfPresent(Map<String, Object> target, Map<String, Object> reach, String key) {
        Object value = reach.get(key);
        if (value != null && StringUtils.hasText(String.valueOf(value))) {
            target.put(key, value);
        }
    }

    private Map<String, Object> selfContainedChain(List<Map<String, Object>> phpNodes) {
        Map<String, Object> chain = new LinkedHashMap<String, Object>();
        StringBuilder relationship = new StringBuilder();
        for (int i = 0; i < phpNodes.size(); i++) {
            String key = "php" + i;
            if (relationship.length() > 0) {
                relationship.append("->");
            }
            relationship.append(key);
            Map<String, Object> nodeEnvelope = new LinkedHashMap<String, Object>();
            nodeEnvelope.put("properties", phpNodes.get(i));
            chain.put(key, nodeEnvelope);
        }
        Map<String, Object> ordered = new LinkedHashMap<String, Object>();
        ordered.put("relationship", relationship.toString());
        ordered.putAll(chain);
        return ordered;
    }

    private Map<String, Object> selectWinner(List<Map<String, Object>> chains) {
        Map<String, Object> winner = chains.get(0);
        int bestLen = relationshipLength(text(winner.get("relationship")));
        String bestKey = chainPathKey(winner);
        for (int i = 1; i < chains.size(); i++) {
            Map<String, Object> candidate = chains.get(i);
            int len = relationshipLength(text(candidate.get("relationship")));
            String key = chainPathKey(candidate);
            if (len > bestLen || (len == bestLen && key.compareTo(bestKey) < 0)) {
                winner = candidate;
                bestLen = len;
                bestKey = key;
            }
        }
        return winner;
    }

    private void promoteWinner(Map<String, Object> envelope, Map<String, Object> winner) {
        envelope.put("relationship", winner.get("relationship"));
        for (Map.Entry<String, Object> entry : winner.entrySet()) {
            if ("relationship".equals(entry.getKey())) {
                continue;
            }
            envelope.put(entry.getKey(), entry.getValue());
        }
    }

    private static String chainPathKey(Map<String, Object> chain) {
        String relationship = text(chain.get("relationship"));
        if (!StringUtils.hasText(relationship)) {
            return "";
        }
        StringBuilder key = new StringBuilder();
        for (String nodeKey : relationship.split("->")) {
            Object nodeObj = chain.get(nodeKey.trim());
            if (!(nodeObj instanceof Map)) {
                continue;
            }
            Object propsObj = ((Map<?, ?>) nodeObj).get("properties");
            String logicalId = nodeKey.trim();
            if (propsObj instanceof Map) {
                Object lid = ((Map<?, ?>) propsObj).get("logicalId");
                if (lid == null) {
                    lid = ((Map<?, ?>) propsObj).get("id");
                }
                if (lid != null) {
                    logicalId = String.valueOf(lid);
                }
            }
            if (key.length() > 0) {
                key.append("->");
            }
            key.append(logicalId);
        }
        return key.toString();
    }

    private static int relationshipLength(String relationship) {
        if (!StringUtils.hasText(relationship)) {
            return 0;
        }
        int count = 1;
        int from = 0;
        while (true) {
            int idx = relationship.indexOf("->", from);
            if (idx < 0) {
                break;
            }
            count++;
            from = idx + 2;
        }
        return count;
    }

    private String sinkLogicalIdFromEvidence(List<EvidenceStep> evidence) {
        String last = null;
        for (EvidenceStep step : evidence) {
            if (step == null || !StringUtils.hasText(step.getLogicalId())) {
                continue;
            }
            if ("sink".equalsIgnoreCase(step.getKind())) {
                return step.getLogicalId();
            }
            last = step.getLogicalId();
        }
        return last;
    }

    private List<String> reachNodes(Object raw) {
        List<String> result = new ArrayList<String>();
        if (!(raw instanceof Iterable)) {
            return result;
        }
        for (Object item : (Iterable<?>) raw) {
            if (item != null) {
                String lid = String.valueOf(item);
                if (StringUtils.hasText(lid)) {
                    result.add(lid);
                }
            }
        }
        return result;
    }

    private static String logicalIdSuffix(String logicalId) {
        if (!StringUtils.hasText(logicalId)) {
            return logicalId;
        }
        int hash = logicalId.lastIndexOf('#');
        return hash >= 0 && hash + 1 < logicalId.length()
                ? logicalId.substring(hash + 1) : logicalId;
    }

    private List<Map<String, Object>> graphNodes(Object rawNodes) {
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        if (!(rawNodes instanceof Iterable)) {
            return result;
        }
        for (Object item : (Iterable<?>) rawNodes) {
            if (item instanceof Map) {
                Map<String, Object> copy = new LinkedHashMap<String, Object>();
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) item).entrySet()) {
                    copy.put(String.valueOf(entry.getKey()), entry.getValue());
                }
                result.add(copy);
            }
        }
        return result;
    }

    private EvidenceStep matchingEvidence(List<EvidenceStep> evidence, String logicalId) {
        for (EvidenceStep step : evidence) {
            if (step != null && logicalId.equals(step.getLogicalId())) {
                return step;
            }
        }
        return null;
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
