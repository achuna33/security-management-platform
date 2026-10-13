package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainVerdict;
import com.codeaudit.code_audit_backend.analysis.chain.model.EvidenceRef;
import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * S2/TODO-070 PR-3：链级处置只读端点——前端链处置 UI 的数据源。
 * 返回漏洞视角的链（含节点键序列，供前端与调用链路径按 logicalId 序列匹配）与
 * 每链最新判定；无链时返回空集合（前端渲染与现状一致）。
 * <p>
 * TODO-130：另提供 {@code /defects/{id}/chain-context}——链图统一直读上下文：
 * ①链节点一跳 CALLERS 邻域（实时 Neo4j，带 origin/kind/heuristic 溯源）；
 * ②审计轨迹（agent_conversation_log 中 expand_frontier/查调用者/verify_no_callers
 * 的结构化查询记录）。小图快照保留为检测证据层，实时图景以本端点为准。
 */
@RestController
@RequestMapping("/api/ai-audit")
@RequiredArgsConstructor
@Slf4j
public class AuditChainViewController {

    private final AuditChainStoreService auditChainStoreService;
    private final FindingEvidencePersistenceService findingEvidencePersistenceService;
    /** TODO-130：链邻域实时查询（可选装配；缺 Neo4j 时端点降级返回空邻域）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.analysis.chain.graph.Neo4jAdjacencyProvider adjacencyProvider;
    /** TODO-130：审计轨迹数据源（agent_conversation_log；可选装配，缺席时轨迹为空）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentConversationLogService conversationLogService;

    @GetMapping("/defects/{defectId}/chains")
    public ResponseEntity<Map<String, Object>> defectChains(@PathVariable("defectId") Long defectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> chainViews = new ArrayList<Map<String, Object>>();
        try {
            List<AuditChain> chains = auditChainStoreService.findByVulnerabilityId(defectId);
            for (AuditChain chain : chains) {
                Map<String, Object> view = new LinkedHashMap<String, Object>();
                view.put("chainId", chain.getChainId());
                view.put("chainIdShort", shortId(chain.getChainId()));
                view.put("entryType", chain.getEntry() != null && chain.getEntry().getType() != null
                        ? chain.getEntry().getType().name() : null);
                view.put("entryRef", chain.getEntry() != null ? chain.getEntry().getRef() : null);
                List<String> nodeKeys = new ArrayList<String>();
                if (chain.getEdges() != null && !chain.getEdges().isEmpty()) {
                    nodeKeys.add(edgeKey(chain.getEdges().get(0), true));
                    for (AuditChainEdge edge : chain.getEdges()) {
                        nodeKeys.add(edgeKey(edge, false));
                    }
                } else if (chain.getSink() != null) {
                    // 同帧链（零边）：单节点即 sink 方法本身（入口与汇点同方法、深度 0 污点传播）
                    nodeKeys.add(com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer
                            .canonicalMethodKey(chain.getSink()));
                }
                view.put("nodeKeys", nodeKeys);
                view.put("source", chain.getSource() != null ? chain.getSource().name() : null);
                // S5/TODO-073：等价类键（前端折叠分组维度；空键各自成类）
                view.put("eqClassKey", chain.getEqClassKey());
                view.putAll(verdictView(auditChainStoreService.findVerdictsByChainId(chain.getChainId())));
                chainViews.add(view);
            }
        } catch (Exception e) {
            log.warn("链级处置查询失败 defectId={}: {}", defectId, e.getMessage());
        }
        body.put("chains", chainViews);
        try {
            body.put("summary", auditChainStoreService.verdictSummary(defectId));
        } catch (Exception e) {
            body.put("summary", null);
        }
        return ResponseEntity.ok(body);
    }

    /**
     * TODO-130：链图统一直读上下文——「确定性的图」的实时侧。
     * ①邻域：该缺陷全部链节点的一跳 CALLERS（实时 Neo4j，origin 透传——SAST_SEEDED/LLM_PROPOSED
     * 前端可溯源标注）；②轨迹：审计中模型的图查询记录（expand_frontier/查调用者/verify_no_callers
     * 的 nodeKey/direction/total/返回边），供轨迹叠加层。两项失败均降级为空（不阻塞链图渲染）。
     */
    @GetMapping("/defects/{defectId}/chain-context")
    public ResponseEntity<Map<String, Object>> defectChainContext(@PathVariable("defectId") Long defectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> neighborhood = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> trace = new ArrayList<Map<String, Object>>();
        java.util.Set<String> nodeKeys = new java.util.LinkedHashSet<String>();
        try {
            for (AuditChain chain : auditChainStoreService.findByVulnerabilityId(defectId)) {
                if (chain.getEdges() == null) {
                    continue;
                }
                for (AuditChainEdge edge : chain.getEdges()) {
                    String from = edgeKey(edge, true);
                    String to = edgeKey(edge, false);
                    if (from != null) {
                        nodeKeys.add(from);
                    }
                    if (to != null) {
                        nodeKeys.add(to);
                    }
                }
            }
        } catch (Exception e) {
            log.warn("链节点收集失败 defectId={}: {}", defectId, e.getMessage());
        }
        if (adjacencyProvider != null) {
            for (String nodeKey : nodeKeys) {
                try {
                    List<com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency.CallerEdge> callers =
                            adjacencyProvider.callersOf(nodeKey);
                    if (callers == null || callers.isEmpty()) {
                        continue;
                    }
                    List<Map<String, Object>> edges = new ArrayList<Map<String, Object>>();
                    java.util.Set<String> seen = new java.util.LinkedHashSet<String>();
                    for (com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency.CallerEdge ce : callers) {
                        if (ce.getFromKey() == null || !seen.add(ce.getFromKey() + "|" + ce.getKind())) {
                            continue;
                        }
                        if (edges.size() >= 10) {
                            break;
                        }
                        Map<String, Object> ev = new LinkedHashMap<String, Object>();
                        ev.put("fromKey", ce.getFromKey());
                        ev.put("kind", ce.getKind());
                        ev.put("origin", ce.getOrigin());
                        ev.put("heuristic", ce.isHeuristic());
                        edges.add(ev);
                    }
                    if (!edges.isEmpty()) {
                        Map<String, Object> nb = new LinkedHashMap<String, Object>();
                        nb.put("nodeKey", nodeKey);
                        nb.put("callers", edges);
                        neighborhood.add(nb);
                    }
                } catch (Exception e) {
                    log.debug("邻域查询失败 nodeKey={}: {}", nodeKey, e.getMessage());
                }
            }
        }
        if (conversationLogService != null) {
            try {
                List<com.codeaudit.code_audit_backend.model.AgentConversationLogEntity> rows =
                        conversationLogService.findByDefect(defectId);
                // TODO-130：存量数据的 tool_name 全空（AgentGraphRunner 漏设，已修）——
                // 从 assistant 行的 tool_args 解析 toolCallId→工具名 映射做回退
                Map<String, String> toolNameByCallId = new java.util.HashMap<String, String>();
                for (com.codeaudit.code_audit_backend.model.AgentConversationLogEntity row : rows) {
                    if (!"assistant".equals(row.getRole()) || row.getToolArgs() == null) {
                        continue;
                    }
                    try {
                        com.alibaba.fastjson2.JSONArray calls =
                                com.alibaba.fastjson2.JSON.parseArray(row.getToolArgs());
                        if (calls == null) {
                            continue;
                        }
                        for (int i = 0; i < calls.size(); i++) {
                            com.alibaba.fastjson2.JSONObject call = calls.getJSONObject(i);
                            if (call != null && call.getString("id") != null
                                    && call.getString("name") != null) {
                                toolNameByCallId.put(call.getString("id"), call.getString("name"));
                            }
                        }
                    } catch (Exception ignored) {
                        // tool_args 非数组形态（如裸串），跳过
                    }
                }
                for (com.codeaudit.code_audit_backend.model.AgentConversationLogEntity logRow : rows) {
                    if (!"tool".equals(logRow.getRole()) || logRow.getContent() == null) {
                        continue;
                    }
                    String toolName = logRow.getToolName() != null ? logRow.getToolName()
                            : (logRow.getToolCallId() != null
                                    ? toolNameByCallId.get(logRow.getToolCallId()) : null);
                    if (toolName == null) {
                        continue;
                    }
                    String tool = toolName.toLowerCase();
                    if (!tool.contains("frontier") && !tool.contains("verify_no_callers")
                            && !tool.contains("callers")) {
                        continue;
                    }
                    Map<String, Object> entry = parseTraceEntry(logRow, toolName);
                    if (entry != null) {
                        trace.add(entry);
                    }
                }
            } catch (Exception e) {
                log.warn("审计轨迹解析失败 defectId={}: {}", defectId, e.getMessage());
            }
        }
        body.put("nodeKeys", new ArrayList<String>(nodeKeys));
        body.put("neighborhood", neighborhood);
        body.put("trace", trace);
        body.put("success", Boolean.TRUE);
        return ResponseEntity.ok(body);
    }

    /** 轨迹条目解析：expand_frontier 结果 {nodeKey,direction,total,edges[]} / verify_no_callers {method,zeroHit,...}。 */
    private Map<String, Object> parseTraceEntry(
            com.codeaudit.code_audit_backend.model.AgentConversationLogEntity row, String toolName) {
        try {
            com.alibaba.fastjson2.JSONObject obj = com.alibaba.fastjson2.JSON.parseObject(row.getContent());
            if (obj == null) {
                return null;
            }
            Map<String, Object> entry = new LinkedHashMap<String, Object>();
            entry.put("id", row.getId());
            entry.put("turn", row.getTurnNumber());
            entry.put("tool", toolName);
            if (obj.containsKey("nodeKey")) {
                entry.put("nodeKey", obj.getString("nodeKey"));
                entry.put("direction", obj.getString("direction"));
                entry.put("total", obj.getInteger("total"));
                com.alibaba.fastjson2.JSONArray edges = obj.getJSONArray("edges");
                List<String> fromKeys = new ArrayList<String>();
                if (edges != null) {
                    for (int i = 0; i < edges.size() && fromKeys.size() < 10; i++) {
                        String from = edges.getJSONObject(i) == null ? null
                                : edges.getJSONObject(i).getString("from");
                        if (from != null) {
                            fromKeys.add(from);
                        }
                    }
                }
                entry.put("fromKeys", fromKeys);
                return entry;
            }
            if (obj.containsKey("method")) {
                entry.put("nodeKey", obj.getString("method"));
                entry.put("toolKind", "verify_no_callers");
                entry.put("zeroHit", obj.getBoolean("zeroHit"));
                entry.put("scannedFiles", obj.getInteger("scannedFiles"));
                return entry;
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * 链回填：按存量 finding_evidence 的存储包络（finding + callGraph）重建链物化。
     * 同帧链（单节点零边）能力上线后的存量补建入口；幂等——storeChains 按 chainId upsert，
     * 已存在的链不重复。重扫同样会走新逻辑，本端点只服务「不想重扫就补看链」的场景。
     */
    @PostMapping("/projects/{projectId}/chains/replay")
    public ResponseEntity<Map<String, Object>> replayChains(@PathVariable("projectId") Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        try {
            Map<String, Integer> result = findingEvidencePersistenceService.replayChainsForProject(projectId);
            body.put("success", Boolean.TRUE);
            body.putAll(result);
        } catch (Exception e) {
            log.warn("链回填失败 projectId={}：{}", projectId, e.getMessage());
            body.put("success", Boolean.FALSE);
            body.put("message", String.valueOf(e.getMessage()));
        }
        return ResponseEntity.ok(body);
    }

    /** 每链取最新判定（verdicts 按 chainId 全局查、写入序取尾）。 */
    private Map<String, Object> verdictView(List<ChainVerdict> verdicts) {
        Map<String, Object> view = new LinkedHashMap<String, Object>();
        ChainVerdict latest = null;
        // findVerdicts(chainId) 返回同链全部判定，取最后一条
        if (verdicts != null && !verdicts.isEmpty()) {
            latest = verdicts.get(verdicts.size() - 1);
        }
        if (latest == null) {
            view.put("verdict", null);
            return view;
        }
        view.put("verdict", latest.getVerdict() != null ? latest.getVerdict().name() : null);
        view.put("refuteReason", latest.getRefuteReason() != null ? latest.getRefuteReason().name() : null);
        List<Map<String, Object>> evidence = new ArrayList<Map<String, Object>>();
        if (latest.getEvidenceRefs() != null) {
            for (EvidenceRef ref : latest.getEvidenceRefs()) {
                Map<String, Object> line = new LinkedHashMap<String, Object>();
                line.put("file", ref.getFile());
                line.put("lineStart", ref.getLineStart());
                line.put("lineEnd", ref.getLineEnd());
                evidence.add(line);
            }
        }
        view.put("evidenceRefs", evidence);
        view.put("note", latest.getNote());
        view.put("model", latest.getModel());
        return view;
    }

    private static String edgeKey(AuditChainEdge edge, boolean fromSide) {
        if (edge == null) {
            return "";
        }
        com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef ref =
                fromSide ? edge.getFrom() : edge.getTo();
        return ref != null && ref.getMethod() != null ? ref.getMethod() : "";
    }

    private static String shortId(String chainId) {
        if (chainId == null || chainId.length() <= 12) {
            return chainId;
        }
        return chainId.substring(0, 12);
    }
}
