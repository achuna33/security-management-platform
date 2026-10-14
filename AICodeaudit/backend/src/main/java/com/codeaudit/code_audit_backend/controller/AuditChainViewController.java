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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.PostMapping;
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
    /** TODO-131：内容库源文件仓库（邻域项目/依赖库分区与长链发现的项目内过滤；可选装配）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository codeStoreSourceFileRepository;
    /** TODO-132：方法块仓库（节点详情右侧展开的方法级源码定位；可选装配）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository codeStoreMethodBlockRepository;
    /** TODO-132：正文 blob 读取（方法体源码；可选装配）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStoreFactory contentBlobStoreFactory;
    /** TODO-134：边提案手动提交通道（人工/Agent 分析成果走同一守门复验；可选装配）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.analysis.chain.evidence.EdgeProposalIntakeService edgeProposalIntakeService;
    /** TODO-134：生产 CodeSource（文件证据 re-grep 复验；可选装配）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.chaincontract.CodeStoreCodeSource codeStoreCodeSource;
    /** TODO-134：fileUuid 解析（CodeStoreContextLookup 装配用）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.service.ProjectConfigService projectConfigService;

    // ---- TODO-131：键 → 类 FQN / 项目成员 / Controller 判定（邻域分区与长链发现共用） ----

    /** JVM 逻辑签名（a.b.C.m(...)）→ 类全名；非该形态返回 null。 */
    static String classFqnOfKey(String key) {
        if (key == null) {
            return null;
        }
        int paren = key.indexOf('(');
        String head = paren > 0 ? key.substring(0, paren) : key;
        int dot = head.lastIndexOf('.');
        return dot > 0 ? head.substring(0, dot) : null;
    }

    /** 类全名 → 源码路径后缀（a.b.C → a/b/C.java），与内容库 path 末段匹配。 */
    private static String sourceSuffixOf(String classFqn) {
        return classFqn.replace('.', '/') + ".java";
    }

    private static boolean isControllerClass(String classFqn) {
        if (classFqn == null) {
            return false;
        }
        int dot = classFqn.lastIndexOf('.');
        String simple = dot >= 0 ? classFqn.substring(dot + 1) : classFqn;
        return simple.contains("Controller");
    }

    /** 项目源文件路径索引（endsWith 匹配用：取 path 中首个源码根后的部分直接比对后缀集合）。 */
    private java.util.Set<String> loadProjectSourceSuffixes(Long projectId) {
        java.util.Set<String> suffixes = new java.util.HashSet<String>();
        if (codeStoreSourceFileRepository == null || projectId == null) {
            return suffixes;
        }
        try {
            for (com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile f
                    : codeStoreSourceFileRepository.findByProjectId(projectId)) {
                String p = f.getPath();
                if (p != null && p.endsWith(".java")) {
                    suffixes.add(p);
                }
            }
        } catch (Exception e) {
            log.warn("内容库源文件索引加载失败 projectId={}: {}", projectId, e.getMessage());
        }
        return suffixes;
    }

    private static boolean pathEndsWith(String path, java.util.Set<String> paths) {
        // 精确集合命中之外的兜底：遍历 endsWith（11k 量级一次性开销可接受）
        if (paths.contains(path)) {
            return true;
        }
        for (String p : paths) {
            if (p.endsWith(path)) {
                return true;
            }
        }
        return false;
    }

    private boolean isProjectKey(String key, java.util.Set<String> sourcePaths) {
        String fqn = classFqnOfKey(key);
        return fqn != null && pathEndsWith(sourceSuffixOf(fqn), sourcePaths);
    }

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
    public ResponseEntity<Map<String, Object>> defectChainContext(@PathVariable("defectId") Long defectId,
            @RequestParam(value = "projectId", required = false) Long projectId) {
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
        // TODO-131：项目/依赖库分区索引（projectId 缺席时不分区，全部按项目内展示）
        java.util.Set<String> sourcePaths = projectId != null ? loadProjectSourceSuffixes(projectId)
                : new java.util.HashSet<String>();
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
                    int externalCount = 0;
                    for (com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency.CallerEdge ce : callers) {
                        if (ce.getFromKey() == null || !seen.add(ce.getFromKey() + "|" + ce.getKind())) {
                            continue;
                        }
                        // TODO-131：依赖库调用者折叠（共享 sink 的三方类是噪音，只计数）
                        if (projectId != null && !isProjectKey(ce.getFromKey(), sourcePaths)) {
                            externalCount++;
                            continue;
                        }
                        if (edges.size() >= 10) {
                            continue;
                        }
                        Map<String, Object> ev = new LinkedHashMap<String, Object>();
                        ev.put("fromKey", ce.getFromKey());
                        ev.put("kind", ce.getKind());
                        ev.put("origin", ce.getOrigin());
                        ev.put("heuristic", ce.isHeuristic());
                        edges.add(ev);
                    }
                    if (!edges.isEmpty() || externalCount > 0) {
                        Map<String, Object> nb = new LinkedHashMap<String, Object>();
                        nb.put("nodeKey", nodeKey);
                        nb.put("callers", edges);
                        if (externalCount > 0) {
                            nb.put("externalCount", externalCount);
                        }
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

    /**
     * TODO-131：长链发现——从该缺陷的链节点向上做有界 BFS（项目内类、Controller 终止），
     * 返回「HTTP 入口 → … → Sink」的完整长链（按跳数取前 5），供黑板链页切换展示。
     * 与上报链快照互补：上报链是断链视角（假定 Source 直入），本端点给出真实入口纵深。
     */
    @GetMapping("/defects/{defectId}/discovered-chains")
    public ResponseEntity<Map<String, Object>> discoveredChains(@PathVariable("defectId") Long defectId,
            @RequestParam("projectId") Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> discovered = new ArrayList<Map<String, Object>>();
        body.put("chains", discovered);
        body.put("success", Boolean.TRUE);
        if (adjacencyProvider == null) {
            return ResponseEntity.ok(body);
        }
        java.util.Set<String> seeds = new java.util.LinkedHashSet<String>();
        try {
            for (AuditChain chain : auditChainStoreService.findByVulnerabilityId(defectId)) {
                if (chain.getEdges() == null) {
                    continue;
                }
                for (AuditChainEdge edge : chain.getEdges()) {
                    String from = edgeKey(edge, true);
                    String to = edgeKey(edge, false);
                    if (from != null) {
                        seeds.add(from);
                    }
                    if (to != null) {
                        seeds.add(to);
                    }
                }
            }
        } catch (Exception e) {
            log.warn("长链发现：链节点收集失败 defectId={}: {}", defectId, e.getMessage());
            return ResponseEntity.ok(body);
        }
        if (seeds.isEmpty()) {
            return ResponseEntity.ok(body);
        }
        java.util.Set<String> sourcePaths = loadProjectSourceSuffixes(projectId);
        // TODO-131：前缀→seed 归一映射——同一方法存在「调用点参数化形态」影子节点
        // （声明 (Map) vs 调用处 (MessageDTO)），边挂在影子节点上；按「类.方法(」前缀
        // 把 toKey 归一回 seed 声明形态，BFS 层间才能对上
        Map<String, String> seedByPrefix = new java.util.HashMap<String, String>();
        for (String seed : seeds) {
            int paren = seed.indexOf('(');
            if (paren > 0) {
                seedByPrefix.putIfAbsent(seed.substring(0, paren + 1), seed);
            }
        }
        // dist(node) = 距最近 seed 的上游跳数；callersOf 记录 from→to 供路径重构
        Map<String, Integer> dist = new java.util.HashMap<String, Integer>();
        Map<String, List<String>> callersOfNode = new java.util.HashMap<String, List<String>>();
        java.util.Set<String> visited = new java.util.HashSet<String>(seeds);
        java.util.Set<String> controllers = new java.util.LinkedHashSet<String>();
        for (String s : seeds) {
            dist.put(s, 0);
        }
        List<String> frontier = new ArrayList<String>(seeds);
        int maxDepth = 5;
        int maxNodes = 200;
        for (int level = 1; level <= maxDepth && !frontier.isEmpty() && visited.size() < maxNodes; level++) {
            List<Map<String, Object>> rows = adjacencyProvider.callersOfBatch(frontier);
            Map<String, List<String>> levelCallers = new java.util.LinkedHashMap<String, List<String>>();
            for (Map<String, Object> row : rows) {
                String fromKey = String.valueOf(row.get("fromKey"));
                String toKey = String.valueOf(row.get("toKey"));
                if (fromKey == null || toKey == null || "null".equals(fromKey) || "null".equals(toKey)) {
                    continue;
                }
                // 影子节点归一：toKey 前缀命中 seed 时换回声明形态（dist/visited 均以声明形态记账）
                int toParen = toKey.indexOf('(');
                if (toParen > 0) {
                    String normalized = seedByPrefix.get(toKey.substring(0, toParen + 1));
                    if (normalized != null) {
                        toKey = normalized;
                    }
                }
                // 仅项目内类可继续向上（依赖库类不会通向本项目 HTTP 入口）
                if (!isProjectKey(fromKey, sourcePaths)) {
                    continue;
                }
                List<String> list = levelCallers.get(toKey);
                if (list == null) {
                    list = new ArrayList<String>();
                    levelCallers.put(toKey, list);
                }
                if (!list.contains(fromKey)) {
                    list.add(fromKey);
                }
            }
            List<String> nextFrontier = new ArrayList<String>();
            for (Map.Entry<String, List<String>> en : levelCallers.entrySet()) {
                String toKey = en.getKey();
                Integer baseDist = dist.get(toKey);
                if (baseDist == null) {
                    continue;
                }
                for (String fromKey : en.getValue()) {
                    callersOfNode.computeIfAbsent(toKey, k -> new ArrayList<String>()).add(fromKey);
                    if (isControllerClass(classFqnOfKey(fromKey))) {
                        controllers.add(fromKey);
                        if (!dist.containsKey(fromKey)) {
                            dist.put(fromKey, baseDist + 1);
                        }
                        continue; // Controller 终止，不再向上
                    }
                    if (visited.add(fromKey)) {
                        dist.put(fromKey, baseDist + 1);
                        nextFrontier.add(fromKey);
                    }
                }
            }
            if (nextFrontier.size() > 24) {
                nextFrontier = nextFrontier.subList(0, 24);
            }
            frontier = nextFrontier;
        }
        // 路径重构：从 Controller 沿 callersOfNode 走回 seed（每步 dist 递减）
        List<Map<String, Object>> paths = new ArrayList<Map<String, Object>>();
        for (String controller : controllers) {
            List<String> path = new ArrayList<String>();
            String cur = controller;
            int guard = 0;
            path.add(cur);
            Integer d = dist.get(controller);
            while (d != null && d > 0 && guard++ < maxDepth + 2) {
                // 下行反查：找 n 使「n 的调用者列表含 cur」且 dist(n)==d-1（callersOfNode 按 to 聚合）
                String next = findCalleeTowardSeed(cur, d - 1, dist, callersOfNode);
                if (next == null) {
                    break; // 反查断链（理论上不达：controller 的 dist 由 BFS 赋值）
                }
                path.add(next);
                cur = next;
                d = dist.get(next);
            }
            if (path.size() >= 2 && seeds.contains(path.get(path.size() - 1))) {
                Map<String, Object> pc = new LinkedHashMap<String, Object>();
                pc.put("nodeKeys", path);
                pc.put("hops", path.size() - 1);
                pc.put("entryKey", controller);
                paths.add(pc);
            }
        }
        paths.sort((a, b) -> Integer.compare((Integer) b.get("hops"), (Integer) a.get("hops")));
        discovered.addAll(paths.subList(0, Math.min(paths.size(), 5)));
        return ResponseEntity.ok(body);
    }

    private String resolveCurrentFileUuid(Long projectId) {
        try {
            Object cfg = projectConfigService.getProjectConfigEntityByProjectId(projectId);
            if (cfg instanceof com.codeaudit.code_audit_backend.model.ProjectConfig) {
                String uuid = ((com.codeaudit.code_audit_backend.model.ProjectConfig) cfg).getFileUuid();
                return uuid == null ? null : uuid.trim();
            }
        } catch (Exception e) {
            log.warn("fileUuid 解析失败 projectId={}: {}", projectId, e.getMessage());
        }
        return null;
    }

    private static String str(Object v) {
        return v == null ? null : String.valueOf(v);
    }

    private static Integer intVal(Object v) {
        if (v instanceof Number) {
            return ((Number) v).intValue();
        }
        if (v != null) {
            try {
                return Integer.valueOf(String.valueOf(v));
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    /**
     * TODO-134：边提案手动提交——「模型发现 → 机械复验 → 才准入图」的人工/Agent 入口。
     * 与审计流程内提交走同一 {@code EdgeProposalIntakeService}（VERIFIED 入图带证据 /
     * CORROBORATED 留痕 / REJECTED 留痕），body 形态对齐链契约 proposed_edges。
     */
    @PostMapping("/projects/{projectId}/edge-proposals")
    public ResponseEntity<Map<String, Object>> submitEdgeProposals(@PathVariable("projectId") Long projectId,
            @RequestBody Map<String, Object> payload) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        if (edgeProposalIntakeService == null || codeStoreCodeSource == null) {
            body.put("success", Boolean.FALSE);
            body.put("message", "边提案收口服务未装配（精简部署形态）");
            return ResponseEntity.status(503).body(body);
        }
        try {
            Object defectIdRaw = payload.get("defectId");
            Long defectId = defectIdRaw instanceof Number ? ((Number) defectIdRaw).longValue() : null;
            String model = payload.get("model") == null ? "manual" : String.valueOf(payload.get("model"));
            Object edgesRaw = payload.get("edges");
            if (!(edgesRaw instanceof List) || ((List<?>) edgesRaw).isEmpty()) {
                body.put("success", Boolean.FALSE);
                body.put("message", "edges 不能为空");
                return ResponseEntity.badRequest().body(body);
            }
            List<com.codeaudit.code_audit_backend.analysis.chain.evidence.EdgeEvidenceVerifier.EdgeProposal> proposals =
                    new ArrayList<com.codeaudit.code_audit_backend.analysis.chain.evidence.EdgeEvidenceVerifier.EdgeProposal>();
            for (Object o : (List<?>) edgesRaw) {
                if (!(o instanceof Map)) {
                    continue;
                }
                Map<?, ?> e = (Map<?, ?>) o;
                proposals.add(com.codeaudit.code_audit_backend.analysis.chain.evidence.EdgeEvidenceVerifier.EdgeProposal
                        .builder()
                        .fromKey(str(e.get("from")))
                        .toKey(str(e.get("to")))
                        .kind(str(e.get("kind")) == null ? "UNKNOWN" : str(e.get("kind")))
                        .evidenceFile(str(e.get("file")))
                        .evidenceLineStart(intVal(e.get("lineStart")))
                        .evidenceLineEnd(intVal(e.get("lineEnd")))
                        .evidenceSnippet(str(e.get("snippet")))
                        .build());
            }
            // 与审计流程同构：CodeStoreContextLookup 设置 projectId+fileUuid（文件证据复验依赖）
            com.codeaudit.code_audit_backend.audit.ai.chaincontract.CodeStoreContextLookup.set(
                    projectId, resolveCurrentFileUuid(projectId));
            List<com.codeaudit.code_audit_backend.analysis.chain.evidence.EdgeProposalIntakeService.IntakeResult> results;
            try {
                results = edgeProposalIntakeService.submit(projectId, defectId, model, proposals, codeStoreCodeSource);
            } finally {
                com.codeaudit.code_audit_backend.audit.ai.chaincontract.CodeStoreContextLookup.clear();
            }
            List<Map<String, Object>> views = new ArrayList<Map<String, Object>>();
            for (com.codeaudit.code_audit_backend.analysis.chain.evidence.EdgeProposalIntakeService.IntakeResult r : results) {
                Map<String, Object> v = new LinkedHashMap<String, Object>();
                v.put("from", r.fromKey);
                v.put("to", r.toKey);
                v.put("status", r.status);
                v.put("injected", r.injected);
                views.add(v);
            }
            body.put("success", Boolean.TRUE);
            body.put("results", views);
        } catch (Exception e) {
            log.warn("边提案手动提交失败 projectId={}: {}", projectId, e.getMessage());
            body.put("success", Boolean.FALSE);
            body.put("message", String.valueOf(e.getMessage()));
        }
        return ResponseEntity.ok(body);
    }

    /**
     * TODO-132：节点源码定位——链图节点点击右侧展开的数据源。
     * 类 FQN → 内容库源文件路径 → method_block 方法级行号（重载前缀聚合）→ blob 方法体。
     * 任一环缺失降级（返回 path 无源码 / 404 语义的空体），不报错。
     */
    @GetMapping("/projects/{projectId}/node-source")
    public ResponseEntity<Map<String, Object>> nodeSource(@PathVariable("projectId") Long projectId,
            @RequestParam("key") String key) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("success", Boolean.TRUE);
        String classFqn = classFqnOfKey(key);
        if (classFqn == null || codeStoreSourceFileRepository == null) {
            body.put("found", Boolean.FALSE);
            return ResponseEntity.ok(body);
        }
        String suffix = sourceSuffixOf(classFqn);
        com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile file = null;
        try {
            for (com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile f
                    : codeStoreSourceFileRepository.findByProjectId(projectId)) {
                if (f.getPath() != null && f.getPath().endsWith(suffix)) {
                    file = f;
                    break;
                }
            }
        } catch (Exception e) {
            log.warn("节点源码：源文件解析失败 projectId={}: {}", projectId, e.getMessage());
        }
        if (file == null) {
            body.put("found", Boolean.FALSE);
            body.put("message", "项目源码中未定位到该类（可能为依赖库或第三方类）");
            return ResponseEntity.ok(body);
        }
        body.put("found", Boolean.TRUE);
        body.put("path", file.getPath());
        body.put("classFqn", classFqn);
        // 方法块匹配：签名以「类.方法(」开头（重载/影子形态统一前缀口径）
        String methodPrefix = null;
        int paren = key.indexOf('(');
        if (paren > 0) {
            methodPrefix = key.substring(0, paren + 1);
        }
        if (methodPrefix != null && codeStoreMethodBlockRepository != null && contentBlobStoreFactory != null) {
            try {
                for (com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock mb
                        : codeStoreMethodBlockRepository.findByProjectIdAndFileUuid(projectId, file.getFileUuid())) {
                    if (mb.getSignature() != null && mb.getSignature().startsWith(methodPrefix)
                            && mb.getContentKey() != null) {
                        body.put("signature", mb.getSignature());
                        body.put("startLine", mb.getStartLine());
                        body.put("endLine", mb.getEndLine());
                        String text = contentBlobStoreFactory.active()
                                .getText(projectId, mb.getContentKey());
                        if (text != null && !text.isEmpty()) {
                            body.put("methodSource", text);
                        }
                        break;
                    }
                }
            } catch (Exception e) {
                log.warn("节点源码：方法块解析失败 key={}: {}", key, e.getMessage());
            }
        }
        return ResponseEntity.ok(body);
    }

    /** 反查 cur 调用了谁且该目标距 seed 为 targetDist（供长链路径重构逐跳下行）。 */
    private static String findCalleeTowardSeed(String cur, int targetDist,
            Map<String, Integer> dist, Map<String, List<String>> callersOfNode) {
        for (Map.Entry<String, List<String>> en : callersOfNode.entrySet()) {
            if (en.getValue().contains(cur)) {
                Integer d = dist.get(en.getKey());
                if (d != null && d == targetDist) {
                    return en.getKey();
                }
            }
        }
        return null;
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
