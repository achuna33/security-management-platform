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
 * ②审计轨迹（agent_conversation_log 中 expand_frontier/query_callers/query_callees/
 * verify_no_callers 的结构化查询记录）。小图快照保留为检测证据层，实时图景以本端点为准。
 */
@RestController
@RequestMapping("/api/ai-audit")
@RequiredArgsConstructor
@Slf4j
public class AuditChainViewController {

    private final AuditChainStoreService auditChainStoreService;
    private final FindingEvidencePersistenceService findingEvidencePersistenceService;
    /** PR-6 观测面：链证据指标看板（多语言链证据方案 §8.2 口径的持久层聚合）。 */
    private final com.codeaudit.code_audit_backend.analysis.chain.ChainEvidenceStatsService chainEvidenceStatsService;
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
     * 前端可溯源标注）；②轨迹：审计中模型的图查询记录（expand_frontier/query_callers/query_callees/
     * verify_no_callers 的 nodeKey/direction/total/返回边），供轨迹叠加层。两项失败均降级为空（不阻塞链图渲染）。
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
                    // 工具名按子串归族：frontier（expand_frontier）、callers（query_callers）、
                    // callees（query_callees）、verify_no_callers；其余工具的输出不是图查询记录
                    if (!tool.contains("frontier") && !tool.contains("verify_no_callers")
                            && !tool.contains("callers") && !tool.contains("callees")) {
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
    /**
     * TODO-131/135：长链发现——从该缺陷的链节点向上做有界 BFS，入口识别三信号
     * （源码注解 > 名称/路径模式 > 自然终点兜底），覆盖 HTTP_ROUTE/CRON/MQ_LISTENER/RPC/CLI/UNKNOWN
     * 五语言（Java/PHP/Go/JS/C# 键形态实测对齐）；接口代理形态去重（viaInterface 标注）。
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
        // TODO-131：前缀→seed 归一映射（影子节点口径）
        Map<String, String> seedByPrefix = new java.util.HashMap<String, String>();
        for (String seed : seeds) {
            int paren = seed.indexOf('(');
            if (paren > 0) {
                seedByPrefix.putIfAbsent(seed.substring(0, paren + 1), seed);
            }
        }
        // TODO-135：入口候选（key → 分类结果），三信号分类器
        Map<String, String[]> entryCandidates = new java.util.LinkedHashMap<String, String[]>();
        EntryAnnotationReviewer annotationReviewer = new EntryAnnotationReviewer(projectId);
        Map<String, Integer> dist = new java.util.HashMap<String, Integer>();
        Map<String, List<String>> callersOfNode = new java.util.HashMap<String, List<String>>();
        java.util.Set<String> visited = new java.util.HashSet<String>(seeds);
        for (String s : seeds) {
            dist.put(s, 0);
        }
        List<String> frontier = new ArrayList<String>(seeds);
        int maxDepth = 8;
        int maxNodes = 400;
        for (int level = 1; level <= maxDepth && !frontier.isEmpty() && visited.size() < maxNodes; level++) {
            List<Map<String, Object>> rows = adjacencyProvider.callersOfBatch(frontier);
            Map<String, List<String>> levelCallers = new java.util.LinkedHashMap<String, List<String>>();
            for (Map<String, Object> row : rows) {
                String fromKey = String.valueOf(row.get("fromKey"));
                String toKey = String.valueOf(row.get("toKey"));
                if (fromKey == null || toKey == null || "null".equals(fromKey) || "null".equals(toKey)) {
                    continue;
                }
                int toParen = toKey.indexOf('(');
                if (toParen > 0) {
                    String normalized = seedByPrefix.get(toKey.substring(0, toParen + 1));
                    if (normalized != null) {
                        toKey = normalized;
                    }
                }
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
            // TODO-135 信号③：frontier 中无项目内调用者的节点 = 自然终点（框架回调/注册式入口兜底）
            for (String f : frontier) {
                if (!levelCallers.containsKey(f) && !entryCandidates.containsKey(f)) {
                    entryCandidates.put(f, new String[]{"UNKNOWN", "NATURAL", null});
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
                    if (!entryCandidates.containsKey(fromKey)) {
                        String[] classified = classifyEntry(fromKey, annotationReviewer);
                        if (classified != null) {
                            entryCandidates.put(fromKey, classified);
                            if (!dist.containsKey(fromKey)) {
                                dist.put(fromKey, baseDist + 1);
                            }
                            continue; // 入口终止，不再向上
                        }
                    } else if (dist.containsKey(fromKey)) {
                        continue;
                    } else {
                        dist.put(fromKey, baseDist + 1);
                        continue;
                    }
                    if (visited.add(fromKey)) {
                        dist.put(fromKey, baseDist + 1);
                        nextFrontier.add(fromKey);
                    }
                }
            }
            if (nextFrontier.size() > 32) {
                nextFrontier = nextFrontier.subList(0, 32);
            }
            frontier = nextFrontier;
        }
        // 路径重构：从每个入口候选沿 callersOfNode 走回 seed（每步 dist 递减）
        List<Map<String, Object>> paths = new ArrayList<Map<String, Object>>();
        for (Map.Entry<String, String[]> cand : entryCandidates.entrySet()) {
            String controller = cand.getKey();
            List<String> path = new ArrayList<String>();
            String cur = controller;
            int guard = 0;
            path.add(cur);
            Integer d = dist.get(cur);
            while (d != null && d > 0 && guard++ < maxDepth + 2) {
                String next = findCalleeTowardSeed(cur, d - 1, dist, callersOfNode);
                if (next == null) {
                    break;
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
                pc.put("entryType", cand.getValue()[0]);
                pc.put("entryConfidence", cand.getValue()[1]);
                pc.put("viaInterface", cand.getValue()[2]);
                paths.add(pc);
            }
        }
        // TODO-135 RPC 去重：接口代理节点（与后继同方法名）塌缩后按归一键序去重，保留直连链
        dedupInterfaceProxies(paths);
        paths.sort((a, b) -> Integer.compare((Integer) b.get("hops"), (Integer) a.get("hops")));
        discovered.addAll(paths.subList(0, Math.min(paths.size(), 8)));
        return ResponseEntity.ok(body);
    }

    /** TODO-135：方法名提取（JVM 签名 / file#method 双形态）。 */
    static String methodOfKey(String key) {
        if (key == null) {
            return null;
        }
        int hash = key.indexOf('#');
        if (hash >= 0) {
            String tail = key.substring(hash + 1);
            int paren = tail.indexOf('(');
            return paren > 0 ? tail.substring(0, paren) : tail;
        }
        int paren = key.indexOf('(');
        String head = paren > 0 ? key.substring(0, paren) : key;
        int dot = head.lastIndexOf('.');
        return dot >= 0 ? head.substring(dot + 1) : head;
    }

    /**
     * TODO-135 信号②：名称/路径模式（per-language 规则表）。
     * 返回 entryType 或 null（非入口）。language 按键前缀判别（php:/go:/js:/csharp:，默认 Java）。
     */
    static String classifyByPattern(String key) {
        String k = key == null ? "" : key;
        if (k.startsWith("php:")) {
            String lower = k.toLowerCase();
            if (lower.contains("/controller/")) {
                return "HTTP_ROUTE";
            }
            if (lower.contains("/command/") || lower.contains("/console/")) {
                return "CLI";
            }
            return null;
        }
        if (k.startsWith("go:")) {
            if (k.contains("http.ResponseWriter") || k.contains("http.Handler")) {
                return "HTTP_ROUTE";
            }
            if (methodOfKey(k).equals("main")) {
                return "CLI";
            }
            return null;
        }
        if (k.startsWith("js:") || k.startsWith("ts:")) {
            // JS/TS 框架多样，名称模式不可靠 → 留给信号③自然终点
            return null;
        }
        if (k.startsWith("csharp:")) {
            String cls = classFqnOfKey(k);
            if (cls != null && cls.contains("Controller")) {
                return "HTTP_ROUTE";
            }
            return null;
        }
        // Java（JVM 逻辑签名）
        String cls = classFqnOfKey(k);
        String method = methodOfKey(k);
        if (cls == null || method == null) {
            return null;
        }
        if (method.equals("main") && k.contains("([Ljava/lang/String;)")) {
            return "CLI";
        }
        String last = cls.substring(cls.lastIndexOf('.') + 1);
        if (last.contains("Controller")) {
            return "HTTP_ROUTE";
        }
        if (last.contains("Job") || last.contains("Schedul") || last.contains("Task")) {
            return "CRON";
        }
        if (last.contains("Listener") || last.contains("Consumer") || last.contains("Subscriber")) {
            return "MQ_LISTENER";
        }
        return null;
    }

    /** Java 注解字典：注解片段 → entryType（信号①复核用）。 */
    private static final Map<String, String> JAVA_ENTRY_ANNOTATIONS = new java.util.LinkedHashMap<String, String>();
    static {
        JAVA_ENTRY_ANNOTATIONS.put("@GetMapping", "HTTP_ROUTE");
        JAVA_ENTRY_ANNOTATIONS.put("@PostMapping", "HTTP_ROUTE");
        JAVA_ENTRY_ANNOTATIONS.put("@RequestMapping", "HTTP_ROUTE");
        JAVA_ENTRY_ANNOTATIONS.put("@PutMapping", "HTTP_ROUTE");
        JAVA_ENTRY_ANNOTATIONS.put("@DeleteMapping", "HTTP_ROUTE");
        JAVA_ENTRY_ANNOTATIONS.put("@PatchMapping", "HTTP_ROUTE");
        JAVA_ENTRY_ANNOTATIONS.put("@Scheduled", "CRON");
        JAVA_ENTRY_ANNOTATIONS.put("@XxlJob", "CRON");
        JAVA_ENTRY_ANNOTATIONS.put("@RabbitListener", "MQ_LISTENER");
        JAVA_ENTRY_ANNOTATIONS.put("@KafkaListener", "MQ_LISTENER");
        JAVA_ENTRY_ANNOTATIONS.put("@JmsListener", "MQ_LISTENER");
        JAVA_ENTRY_ANNOTATIONS.put("@StreamListener", "MQ_LISTENER");
        JAVA_ENTRY_ANNOTATIONS.put("@RabbitHandler", "MQ_LISTENER");
    }

    // ---- TODO-139：同名重载消歧——节点 key 与方法块签名匹配（node-source / 注解复核共用） ----

    /**
     * 全签名优先匹配：节点 key（JVM 逻辑签名，含参数描述符）按
     * {@link com.codeaudit.code_audit_backend.audit.ai.CallChainSignatureUtils#allLookupKeys}
     * 变体（含/不含返回类型、构造器别名、拆装箱）对块签名精确命中——
     * 同名重载（a(List)/a(JSONObject)）各自命中自己的块；
     * 签名形态对不上时退回旧「类.方法(」前缀口径（首个命中）。
     */
    static com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock matchNodeMethodBlock(
            List<com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock> blocks, String key) {
        int paren = key == null ? -1 : key.indexOf('(');
        if (paren <= 0 || blocks == null || blocks.isEmpty()) {
            return null;
        }
        String methodPrefix = key.substring(0, paren + 1);
        java.util.Map<String, com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock> bySignature
                = new java.util.LinkedHashMap<String, com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock>();
        com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock prefixHit = null;
        for (com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock mb : blocks) {
            String sig = mb.getSignature();
            if (sig == null || !sig.startsWith(methodPrefix)) {
                continue;
            }
            if (prefixHit == null) {
                prefixHit = mb;
            }
            if (!bySignature.containsKey(sig)) {
                bySignature.put(sig, mb);
            }
        }
        for (String lookupKey
                : com.codeaudit.code_audit_backend.audit.ai.CallChainSignatureUtils.allLookupKeys(key)) {
            com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock exact = bySignature.get(lookupKey);
            if (exact != null) {
                return exact;
            }
        }
        return prefixHit;
    }

    /**
     * TODO-132/139：节点源码定位——链图节点点击右侧展开的数据源。
     * 类 FQN → 内容库源文件路径 → method_block 方法级行号（同名重载按全签名消歧）→ blob 方法体。
     * 任一环缺失降级（返回 path 无源码），不报错。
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
        if (key.indexOf('(') > 0 && codeStoreMethodBlockRepository != null && contentBlobStoreFactory != null) {
            try {
                com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock mb = matchNodeMethodBlock(
                        codeStoreMethodBlockRepository.findByProjectIdAndFileUuid(projectId, file.getFileUuid()), key);
                if (mb != null && mb.getContentKey() != null) {
                    body.put("signature", mb.getSignature());
                    body.put("startLine", mb.getStartLine());
                    body.put("endLine", mb.getEndLine());
                    String text = contentBlobStoreFactory.active()
                            .getText(projectId, mb.getContentKey());
                    if (text != null && !text.isEmpty()) {
                        body.put("methodSource", text);
                    }
                }
            } catch (Exception e) {
                log.warn("节点源码：方法块解析失败 key={}: {}", key, e.getMessage());
            }
        }
        return ResponseEntity.ok(body);
    }

    /**
     * TODO-135 信号①：源码注解复核——方法声明行向上扫 10 行命中注解字典。
     * 命中 → 升降级（覆盖信号②的误判）；未命中 → 保留信号②结果（PATTERN 置信）。
     */
    private final class EntryAnnotationReviewer {
        private final Long projectId;
        private final Map<String, List<String>> fileLinesCache = new java.util.HashMap<String, List<String>>();
        private final Map<String, List<com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock>> blocksCache
                = new java.util.HashMap<String, List<com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock>>();

        EntryAnnotationReviewer(Long projectId) {
            this.projectId = projectId;
        }

        String review(String key, String patternType) {
            if (codeStoreSourceFileRepository == null || codeStoreMethodBlockRepository == null
                    || contentBlobStoreFactory == null || !key.contains(".") || key.contains("#")) {
                return patternType == null ? null : patternType;
            }
            try {
                String classFqn = classFqnOfKey(key);
                if (classFqn == null) {
                    return patternType;
                }
                String suffix = sourceSuffixOf(classFqn);
                String path = null;
                String fileUuid = null;
                for (com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile f
                        : codeStoreSourceFileRepository.findByProjectId(projectId)) {
                    if (f.getPath() != null && f.getPath().endsWith(suffix)) {
                        path = f.getPath();
                        fileUuid = f.getFileUuid();
                        break;
                    }
                }
                if (path == null || fileUuid == null) {
                    return patternType;
                }
                List<com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock> blocks = blocksCache.get(fileUuid);
                if (blocks == null) {
                    blocks = codeStoreMethodBlockRepository.findByProjectIdAndFileUuid(projectId, fileUuid);
                    blocksCache.put(fileUuid, blocks);
                }
                // 同名重载消歧：全签名优先（TODO-139），前缀口径兜底
                com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock matched = matchNodeMethodBlock(blocks, key);
                Integer startLine = matched != null ? matched.getStartLine() : null;
                if (startLine == null) {
                    return patternType;
                }
                List<String> lines = fileLinesCache.get(path);
                if (lines == null) {
                    com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile hit = null;
                    for (com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile f
                            : codeStoreSourceFileRepository.findByProjectId(projectId)) {
                        if (path.equals(f.getPath()) && f.getContentKey() != null) {
                            hit = f;
                            break;
                        }
                    }
                    String text = hit == null ? null
                            : contentBlobStoreFactory.active().getText(projectId, hit.getContentKey());
                    if (text == null) {
                        return patternType;
                    }
                    lines = java.util.Arrays.asList(text.split("\n", -1));
                    fileLinesCache.put(path, lines);
                }
                int from = Math.max(1, startLine - 10);
                for (int i = startLine - 1; i >= from - 1 && i < lines.size(); i--) {
                    String line = lines.get(i).trim();
                    for (Map.Entry<String, String> dic : JAVA_ENTRY_ANNOTATIONS.entrySet()) {
                        if (line.contains(dic.getKey())) {
                            return dic.getValue();
                        }
                    }
                }
                return patternType;
            } catch (Exception e) {
                return patternType;
            }
        }
    }

    /**
     * TODO-135：三信号合一——信号②模式先行，信号①注解复核（内容库就绪时）。
     * 返回 {entryType, confidence, viaInterface(null)} 或 null（非入口）。
     */
    private String[] classifyEntry(String key, EntryAnnotationReviewer reviewer) {
        String pattern = classifyByPattern(key);
        if (pattern == null) {
            return null;
        }
        String reviewed = reviewer.review(key, pattern);
        boolean annotationConfirmed = reviewed != null && !reviewed.equals(pattern);
        if (reviewed == null) {
            // 注解复核否定（类名误报）——保留类型但标注 PATTERN 置信
            return new String[]{pattern, "PATTERN", null};
        }
        return new String[]{reviewed, annotationConfirmed ? "ANNOTATION" : "PATTERN", null};
    }

    /** TODO-135 RPC 去重：链上「与后继同方法名的代理节点」塌缩，归一键序去重保留直连链。 */
    @SuppressWarnings("unchecked")
    private static void dedupInterfaceProxies(List<Map<String, Object>> paths) {
        Map<String, Map<String, Object>> byNormalized = new java.util.LinkedHashMap<String, Map<String, Object>>();
        for (Map<String, Object> path : paths) {
            List<String> nodeKeys = (List<String>) path.get("nodeKeys");
            List<String> collapsed = new ArrayList<String>();
            String viaInterface = null;
            for (int i = 0; i < nodeKeys.size(); i++) {
                String cur = nodeKeys.get(i);
                String next = i + 1 < nodeKeys.size() ? nodeKeys.get(i + 1) : null;
                if (next != null && methodOfKey(cur) != null && methodOfKey(cur).equals(methodOfKey(next))
                        && !classFqnOfKey(cur).equals(classFqnOfKey(next))) {
                    // 代理节点（同方法名异类，如 ISysBaseAPI → SysBaseApiImpl）
                    String fqn = classFqnOfKey(cur);
                    viaInterface = fqn.substring(fqn.lastIndexOf('.') + 1);
                    continue;
                }
                collapsed.add(cur);
            }
            String normKey = String.join("|", collapsed);
            Map<String, Object> existing = byNormalized.get(normKey);
            if (existing == null || nodeKeys.size() < ((List<String>) existing.get("nodeKeys")).size()) {
                Map<String, Object> copy = new LinkedHashMap<String, Object>(path);
                copy.put("nodeKeys", collapsed);
                copy.put("hops", collapsed.size() - 1);
                copy.put("viaInterface", viaInterface);
                byNormalized.put(normKey, copy);
            }
        }
        paths.clear();
        paths.addAll(byNormalized.values());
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

    /**
     * 轨迹条目解析：expand_frontier / query_callers / query_callees 结果 {nodeKey,direction,total,edges[]} /
     * verify_no_callers {method,zeroHit,...}。图查询按方向分列：CALLERS 的对端进 fromKeys，
     * CALLEES 的对端进 toKeys（边方向相反，不能混进同一个列表）。
     */
    static Map<String, Object> parseTraceEntry(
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
                boolean callees = "CALLEES".equalsIgnoreCase(obj.getString("direction"));
                List<String> fromKeys = new ArrayList<String>();
                List<String> toKeys = new ArrayList<String>();
                if (edges != null) {
                    for (int i = 0; i < edges.size(); i++) {
                        com.alibaba.fastjson2.JSONObject edge = edges.getJSONObject(i);
                        if (edge == null) {
                            continue;
                        }
                        String from = edge.getString("from");
                        String to = edge.getString("to");
                        // CALLERS：对端在 from（旧记录只有 from；自调用也如实保留）；CALLEES：对端在 to
                        if (!callees && from != null && fromKeys.size() < 10) {
                            fromKeys.add(from);
                        }
                        if (callees && to != null && toKeys.size() < 10) {
                            toKeys.add(to);
                        }
                    }
                }
                entry.put("fromKeys", fromKeys);
                if (callees) {
                    entry.put("toKeys", toKeys);
                }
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
    /**
     * PR-6 观测面：项目级链证据指标（方案 §8.2 口径）——有链率（v2 信封 / AI paths 可见）、
     * 链落库量与 entry/coverage 质量、同帧单节点链占比、信封体积分位、运行时坏链计数。
     * 供链看板/黑板消费；SQL 聚合自 audit_chain / audit_chain_edge / vulnerabilities。
     */
    @GetMapping("/projects/{projectId}/chain-stats")
    public ResponseEntity<Map<String, Object>> chainStats(@PathVariable("projectId") Long projectId) {
        return ResponseEntity.ok(chainEvidenceStatsService.projectStats(projectId));
    }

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
        // TODO-250：继承溯源透传（等价类/全局证据继承的判定带来源标记，前端角标用）
        view.put("verdictInherited", latest.getVerdictInherited());
        view.put("representativeOf", latest.getRepresentativeOf());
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
