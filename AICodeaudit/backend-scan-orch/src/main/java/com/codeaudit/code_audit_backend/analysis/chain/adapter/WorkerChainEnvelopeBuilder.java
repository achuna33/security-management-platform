package com.codeaudit.code_audit_backend.analysis.chain.adapter;

import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import lombok.extern.slf4j.Slf4j;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * worker-call-graph/v2 信封组装器（多语言链证据方案 PR-2，一次实现三语言复用）。
 * <p>
 * 职责：把 finding 的链证据（chains/trace）组装成统一 v2 信封——只做<b>组装/裁剪</b>，
 * 不发明路径（拿不到路径 → 单节点 + BOUNDED(reason)，AI 可解释）。语言差异只通过
 * 「输入形态识别」表达（C# 用 evidence trace 序列、Node 用结构化 chains、Go 用快照
 * chains + evidence 补全），输出形态唯一：
 * <ul>
 *   <li>chains[] 权威（每链自包含 entry/nodes/edges/sanitizers/verdict/coverage）；</li>
 *   <li>兼容投影 relationship/paths[]（属性值全字符串——AI 侧按 Map&lt;String,String&gt; 消费）；</li>
 *   <li>per-finding 子图（链节点闭包 ∪ 证据节点，边帽 {@link #SUBGRAPH_EDGE_CAP}）——
 *       禁止逐 finding 复制全图（Go 现存问题）；</li>
 *   <li>链帽 {@link #CHAIN_CAP}，超限标 pathsTruncated + BOUNDED(CHAINS)，不静默截断。</li>
 * </ul>
 * 实现约束：backend-scan-orch 仅 JDK 8，禁止 Java 9+ API。
 */
@Slf4j
public final class WorkerChainEnvelopeBuilder {

    public static final String SCHEMA_VERSION = "worker-call-graph/v2";

    /** 链帽（对齐 PHP entryReach 投影上限）。 */
    public static final int CHAIN_CAP = 8;
    /** per-finding 子图边帽（对齐 PHP P3 存储瘦身）。 */
    public static final int SUBGRAPH_EDGE_CAP = 400;

    private WorkerChainEnvelopeBuilder() {
    }

    /**
     * 组装 v2 信封。
     *
     * @param workerGraph 项目级调用图（result.getCallGraph()，可为 null——信封仍可产链）
     * @param finding     统一 finding（chains/evidence/sanitizers 携带链证据）
     * @param language    csharp | javascript | go | python | cpp
     * @param engine      CSHARP_SAST | NODE_SAST | GO_DEEP | PYTHON_SAST | CPP_SAST
     * @param routes      入口索引（facts.routes：Node / Go / Python {method,path,handlerLogicalId} /
     *                    C# {httpMethod,uri,action,file}；可为 null）。链首节点命中 handlerLogicalId 时，
     *                    入口取具体路由（HTTP_ROUTE + "GET /path"），优先于 evidence sourceKind 的粗粒度入口
     */
    public static Map<String, Object> buildEnvelope(Map<String, Object> workerGraph,
                                                    UnifiedFinding finding,
                                                    String language,
                                                    String engine,
                                                    List<Map<String, Object>> routes) {
        Map<String, Object> envelope = new LinkedHashMap<String, Object>();
        envelope.put("schemaVersion", SCHEMA_VERSION);
        envelope.put("language", language);
        envelope.put("engine", engine);

        Map<String, Map<String, Object>> graphNodes = indexGraphNodes(workerGraph);
        Map<String, EvidenceStep> evidenceByLogicalId = indexEvidence(finding);
        Map<String, List<Map<String, Object>>> callSites = indexCallSites(workerGraph);

        Map<String, Object> sinkRef = sinkRef(finding, evidenceByLogicalId, graphNodes);
        envelope.put("sink", sinkRef);

        List<ChainDraft> drafts = extractChainDrafts(finding);
        boolean capped = false;
        if (drafts.size() > CHAIN_CAP) {
            drafts = new ArrayList<ChainDraft>(drafts.subList(0, CHAIN_CAP));
            capped = true;
        }
        List<String> findingSanitizers = finding != null && finding.getSanitizers() != null
                ? finding.getSanitizers() : Collections.<String>emptyList();
        String findingVerdict = finding != null && finding.getProofStatus() != null
                ? finding.getProofStatus().name() : FindingVerdict.CANDIDATE.name();

        boolean sawBound = false;
        List<Map<String, Object>> chains = new ArrayList<Map<String, Object>>(drafts.size());
        for (ChainDraft draft : drafts) {
            List<Map<String, Object>> nodes = enrichNodes(draft.nodes, evidenceByLogicalId, graphNodes, language);
            if (nodes.isEmpty()) {
                continue;
            }
            Map<String, Object> entry = resolveEntry(draft, nodes, routes, finding);
            Map<String, Object> coverage = draft.coverage;
            if (coverage == null) {
                coverage = new LinkedHashMap<String, Object>();
                coverage.put("status", "COMPLETE");
            }
            if (capped && !isBounded(coverage)) {
                coverage = boundedNote(CoverageBound.CHAINS, CHAIN_CAP, "MAX_CHAINS_PER_FINDING");
            }
            sawBound = sawBound || isBounded(coverage);

            Map<String, Object> chain = new LinkedHashMap<String, Object>();
            chain.put("chainKey", chainKey(sinkRef, nodes));
            if (entry != null) {
                chain.put("entry", entry);
            }
            chain.put("sink", sinkOfChain(sinkRef, nodes));
            chain.put("nodes", nodes);
            List<Map<String, Object>> edges = resolveEdges(draft, nodes, callSites);
            if (!edges.isEmpty()) {
                chain.put("edges", edges);
            }
            List<String> sanitizers = mergeSanitizers(draft.sanitizers, findingSanitizers);
            if (!sanitizers.isEmpty()) {
                chain.put("sanitizers", sanitizers);
            }
            chain.put("verdict", draft.verdict != null ? draft.verdict : findingVerdict);
            chain.put("coverage", coverage);
            chains.add(chain);
        }
        envelope.put("chains", chains);

        // 兼容投影：主链（最长优先）+ 全链 paths[]（每条链键空间独立，对齐 PHP
        // mapperCallerGraph 的 per-chain php0..phpN 风格）
        if (!chains.isEmpty()) {
            Map<String, Object> winner = selectWinner(chains);
            projectChain(envelope, winner, "w");
            List<Map<String, Object>> paths = new ArrayList<Map<String, Object>>(chains.size());
            for (Map<String, Object> chain : chains) {
                Map<String, Object> path = new LinkedHashMap<String, Object>();
                projectChain(path, chain, "p");
                paths.add(path);
            }
            envelope.put("paths", paths);
        }
        envelope.put("pathsTruncated", Boolean.valueOf(capped));

        envelope.put("workerGraph", findingSubgraph(workerGraph, finding, chains));
        envelope.put("keyQuality", keyQuality(language, chains));
        if (chains.isEmpty()) {
            // 新增不变量：无链 finding 必须有可解释 reason（禁止空 call_graph 且无标注）
            Map<String, Object> noChainNote = new LinkedHashMap<String, Object>();
            noChainNote.put("status", "BOUNDED");
            noChainNote.put("boundKind", "DEPTH");
            noChainNote.put("boundValue", Integer.valueOf(1));
            noChainNote.put("reason", hasEvidenceLogicalId(finding) ? "NO_TAINT_PATH" : "LEGACY_WORKER");
            envelope.put("coverage", noChainNote);
        }
        return envelope;
    }

    // ------------------------------------------------------------------
    // 链草稿提取：三种输入形态（结构化 chains / 快照 chains / evidence trace）
    // ------------------------------------------------------------------

    /** 链草稿：组装中间态（输出前统一 enrich）。 */
    private static final class ChainDraft {
        List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> edges;
        Map<String, Object> entry;
        List<String> sanitizers;
        String verdict;
        Map<String, Object> coverage;
    }

    private static List<ChainDraft> extractChainDrafts(UnifiedFinding finding) {
        if (finding == null) {
            return Collections.emptyList();
        }
        List<Map<String, Object>> snapshots = finding.getChains();
        if (snapshots != null && !snapshots.isEmpty()) {
            List<ChainDraft> drafts = new ArrayList<ChainDraft>(snapshots.size());
            for (Map<String, Object> snapshot : snapshots) {
                ChainDraft draft = draftFromSnapshot(snapshot);
                if (draft != null) {
                    drafts.add(draft);
                }
            }
            if (!drafts.isEmpty()) {
                return drafts;
            }
        }
        ChainDraft traceDraft = draftFromEvidenceTrace(finding.getEvidence());
        if (traceDraft != null) {
            return Collections.singletonList(traceDraft);
        }
        return Collections.emptyList();
    }

    /**
     * 形态一（Node 结构化输出）与形态二（Go 快照）共用：nodes 元素为 Map（logicalId 必有）
     * 或 String（快照 logicalId 序列）。
     */
    private static ChainDraft draftFromSnapshot(Map<String, Object> snapshot) {
        if (snapshot == null) {
            return null;
        }
        Object nodesObj = snapshot.get("nodes");
        if (!(nodesObj instanceof List) || ((List<?>) nodesObj).isEmpty()) {
            return null;
        }
        ChainDraft draft = new ChainDraft();
        for (Object node : (List<?>) nodesObj) {
            if (node instanceof Map) {
                Object logicalId = ((Map<?, ?>) node).get("logicalId");
                if (logicalId == null || String.valueOf(logicalId).trim().isEmpty()) {
                    continue;
                }
                Map<String, Object> nodeMap = new LinkedHashMap<String, Object>();
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) node).entrySet()) {
                    nodeMap.put(String.valueOf(entry.getKey()), entry.getValue());
                }
                draft.nodes.add(nodeMap);
            } else if (node != null) {
                String logicalId = String.valueOf(node).trim();
                if (logicalId.isEmpty()) {
                    continue;
                }
                Map<String, Object> nodeMap = new LinkedHashMap<String, Object>();
                nodeMap.put("logicalId", logicalId);
                draft.nodes.add(nodeMap);
            }
        }
        if (draft.nodes.isEmpty()) {
            return null;
        }
        Object edgesObj = snapshot.get("edges");
        if (edgesObj instanceof List) {
            draft.edges = new ArrayList<Map<String, Object>>();
            for (Object edge : (List<?>) edgesObj) {
                if (edge instanceof Map) {
                    Map<String, Object> edgeMap = new LinkedHashMap<String, Object>();
                    for (Map.Entry<?, ?> entry : ((Map<?, ?>) edge).entrySet()) {
                        edgeMap.put(String.valueOf(entry.getKey()), entry.getValue());
                    }
                    draft.edges.add(edgeMap);
                }
            }
        }
        Object entryObj = snapshot.get("entry");
        if (entryObj instanceof Map) {
            draft.entry = new LinkedHashMap<String, Object>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) entryObj).entrySet()) {
                draft.entry.put(String.valueOf(entry.getKey()), entry.getValue());
            }
        }
        draft.sanitizers = stringList(snapshot.get("sanitizers"));
        Object verdict = snapshot.get("verdict");
        if (verdict != null) {
            draft.verdict = String.valueOf(verdict);
        }
        Object coverageObj = snapshot.get("coverage");
        if (coverageObj instanceof Map) {
            draft.coverage = new LinkedHashMap<String, Object>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) coverageObj).entrySet()) {
                draft.coverage.put(String.valueOf(entry.getKey()), entry.getValue());
            }
        }
        return draft;
    }

    /**
     * 形态三（C# trace / 通用 evidence）：evidence 步序列（source→…→sink）按 logicalId
     * 折叠为节点序列——连续同 logicalId 合并（同帧传播），只组节点不发明跳。
     * 无 source 步（仅 sink/旧 worker 单步）→ BOUNDED(NO_TAINT_PATH)：未观测到源→汇路径。
     */
    private static ChainDraft draftFromEvidenceTrace(List<EvidenceStep> evidence) {
        if (evidence == null || evidence.isEmpty()) {
            return null;
        }
        ChainDraft draft = new ChainDraft();
        String previous = null;
        boolean hasSource = false;
        for (EvidenceStep step : evidence) {
            if (step == null || step.getLogicalId() == null || step.getLogicalId().trim().isEmpty()) {
                continue;
            }
            String kind = step.getKind() == null ? "" : step.getKind().toLowerCase(Locale.ROOT);
            if (kind.contains("source")) {
                hasSource = true;
            }
            String logicalId = step.getLogicalId().trim();
            if (logicalId.equals(previous)) {
                // 折叠同 logicalId 步：sink 步自身定位（方法所在文件/行）覆盖传播步的
                // 调用点定位（传播步 file=调用方文件系调用点锚定语义，不应成为节点文件）
                if (kind.contains("sink") && !draft.nodes.isEmpty()) {
                    Map<String, Object> last = draft.nodes.get(draft.nodes.size() - 1);
                    if (step.getFile() != null) {
                        last.put("file", step.getFile());
                    }
                    if (step.getLine() != null) {
                        last.put("line", step.getLine());
                    }
                }
                continue;
            }
            Map<String, Object> node = new LinkedHashMap<String, Object>();
            node.put("logicalId", logicalId);
            if (step.getFile() != null) {
                node.put("file", step.getFile());
            }
            if (step.getLine() != null) {
                node.put("line", step.getLine());
            }
            if (step.getMethodName() != null) {
                node.put("name", step.getMethodName());
            }
            if (step.getAttributes() != null) {
                // 身份数据透传：paramTypes（file#method(params)）与 className（S3 身份桥预留）
                Object paramTypes = step.getAttributes().get("paramTypes");
                if (paramTypes != null) {
                    node.put("paramTypes", paramTypes);
                }
                Object className = step.getAttributes().get("className");
                if (className != null) {
                    node.put("className", className);
                }
            }
            draft.nodes.add(node);
            previous = logicalId;
        }
        if (draft.nodes.isEmpty()) {
            return null;
        }
        if (!hasSource) {
            draft.coverage = new LinkedHashMap<String, Object>();
            draft.coverage.put("status", "BOUNDED");
            draft.coverage.put("boundKind", "DEPTH");
            draft.coverage.put("boundValue", Integer.valueOf(1));
            draft.coverage.put("reason", "NO_TAINT_PATH");
        }
        return draft;
    }

    // ------------------------------------------------------------------
    // 节点补全 / 入口 / 边 / 键质量
    // ------------------------------------------------------------------

    private static List<Map<String, Object>> enrichNodes(List<Map<String, Object>> nodes,
                                                         Map<String, EvidenceStep> evidenceByLogicalId,
                                                         Map<String, Map<String, Object>> graphNodes,
                                                         String language) {
        List<Map<String, Object>> enriched = new ArrayList<Map<String, Object>>(nodes.size());
        for (Map<String, Object> node : nodes) {
            String logicalId = text(node.get("logicalId"));
            if (logicalId == null) {
                continue;
            }
            Map<String, Object> merged = new LinkedHashMap<String, Object>(node);
            EvidenceStep step = evidenceByLogicalId.get(logicalId);
            if (step != null) {
                // file/line 以 evidence 为准（sink 行号/文件定位比图节点 startLine 精确）
                mergeIfAbsent(merged, "file", step.getFile());
                mergeIntIfAbsent(merged, "line", step.getLine());
                mergeIfAbsent(merged, "signature", step.getMethodSignature());
            }
            Map<String, Object> graphNode = graphNodes.get(logicalId);
            if (graphNode != null) {
                // 展示名/类名/签名优先 workerGraph 整理名（Go compactFunctionName 等）
                mergeIfAbsent(merged, "name", firstText(graphNode, "name"));
                mergeIfAbsent(merged, "className", firstText(graphNode, "className", "fqcn"));
                mergeIfAbsent(merged, "signature", firstText(graphNode, "signature"));
                mergeIfAbsent(merged, "file", firstText(graphNode, "file"));
                mergeIntIfAbsent(merged, "line", firstInt(graphNode, "line", "startLine"));
            }
            if (step != null) {
                mergeIfAbsent(merged, "name", step.getMethodName());
            }
            // 链节点契约统一：节点级 language 标记（前端/图侧按语言决定取源码方式，
            // 不再依赖信封顶层字段或逐引擎特判）
            merged.put("language", language);
            // C# 专属：logicalId（csharp:<文件路径>#<方法>）是文件权威——
            // evidence 传播步的 file 为调用点定位（调用方文件），会错抄到节点上
            String authoritativeFile = csharpAuthoritativeFile(language, logicalId);
            if (authoritativeFile != null) {
                merged.put("file", authoritativeFile);
            }
            // 文件作用域节点（JS/Go 顶层代码、PHP file-scope）无真实方法名：
            // 展示名用文件叶名，避免下游拼出 Unknown.file-scope 字面量
            String fileScopeDisplayName = fileScopeDisplayName(text(merged.get("name")),
                    firstText(merged, "file"));
            if (fileScopeDisplayName != null) {
                merged.put("name", fileScopeDisplayName);
            }
            enriched.add(merged);
        }
        return enriched;
    }

    /** file-scope 方法名 → 文件叶名（prototype-pollution.js）；非 file-scope 或无文件返回 null。 */
    private static String fileScopeDisplayName(String name, String file) {
        if (name == null) {
            return null;
        }
        String normalized = name.trim().toLowerCase(Locale.ROOT);
        if (!"file-scope".equals(normalized) && !"php-file-scope".equals(normalized)) {
            return null;
        }
        if (file == null || file.isEmpty()) {
            return null;
        }
        String normalizedFile = file.replace('\\', '/');
        int slash = normalizedFile.lastIndexOf('/');
        return slash >= 0 ? normalizedFile.substring(slash + 1) : normalizedFile;
    }

    /** C# logicalId（csharp:<路径>#<方法>）→ 文件路径；非 C# 或形态不符返回 null。 */
    private static String csharpAuthoritativeFile(String language, String logicalId) {
        if (!"csharp".equals(language) || logicalId == null) {
            return null;
        }
        String prefix = "csharp:";
        if (!logicalId.startsWith(prefix)) {
            return null;
        }
        int marker = logicalId.indexOf('#');
        if (marker <= prefix.length()) {
            return null;
        }
        return logicalId.substring(prefix.length(), marker);
    }

    /**
     * 入口解析优先级：链自带 entry（Node 结构化）→ routes 精确匹配首节点（C3/N/Go/Python 路由表）
     * → evidence[0].attributes.sourceKind 映射（G2 Go）→ UNKNOWN。
     */
    private static Map<String, Object> resolveEntry(ChainDraft draft,
                                                    List<Map<String, Object>> nodes,
                                                    List<Map<String, Object>> routes,
                                                    UnifiedFinding finding) {
        if (draft.entry instanceof Map && draft.entry.get("type") != null) {
            return new LinkedHashMap<String, Object>(draft.entry);
        }
        String firstLogicalId = text(nodes.get(0).get("logicalId"));
        Map<String, Object> byRoute = entryFromRoutes(routes, firstLogicalId,
                text(nodes.get(0).get("file")));
        if (byRoute != null) {
            return byRoute;
        }
        String sourceKind = firstEvidenceSourceKind(finding);
        if (sourceKind != null) {
            Map<String, Object> entry = new LinkedHashMap<String, Object>();
            entry.put("type", entryTypeFromSourceKind(sourceKind));
            entry.put("ref", sourceKind);
            entry.put("logicalId", firstLogicalId);
            return entry;
        }
        Map<String, Object> entry = new LinkedHashMap<String, Object>();
        entry.put("type", "UNKNOWN");
        return entry;
    }

    /** routes→handler 关联（P0 只做精确匹配：Node handlerLogicalId / C# action+file）。 */
    private static Map<String, Object> entryFromRoutes(List<Map<String, Object>> routes,
                                                       String firstLogicalId,
                                                       String nodeFile) {
        if (routes == null || routes.isEmpty() || firstLogicalId == null) {
            return null;
        }
        String actionSuffix = logicalIdSuffix(firstLogicalId);
        for (Map<String, Object> route : routes) {
            if (route == null) {
                continue;
            }
            String handlerLogicalId = text(route.get("handlerLogicalId"));
            if (firstLogicalId.equals(handlerLogicalId)) {
                return routeEntry(text(route.get("method")), text(route.get("path")));
            }
            String action = text(route.get("action"));
            if (action != null && actionSuffix != null
                    && (action.equals(actionSuffix) || action.endsWith("." + actionSuffix))
                    && sameFile(text(route.get("file")), nodeFile)) {
                return routeEntry(text(route.get("httpMethod")), text(route.get("uri")));
            }
        }
        return null;
    }

    /** P0 精确匹配的文件约束：任一侧缺失放行（无法核验），两侧齐全则归一后必须相等。 */
    private static boolean sameFile(String routeFile, String nodeFile) {
        if (routeFile == null || nodeFile == null) {
            return true;
        }
        String normalizedRoute = routeFile.replace('\\', '/');
        String normalizedNode = nodeFile.replace('\\', '/');
        return normalizedRoute.equals(normalizedNode);
    }

    private static final Set<String> HTTP_VERBS = new HashSet<String>(java.util.Arrays.asList(
            "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT", "ANY"));

    /**
     * 路由行 → 入口。HTTP 动词记 HTTP_ROUTE；非 HTTP 动词的路由行（Python worker：GRAPHQL / WEBSOCKET / GRPC /
     * TASK）保留各自的类型——此前一律记成 HTTP_ROUTE，入口族信息在这里就丢了。
     */
    private static Map<String, Object> routeEntry(String method, String path) {
        Map<String, Object> entry = new LinkedHashMap<String, Object>();
        String verb = method == null ? null : method.trim().toUpperCase(Locale.ROOT);
        String type = "HTTP_ROUTE";
        if (verb != null && !HTTP_VERBS.contains(verb)
                && com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType.fromWire(verb)
                        != com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType.UNKNOWN) {
            type = verb;
        }
        entry.put("type", type);
        String ref = null;
        if (method != null && path != null) {
            ref = verb + " " + path;
        } else if (path != null) {
            ref = path;
        } else if (method != null) {
            ref = verb;
        }
        entry.put("ref", ref);
        return entry;
    }

    /** sourceKind → EntryPointType（宽松映射，未知保持 UNKNOWN 留 ref）。 */
    private static String entryTypeFromSourceKind(String sourceKind) {
        String lowered = sourceKind.trim().toLowerCase(Locale.ROOT);
        if (lowered.contains("web") || lowered.contains("http") || lowered.contains("upload")
                || lowered.contains("graphql")) {
            return "HTTP_ROUTE";
        }
        if (lowered.contains("mq") || lowered.contains("kafka") || lowered.contains("rabbit")
                || lowered.contains("celery")) {
            return "MQ_LISTENER";
        }
        if (lowered.contains("sched") || lowered.contains("cron")) {
            return "CRON";
        }
        if (lowered.contains("rpc") || lowered.contains("dubbo") || lowered.contains("feign")) {
            return "RPC";
        }
        if (lowered.contains("cli") || lowered.contains("main")) {
            return "CLI";
        }
        return "UNKNOWN";
    }

    private static String firstEvidenceSourceKind(UnifiedFinding finding) {
        if (finding == null || finding.getEvidence() == null) {
            return null;
        }
        for (EvidenceStep step : finding.getEvidence()) {
            if (step == null || step.getAttributes() == null) {
                continue;
            }
            Object sourceKind = step.getAttributes().get("sourceKind");
            if (sourceKind != null && String.valueOf(sourceKind).trim().length() > 0) {
                return String.valueOf(sourceKind);
            }
        }
        return null;
    }

    private static List<Map<String, Object>> resolveEdges(ChainDraft draft,
                                                          List<Map<String, Object>> nodes,
                                                          Map<String, List<Map<String, Object>>> callSites) {
        if (draft.edges != null && !draft.edges.isEmpty()) {
            return draft.edges;
        }
        List<Map<String, Object>> edges = new ArrayList<Map<String, Object>>(Math.max(0, nodes.size() - 1));
        for (int i = 1; i < nodes.size(); i++) {
            String from = text(nodes.get(i - 1).get("logicalId"));
            String to = text(nodes.get(i).get("logicalId"));
            Map<String, Object> edge = new LinkedHashMap<String, Object>();
            edge.put("from", from);
            edge.put("to", to);
            edge.put("kind", "STATIC_CALL");
            Integer callSiteLine = callSiteLine(callSites, from, to);
            if (callSiteLine != null) {
                edge.put("callSiteLine", callSiteLine);
            }
            edges.add(edge);
        }
        return edges;
    }

    private static Integer callSiteLine(Map<String, List<Map<String, Object>>> callSites,
                                        String from, String to) {
        List<Map<String, Object>> sites = callSites.get(from + "\u0000" + to);
        if (sites == null || sites.isEmpty()) {
            return null;
        }
        Integer best = null;
        for (Map<String, Object> site : sites) {
            Integer line = firstInt(site, "line", "callSiteLine");
            if (line != null && (best == null || line.intValue() < best.intValue())) {
                best = line;
            }
        }
        return best;
    }

    /**
     * 身份质量声明（方案 §4.3/D2）：paramTypes 在场 → FILE_METHOD_PARAMS；
     * C# 且有 file → FILE_METHOD；Go/Node P0 一律 logicalId 直通（LOGICAL_ID，
     * file/line 只作证据属性——贸然切 file#method 会与存量 ∪ 图节点脱节）。
     */
    private static Map<String, Object> keyQuality(String language, List<Map<String, Object>> chains) {
        Map<String, Object> quality = new LinkedHashMap<String, Object>();
        boolean sawFile = false;
        boolean sawParams = false;
        for (Map<String, Object> chain : chains) {
            Object nodesObj = chain.get("nodes");
            if (!(nodesObj instanceof List)) {
                continue;
            }
            for (Object node : (List<?>) nodesObj) {
                if (!(node instanceof Map)) {
                    continue;
                }
                Map<?, ?> nodeMap = (Map<?, ?>) node;
                if (nodeMap.get("paramTypes") != null) {
                    sawParams = true;
                }
                if (nodeMap.get("file") != null && String.valueOf(nodeMap.get("file")).trim().length() > 0) {
                    sawFile = true;
                }
            }
        }
        if (sawParams) {
            quality.put("level", "FILE_METHOD_PARAMS");
        } else if (sawFile && "csharp".equals(language)) {
            quality.put("level", "FILE_METHOD");
        } else {
            quality.put("level", "LOGICAL_ID");
            quality.put("reason", "javascript".equals(language)
                    ? "JS_NO_PARAM_TYPES" : "SNAPSHOT_NODE_WITHOUT_FILE_META");
        }
        return quality;
    }

    // ------------------------------------------------------------------
    // 兼容投影（属性值全字符串）
    // ------------------------------------------------------------------

    /**
     * 把链投影为 relationship + 键节点（如 w0/w1…），写入 target。
     * 硬约束：properties 值一律 String（line 转字符串）——AI 侧按 Map&lt;String,String&gt; 强转。
     */
    private static void projectChain(Map<String, Object> target,
                                     Map<String, Object> chain,
                                     String keyPrefix) {
        Object nodesObj = chain.get("nodes");
        if (!(nodesObj instanceof List)) {
            return;
        }
        StringBuilder relationship = new StringBuilder();
        int index = 0;
        Map<String, Map<String, Object>> nodeEnvelopes = new LinkedHashMap<String, Map<String, Object>>();
        Map<String, Object> entry = chain.get("entry") instanceof Map
                ? asStringMap((Map<?, ?>) chain.get("entry")) : null;
        for (Object node : (List<?>) nodesObj) {
            if (!(node instanceof Map)) {
                continue;
            }
            String key = keyPrefix + index++;
            if (relationship.length() > 0) {
                relationship.append("->");
            }
            relationship.append(key);
            Map<String, Object> properties = new LinkedHashMap<String, Object>();
            Map<?, ?> nodeMap = (Map<?, ?>) node;
            putString(properties, "logicalId", nodeMap.get("logicalId"));
            if (nodeMap.get("logicalId") != null) {
                properties.put("id", String.valueOf(nodeMap.get("logicalId")));
            }
            putString(properties, "name", nodeMap.get("name"));
            putString(properties, "className", nodeMap.get("className"));
            putString(properties, "file", nodeMap.get("file"));
            putString(properties, "language", nodeMap.get("language"));
            if (nodeMap.get("line") != null) {
                properties.put("line", String.valueOf(nodeMap.get("line")));
            }
            putString(properties, "signature", nodeMap.get("signature"));
            if (index == 1 && entry != null) {
                putString(properties, "entryType", entry.get("type"));
                putString(properties, "routeUri", entry.get("ref"));
            }
            Map<String, Object> nodeEnvelope = new LinkedHashMap<String, Object>();
            nodeEnvelope.put("properties", properties);
            nodeEnvelopes.put(key, nodeEnvelope);
        }
        if (relationship.length() == 0) {
            return;
        }
        target.put("relationship", relationship.toString());
        for (Map.Entry<String, Map<String, Object>> nodeEntry : nodeEnvelopes.entrySet()) {
            target.put(nodeEntry.getKey(), nodeEntry.getValue());
        }
    }

    private static Map<String, Object> asStringMap(Map<?, ?> source) {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        for (Map.Entry<?, ?> entry : source.entrySet()) {
            out.put(String.valueOf(entry.getKey()), entry.getValue());
        }
        return out;
    }

    private static void putString(Map<String, Object> target, String key, Object value) {
        if (value != null && String.valueOf(value).trim().length() > 0) {
            target.put(key, String.valueOf(value));
        }
    }

    private static Map<String, Object> selectWinner(List<Map<String, Object>> chains) {
        Map<String, Object> winner = chains.get(0);
        int bestLen = chainLength(winner);
        for (int i = 1; i < chains.size(); i++) {
            Map<String, Object> candidate = chains.get(i);
            int len = chainLength(candidate);
            if (len > bestLen) {
                winner = candidate;
                bestLen = len;
            }
        }
        return winner;
    }

    private static int chainLength(Map<String, Object> chain) {
        Object nodesObj = chain.get("nodes");
        return nodesObj instanceof List ? ((List<?>) nodesObj).size() : 0;
    }

    // ------------------------------------------------------------------
    // per-finding 子图（P3 瘦身口径，与 PHP findingSubgraph 对齐）
    // ------------------------------------------------------------------

    private static Map<String, Object> findingSubgraph(Map<String, Object> workerGraph,
                                                       UnifiedFinding finding,
                                                       List<Map<String, Object>> chains) {
        Map<String, Object> subgraph = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> empty = Collections.emptyList();
        List<Map<String, Object>> nodes = graphRows(workerGraph == null ? null : workerGraph.get("nodes"));
        List<Map<String, Object>> edges = graphRows(workerGraph == null ? null : workerGraph.get("edges"));
        Set<String> seeds = new java.util.LinkedHashSet<String>();
        for (Map<String, Object> chain : chains) {
            Object nodesObj = chain.get("nodes");
            if (nodesObj instanceof List) {
                for (Object node : (List<?>) nodesObj) {
                    if (node instanceof Map) {
                        addText(seeds, ((Map<?, ?>) node).get("logicalId"));
                    }
                }
            }
        }
        if (finding != null && finding.getEvidence() != null) {
            for (EvidenceStep step : finding.getEvidence()) {
                if (step != null) {
                    addText(seeds, step.getLogicalId());
                }
            }
        }
        Set<String> keep = new HashSet<String>(seeds);
        List<Map<String, Object>> keptEdges = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> edge : edges) {
            if (keptEdges.size() >= SUBGRAPH_EDGE_CAP) {
                break;
            }
            String caller = firstText(edge, "callerLogicalId", "callerId", "from");
            String callee = firstText(edge, "calleeLogicalId", "calleeId", "to");
            if (caller != null && callee != null && keep.contains(caller) && keep.contains(callee)) {
                keptEdges.add(edge);
            }
        }
        for (Map<String, Object> edge : keptEdges) {
            addText(keep, firstText(edge, "callerLogicalId", "callerId", "from"));
            addText(keep, firstText(edge, "calleeLogicalId", "calleeId", "to"));
        }
        List<Map<String, Object>> keptNodes = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> node : nodes) {
            String logicalId = text(node.get("logicalId"));
            if (logicalId != null && keep.contains(logicalId)) {
                keptNodes.add(node);
            }
        }
        subgraph.put("nodes", keptNodes.isEmpty() ? empty : keptNodes);
        subgraph.put("edges", keptEdges.isEmpty() ? empty : keptEdges);
        Map<String, Object> stats = new LinkedHashMap<String, Object>();
        stats.put("totalNodes", Integer.valueOf(nodes.size()));
        stats.put("totalEdges", Integer.valueOf(edges.size()));
        stats.put("subgraphNodes", Integer.valueOf(keptNodes.size()));
        stats.put("subgraphEdges", Integer.valueOf(keptEdges.size()));
        subgraph.put("workerGraphStats", stats);
        return subgraph;
    }

    // ------------------------------------------------------------------
    // sink / chainKey / 小工具
    // ------------------------------------------------------------------

    private static Map<String, Object> sinkRef(UnifiedFinding finding,
                                               Map<String, EvidenceStep> evidenceByLogicalId,
                                               Map<String, Map<String, Object>> graphNodes) {
        Map<String, Object> sink = new LinkedHashMap<String, Object>();
        String logicalId = null;
        if (finding != null && finding.getEvidence() != null) {
            for (EvidenceStep step : finding.getEvidence()) {
                if (step != null && step.getLogicalId() != null && step.getLogicalId().trim().length() > 0) {
                    logicalId = step.getLogicalId().trim(); // 最后一个携带 logicalId 的步（sink 在尾）
                }
            }
        }
        if (logicalId != null) {
            sink.put("logicalId", logicalId);
            EvidenceStep step = evidenceByLogicalId.get(logicalId);
            Map<String, Object> graphNode = graphNodes.get(logicalId);
            if (finding != null) {
                if (finding.getFile() != null) {
                    sink.put("file", finding.getFile());
                }
                if (finding.getLine() != null) {
                    sink.put("line", finding.getLine());
                }
            }
            if (step != null) {
                if (!sink.containsKey("file") && step.getFile() != null) {
                    sink.put("file", step.getFile());
                }
                if (!sink.containsKey("line") && step.getLine() != null) {
                    sink.put("line", step.getLine());
                }
                if (step.getMethodName() != null) {
                    sink.put("name", step.getMethodName());
                }
            }
            if (graphNode != null && !sink.containsKey("name")) {
                putString(sink, "name", graphNode.get("name"));
            }
        } else {
            // 无 logicalId 锚点：用 finding 自身位置合成（仅定位用，不进 audit_chain 身份）
            if (finding != null) {
                if (finding.getFile() != null || finding.getMethodName() != null) {
                    sink.put("logicalId", "unknown-sink:"
                            + (finding.getFile() == null ? "" : finding.getFile())
                            + "#" + (finding.getMethodName() == null ? "unknown" : finding.getMethodName()));
                }
                if (finding.getFile() != null) {
                    sink.put("file", finding.getFile());
                }
                if (finding.getLine() != null) {
                    sink.put("line", finding.getLine());
                }
                if (finding.getMethodName() != null) {
                    sink.put("name", finding.getMethodName());
                }
            }
        }
        return sink;
    }

    private static Map<String, Object> sinkOfChain(Map<String, Object> sinkRef, List<Map<String, Object>> nodes) {
        Map<String, Object> last = nodes.get(nodes.size() - 1);
        Map<String, Object> sink = new LinkedHashMap<String, Object>();
        sink.put("logicalId", text(last.get("logicalId")));
        putString(sink, "file", last.get("file"));
        if (last.get("line") != null) {
            sink.put("line", toInt(last.get("line")));
        }
        putString(sink, "name", last.get("name"));
        if (sink.get("file") == null) {
            putString(sink, "file", sinkRef.get("file"));
        }
        if (sink.get("line") == null && sinkRef.get("line") != null) {
            sink.put("line", toInt(sinkRef.get("line")));
        }
        return sink;
    }

    /** chainKey = sha256(sinkId ‖ 逐节点键)；证据侧稳定键，不与 S1 chainId 混用（方案 §4.3）。 */
    private static String chainKey(Map<String, Object> sinkRef, List<Map<String, Object>> nodes) {
        StringBuilder sb = new StringBuilder();
        sb.append(text(sinkRef.get("logicalId")));
        for (Map<String, Object> node : nodes) {
            sb.append('\n').append(text(node.get("logicalId")));
        }
        return sha256Hex(sb.toString());
    }

    private static Map<String, Object> boundedNote(CoverageBound boundKind, int boundValue, String reason) {
        Map<String, Object> coverage = new LinkedHashMap<String, Object>();
        coverage.put("status", "BOUNDED");
        coverage.put("boundKind", boundKind.name());
        coverage.put("boundValue", Integer.valueOf(boundValue));
        coverage.put("reason", reason);
        return coverage;
    }

    private enum CoverageBound {
        DEPTH, CHAINS, BRANCH, TIME
    }

    private static boolean isBounded(Map<String, Object> coverage) {
        return coverage != null && "BOUNDED".equals(coverage.get("status"));
    }

    private static boolean hasEvidenceLogicalId(UnifiedFinding finding) {
        if (finding == null || finding.getEvidence() == null) {
            return false;
        }
        for (EvidenceStep step : finding.getEvidence()) {
            if (step != null && step.getLogicalId() != null && step.getLogicalId().trim().length() > 0) {
                return true;
            }
        }
        return false;
    }

    private static List<String> mergeSanitizers(List<String> chainSanitizers, List<String> findingSanitizers) {
        if (chainSanitizers == null || chainSanitizers.isEmpty()) {
            return findingSanitizers == null ? Collections.<String>emptyList() : findingSanitizers;
        }
        if (findingSanitizers == null || findingSanitizers.isEmpty()) {
            return chainSanitizers;
        }
        Set<String> merged = new java.util.LinkedHashSet<String>(chainSanitizers);
        merged.addAll(findingSanitizers);
        return new ArrayList<String>(merged);
    }

    private static Map<String, Map<String, Object>> indexGraphNodes(Map<String, Object> workerGraph) {
        Map<String, Map<String, Object>> index = new LinkedHashMap<String, Map<String, Object>>();
        for (Map<String, Object> node : graphRows(workerGraph == null ? null : workerGraph.get("nodes"))) {
            String logicalId = text(node.get("logicalId"));
            if (logicalId != null) {
                index.putIfAbsent(logicalId, node);
            }
        }
        return index;
    }

    private static Map<String, EvidenceStep> indexEvidence(UnifiedFinding finding) {
        Map<String, EvidenceStep> index = new LinkedHashMap<String, EvidenceStep>();
        if (finding == null || finding.getEvidence() == null) {
            return index;
        }
        for (EvidenceStep step : finding.getEvidence()) {
            if (step != null && step.getLogicalId() != null && step.getLogicalId().trim().length() > 0) {
                index.putIfAbsent(step.getLogicalId().trim(), step);
            }
        }
        return index;
    }

    private static Map<String, List<Map<String, Object>>> indexCallSites(Map<String, Object> workerGraph) {
        Map<String, List<Map<String, Object>>> index = new HashMap<String, List<Map<String, Object>>>();
        for (Map<String, Object> edge : graphRows(workerGraph == null ? null : workerGraph.get("edges"))) {
            String caller = firstText(edge, "callerLogicalId", "callerId", "from");
            String callee = firstText(edge, "calleeLogicalId", "calleeId", "to");
            if (caller == null || callee == null) {
                continue;
            }
            String key = caller + "\u0000" + callee;
            List<Map<String, Object>> sites = index.get(key);
            if (sites == null) {
                sites = new ArrayList<Map<String, Object>>(1);
                index.put(key, sites);
            }
            sites.add(edge);
        }
        return index;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> graphRows(Object raw) {
        if (!(raw instanceof List)) {
            return Collections.emptyList();
        }
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        for (Object item : (List<Object>) raw) {
            if (item instanceof Map) {
                Map<String, Object> copy = new LinkedHashMap<String, Object>();
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) item).entrySet()) {
                    copy.put(String.valueOf(entry.getKey()), entry.getValue());
                }
                rows.add(copy);
            }
        }
        return rows;
    }

    private static List<String> stringList(Object raw) {
        if (!(raw instanceof List)) {
            return null;
        }
        List<String> values = new ArrayList<String>();
        for (Object item : (List<?>) raw) {
            if (item != null && String.valueOf(item).trim().length() > 0) {
                values.add(String.valueOf(item));
            }
        }
        return values;
    }

    private static String logicalIdSuffix(String logicalId) {
        int hash = logicalId.lastIndexOf('#');
        return hash >= 0 && hash + 1 < logicalId.length() ? logicalId.substring(hash + 1) : logicalId;
    }

    private static void mergeIfAbsent(Map<String, Object> target, String key, Object value) {
        if (value != null && String.valueOf(value).trim().length() > 0 && !target.containsKey(key)) {
            target.put(key, value);
        }
    }

    private static void mergeIntIfAbsent(Map<String, Object> target, String key, Object value) {
        Integer intValue = toInt(value);
        if (intValue != null && !target.containsKey(key)) {
            target.put(key, intValue);
        }
    }

    private static Integer toInt(Object value) {
        if (value instanceof Number) {
            return Integer.valueOf(((Number) value).intValue());
        }
        if (value == null || String.valueOf(value).trim().isEmpty()) {
            return null;
        }
        try {
            return Integer.valueOf(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String firstText(Map<String, Object> source, String... keys) {
        for (String key : keys) {
            Object value = source.get(key);
            if (value != null && String.valueOf(value).trim().length() > 0) {
                return String.valueOf(value).trim();
            }
        }
        return null;
    }

    private static Integer firstInt(Map<String, Object> source, String... keys) {
        for (String key : keys) {
            Integer value = toInt(source.get(key));
            if (value != null && value.intValue() > 0) {
                return value;
            }
        }
        return null;
    }

    private static void addText(Set<String> target, Object value) {
        if (value != null && String.valueOf(value).trim().length() > 0) {
            target.add(String.valueOf(value).trim());
        }
    }

    private static String text(Object value) {
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (byte b : hash) {
                sb.append(Integer.toHexString((b & 0xFF) | 0x100).substring(1));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
