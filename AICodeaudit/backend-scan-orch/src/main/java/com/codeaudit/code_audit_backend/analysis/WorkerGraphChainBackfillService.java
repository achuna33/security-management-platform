package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.MapperCallerGraphQueryResult;
import com.codeaudit.code_audit_backend.audit.SastCallChainQueryService;
import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.identity.ChainIdentity;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.analysis.python.PythonCallGraphPersistenceService;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * L3 链管道修复：worker findings 的单帧链（零边占位）图枚举回填。
 * <p>
 * 背景（2026-11 调用链横评）：PHP_SAST / PYTHON_SAST worker 已把调用图完整落 Neo4j
 * （图节点 {@code :Method.logicalId} 与 worker logicalId 同键），但链产出停留在 worker
 * 自带的单帧占位（audit_chain 18 行 0 边形态）——图和锚都在，只缺"反向枚举"这一环。
 * <p>
 * 行为：finding 的物化链全为单帧（或零链）时，用 sink 的 logicalId 走既有的
 * {@link SastCallChainQueryService#queryMapperCallerGraphByMethodIds}（语言无关：
 * exact 锚定 {@code sink.id = $sel OR sink.logicalId = $sel} + projectId 隔离）
 * 反向枚举入口→sink 路径，组装为 SAST_SEEDED 链。
 * <p>
 * 幂等：回填链与原单帧链 terminalKey 相同 → chainId 相同 → storeChains
 * "证据更全者胜"自然升级为多边链，重放不重复。
 * 失败只告警，绝不阻塞 finding 主流程。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class WorkerGraphChainBackfillService {

    /** route 合成节点前缀（Python 图入图；PHP 等后续引擎接入时复用同一识别口径）。 */
    private static final String ROUTE_SYNTHETIC_PREFIX = PythonCallGraphPersistenceService.ROUTE_SYNTHETIC_PREFIX;

    private final SastCallChainQueryService sastCallChainQueryService;
    private final MethodRepository methodRepository;
    private final ObjectMapper objectMapper;

    /** 总开关（kill switch）。 */
    @Value("${analysis.worker-graph-chain-backfill.enabled:true}")
    private boolean enabled;

    /** 生效引擎集合（逗号分隔）。Node 等 worker 图就绪后可扩（CPP_SAST 已随 M0 落图）。 */
    @Value("${analysis.worker-graph-chain-backfill.engines:PHP_SAST,PYTHON_SAST,CPP_SAST}")
    private String enginesConfig;

    @Value("${analysis.worker-graph-chain-backfill.chain-limit:50}")
    private int chainLimit;

    /** 反向枚举深度上界，与 SAST 主通道 callChainMaxDepth 同口径（默认 8）。 */
    @Value("${analysis.worker-graph-chain-backfill.max-depth:8}")
    private int maxDepth;

    @Value("${analysis.worker-graph-chain-backfill.timeout-seconds:10}")
    private int timeoutSeconds;

    public List<AuditChain> backfillIfFrameOnly(UnifiedFinding finding,
                                                String callGraphJson,
                                                List<AuditChain> materialized) {
        if (!enabled || finding == null || finding.getProjectId() == null) {
            log.debug("[WorkerGraphChainBackfill] skip：开关关闭或缺少 projectId");
            return Collections.emptyList();
        }
        // 引擎判定优先取信封 JSON 的 engine 字段（replay/存量 finding.engine 常为空，
        // 信封由引擎组装时写入，是引擎归属的权威来源）
        String engine = resolveEngine(finding, callGraphJson);
        if (!engines().contains(engine)) {
            log.debug("[WorkerGraphChainBackfill] skip：engine={} 不在白名单 {}", engine, engines());
            return Collections.emptyList();
        }
        if (!isFrameOnly(materialized)) {
            return Collections.emptyList();
        }
        try {
            String sinkLogicalId = resolveSinkLogicalId(finding, callGraphJson);
            if (!StringUtils.hasText(sinkLogicalId)) {
                log.debug("[WorkerGraphChainBackfill] skip：sink logicalId 为空 file={} method={}",
                        finding.getFile(), finding.getMethodName());
                return Collections.emptyList();
            }
            MapperCallerGraphQueryResult graph = sastCallChainQueryService.queryMapperCallerGraphByMethodIds(
                    finding.getProjectId(),
                    Collections.singletonList(sinkLogicalId),
                    Integer.valueOf(Math.max(1, chainLimit)),
                    Integer.valueOf(Math.max(1, maxDepth)),
                    Integer.valueOf(Math.max(3, timeoutSeconds)));
            if (graph == null || !graph.hasChains()) {
                // sink 在 CALLS 图上无上游（如 URL/装饰器分发入口的 handler）——诚实空，
                // 不造链；入口语义边（route→handler）缺失属 L1 层后续目标
                log.debug("[WorkerGraphChainBackfill] skip：sink 无图上游 sink={}", sinkLogicalId);
                return Collections.emptyList();
            }
            EntryPoint entry = inheritEntry(materialized);
            List<AuditChain> backfilled = new ArrayList<AuditChain>();
            for (Map<String, Object> row : graph.getChains()) {
                AuditChain chain = toChain(row, finding, entry, graph.isTruncated());
                if (chain != null) {
                    backfilled.add(chain);
                }
            }
            if (!backfilled.isEmpty()) {
                log.info("[WorkerGraphChainBackfill] 单帧链图枚举回填 engine={} rule={} sink={} "
                                + "paths={} chains={}",
                        engine, finding.getRuleCode(), sinkLogicalId,
                        graph.getChains().size(), backfilled.size());
            }
            return backfilled;
        } catch (Exception e) {
            log.warn("[WorkerGraphChainBackfill] 回填失败（不阻塞 finding 主流程）engine={} rule={} "
                    + "sink={}: {}", engine, finding.getRuleCode(),
                    finding.getMethodName(), e.getMessage());
            return Collections.emptyList();
        }
    }

    private static boolean isFrameOnly(List<AuditChain> materialized) {
        if (materialized == null || materialized.isEmpty()) {
            return true;
        }
        for (AuditChain chain : materialized) {
            if (chain != null && chain.getEdges() != null && !chain.getEdges().isEmpty()) {
                return false;
            }
        }
        return true;
    }

    /** 沿用 worker 链自带的入口语义（如 HTTP_ROUTE + 路由 ref）；缺省 INTERNAL。 */
    private static EntryPoint inheritEntry(List<AuditChain> materialized) {
        if (materialized != null) {
            for (AuditChain chain : materialized) {
                if (chain != null && chain.getEntry() != null && chain.getEntry().getType() != null) {
                    return chain.getEntry();
                }
            }
        }
        return EntryPoint.builder().type(EntryPointType.INTERNAL).ref("graph-backfill").build();
    }

    private Set<String> engines() {
        Set<String> engines = new LinkedHashSet<String>();
        if (StringUtils.hasText(enginesConfig)) {
            for (String token : enginesConfig.split(",")) {
                if (StringUtils.hasText(token)) {
                    engines.add(token.trim().toUpperCase(Locale.ROOT));
                }
            }
        }
        return engines;
    }

    private static String engineCode(UnifiedFinding finding) {
        String engine = finding.getEngine();
        return StringUtils.hasText(engine) ? engine.trim().toUpperCase(Locale.ROOT) : "";
    }

    /** 引擎归属：信封 JSON 的 engine 字段（权威）> finding.engine（replay/存量常为空）。 */
    private String resolveEngine(UnifiedFinding finding, String callGraphJson) {
        if (StringUtils.hasText(callGraphJson)) {
            try {
                String fromEnvelope = text(objectMapper.readTree(callGraphJson).path("engine"));
                if (StringUtils.hasText(fromEnvelope)) {
                    return fromEnvelope.trim().toUpperCase(Locale.ROOT);
                }
            } catch (Exception e) {
                log.debug("[WorkerGraphChainBackfill] 信封 engine 解析失败：{}", e.getMessage());
            }
        }
        return engineCode(finding);
    }

    /**
     * sink logicalId 解析优先级：
     * 1. v2 信封顶层 sink.logicalId（worker-call-graph/v2 引擎组装时写入，最权威）；
     * 2. v2 信封 chains[0].nodes 尾节点；
     * 3. php-call-graph/v1 的 php0 单节点 properties.logicalId；
     * 4. 兜底按 file+name 查图（图节点与 finding 同源 zip 布局，全等或尾段命中）。
     */
    private String resolveSinkLogicalId(UnifiedFinding finding, String callGraphJson) {
        if (StringUtils.hasText(callGraphJson)) {
            try {
                JsonNode root = objectMapper.readTree(callGraphJson);
                String topSink = text(root.path("sink").path("logicalId"));
                if (StringUtils.hasText(topSink)) {
                    return topSink;
                }
                JsonNode chains = root.path("chains");
                if (chains.isArray() && chains.size() > 0) {
                    JsonNode nodes = chains.get(0).path("nodes");
                    if (nodes.isArray() && nodes.size() > 0) {
                        String logicalId = text(nodes.get(nodes.size() - 1).path("logicalId"));
                        if (StringUtils.hasText(logicalId)) {
                            return logicalId;
                        }
                    }
                }
                String php0 = nodeLogicalId(root.path("php0"));
                if (StringUtils.hasText(php0)) {
                    return php0;
                }
            } catch (Exception e) {
                log.debug("[WorkerGraphChainBackfill] callGraphJson 解析失败：{}", e.getMessage());
            }
        }
        return lookupSinkLogicalIdByFileAndName(finding);
    }

    private String lookupSinkLogicalIdByFileAndName(UnifiedFinding finding) {
        String file = finding.getFile();
        String name = finding.getMethodName();
        if (!StringUtils.hasText(file) || !StringUtils.hasText(name)) {
            return null;
        }
        List<Method> methods = methodRepository.findByProjectIdAndFileAndName(
                finding.getProjectId(), file.trim(), name.trim());
        if (methods.isEmpty()) {
            String fileTail = tailSegments(file.trim(), 4);
            if (StringUtils.hasText(fileTail)) {
                methods = methodRepository.findByProjectIdAndFileTailAndName(
                        finding.getProjectId(), fileTail, name.trim());
            }
        }
        if (methods.isEmpty()) {
            return null;
        }
        Method sink = methods.get(0);
        if (StringUtils.hasText(sink.getLogicalId())) {
            return sink.getLogicalId();
        }
        return sink.getId();
    }

    /** 路径尾段（最后 n 个 '/' 分段），用于图/finding 前缀不对齐时的 ENDS WITH 匹配。 */
    private static String tailSegments(String path, int segments) {
        String[] parts = path.replace('\\', '/').split("/");
        if (parts.length <= segments) {
            return path;
        }
        return "/" + String.join("/", Arrays.copyOfRange(parts, parts.length - segments, parts.length));
    }

    private static String nodeLogicalId(JsonNode node) {
        if (node == null || !node.isObject()) {
            return null;
        }
        String direct = text(node.path("logicalId"));
        if (StringUtils.hasText(direct)) {
            return direct;
        }
        return text(node.path("properties").path("logicalId"));
    }

    private static String text(JsonNode node) {
        return node != null && node.isTextual() ? node.asText().trim() : null;
    }

    /**
     * 反向枚举行（{@code relationship="a->b->c"} + 字母表变量节点）→ AuditChain。
     * 节点身份用图 logicalId（MethodRef 契约：method 放引擎 logicalId、identityKey 同值）；
     * 相邻节点补边（kind=UNKNOWN——图 CALLS 边无语义标注，只组装不发明）。
     */
    private AuditChain toChain(Map<String, Object> row, UnifiedFinding finding,
                               EntryPoint entry, boolean truncated) {
        Object relationshipObj = row == null ? null : row.get("relationship");
        if (!(relationshipObj instanceof String) || !((String) relationshipObj).contains("->")) {
            return null;
        }
        String[] vars = ((String) relationshipObj).split("->");
        List<MethodRef> rawNodes = new ArrayList<MethodRef>(vars.length);
        for (String var : vars) {
            Object nodeObj = row.get(var.trim());
            if (!(nodeObj instanceof Map)) {
                return null;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> node = (Map<String, Object>) nodeObj;
            @SuppressWarnings("unchecked")
            Map<String, Object> props = node.get("properties") instanceof Map
                    ? (Map<String, Object>) node.get("properties")
                    : Collections.<String, Object>emptyMap();
            String logicalId = str(props.get("logicalId"));
            if (!StringUtils.hasText(logicalId)) {
                logicalId = str(node.get("id"));
            }
            if (!StringUtils.hasText(logicalId)) {
                return null;
            }
            rawNodes.add(MethodRef.builder()
                    .file(str(props.get("file")))
                    .method(logicalId)
                    .identityKey(logicalId)
                    .line(intValue(props.get("line")))
                    .build());
        }
        List<MethodRef> nodes = ChainNormalizer.normalizeNodes(rawNodes);
        if (nodes.size() < 2) {
            return null; // 图枚举回填的意义在多跳；单帧已由 worker 链覆盖
        }
        List<AuditChainEdge> edges = new ArrayList<AuditChainEdge>(nodes.size() - 1);
        for (int i = 1; i < nodes.size(); i++) {
            edges.add(AuditChainEdge.builder()
                    .from(nodes.get(i - 1))
                    .to(nodes.get(i))
                    .kind(ChainEdgeKind.UNKNOWN)
                    .origin(EdgeOrigin.SAST_SEEDED)
                    .build());
        }
        MethodRef terminal = nodes.get(nodes.size() - 1);
        // L1-route：链首是 route 合成节点（python-route: 前缀，PythonCallGraphPersistenceService
        // 入图）时，入口语义即真实 HTTP_ROUTE；首跳边标注 ROUTE_BINDING（设计内的边类型）
        String rootKey = nodes.get(0).getIdentityKey() != null
                ? nodes.get(0).getIdentityKey() : nodes.get(0).getMethod();
        if (rootKey != null && rootKey.startsWith(ROUTE_SYNTHETIC_PREFIX)) {
            if (!edges.isEmpty()) {
                edges.get(0).setKind(ChainEdgeKind.ROUTE_BINDING);
            }
            entry = EntryPoint.builder()
                    .type(EntryPointType.HTTP_ROUTE)
                    .ref(rootKey.substring(ROUTE_SYNTHETIC_PREFIX.length()))
                    .build();
        }
        CoverageNote coverage = truncated
                ? CoverageNote.builder().status(CoverageNote.Status.BOUNDED)
                        .boundKind(CoverageNote.BoundKind.CHAINS)
                        .boundValue(Integer.valueOf(Math.max(1, chainLimit)))
                        .reason("graph backfill path limit reached")
                        .build()
                : CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build();
        AuditChain chain = AuditChain.builder()
                .sink(terminal)
                .ruleKey(finding.getRuleCode())
                .ruleVersion(finding.getRuleVersion())
                .edges(edges)
                .entry(entry)
                .eqClassKey(ChainNormalizer.equivalenceClassKey(entry, null, terminal))
                .coverage(coverage)
                .source(ChainSource.SAST)
                .backEdges(new ArrayList<>())
                .build();
        return ChainIdentity.normalize(chain);
    }

    private static String str(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static Integer intValue(Object value) {
        if (value == null) {
            return null;
        }
        try {
            return Integer.valueOf(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
