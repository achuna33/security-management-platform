package com.codeaudit.code_audit_backend.analysis.chain.adapter;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.identity.ChainIdentity;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.BackEdgeRecord;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.EvidenceRef;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * worker-call-graph/v2 信封 → AuditChain 适配器（多语言链证据方案 PR-2）。
 * <p>
 * 与 {@link PhpMapperChainAdapter}（PHP 专属形态）相对，本适配器消费语言中立的 v2 信封
 * （chains[] 权威，nodes/edges/entry/coverage 结构化）。判别只认 {@code schemaVersion}
 * 前缀 {@code worker-call-graph/}——替代旧 {@code mapperCallerGraph} 子串嗅探。
 * <ul>
 *   <li>单节点链（零边、同帧污点）合法：sink 即唯一节点，不伪造边（G3 修复）；</li>
 *   <li>身份策略按方案 §4.3：MethodRef 携带 file+paramTypes 时走 {@code file#method(params)}，
 *       JS/Go 快照无 file 时 logicalId 直通；行号只进证据；</li>
 *   <li>坏节点/坏链跳过不抛（adapterSkipCounter 计数可观测）；</li>
 *   <li>verdict 属 S2 判定层，此处不搬运；sanitizers 进等价类键。</li>
 * </ul>
 */
@Slf4j
public final class WorkerChainAdapter {

    public static final String SCHEMA_PREFIX = "worker-call-graph/";
    public static final String LEGACY_GO_SCHEMA = "go-call-graph/v1";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** 坏链跳过计数（可观测指标；方案 §5.2 副产物）。 */
    private static final AtomicLong SKIP_COUNTER = new AtomicLong();

    private WorkerChainAdapter() {
    }

    /** 判别：callGraphJson 是否为 v2 信封（schemaVersion 前缀匹配，不做子串嗅探）。 */
    public static boolean isWorkerChainEnvelope(String callGraphJson) {
        if (!StringUtils.hasText(callGraphJson)) {
            return false;
        }
        try {
            JsonNode root = MAPPER.readTree(callGraphJson);
            String schemaVersion = root.path("schemaVersion").asText("");
            return schemaVersion.startsWith(SCHEMA_PREFIX);
        } catch (Exception e) {
            return false;
        }
    }

    public static long skippedChainCount() {
        return SKIP_COUNTER.get();
    }

    /**
     * v2 信封 chains[] → AuditChain。单条链坏节点跳过，全部坏/空返回空列表，不抛。
     *
     * @param callGraphJson WorkerChainEnvelopeBuilder 产物
     * @param sink          漏洞 sink（finding 的 file/line/methodName）
     */
    public static List<AuditChain> fromCallGraphJson(String callGraphJson,
                                                     MethodRef sink,
                                                     String ruleKey,
                                                     String ruleVersion) {
        if (!isWorkerChainEnvelope(callGraphJson)) {
            return Collections.emptyList();
        }
        try {
            JsonNode root = MAPPER.readTree(callGraphJson);
            JsonNode chainsNode = root.path("chains");
            if (!chainsNode.isArray()) {
                return Collections.emptyList();
            }
            List<String> envelopeSanitizers = readStringArray(root.get("sanitizers"));
            // 身份策略由信封声明（方案 §4.3/D2）：FILE_METHOD(_PARAMS) 才允许 file 进身份；
            // Go/Node P0 的 LOGICAL_ID 直通保持与存量快照/∪ 图节点键一致。
            String level = root.path("keyQuality").path("level").asText("");
            boolean logicalIdIdentity =
                    !"FILE_METHOD".equals(level) && !"FILE_METHOD_PARAMS".equals(level);
            List<AuditChain> chains = new ArrayList<AuditChain>(chainsNode.size());
            for (JsonNode chainNode : chainsNode) {
                AuditChain chain = toChain(chainNode, sink, ruleKey, ruleVersion,
                        envelopeSanitizers, logicalIdIdentity);
                if (chain != null) {
                    chains.add(chain);
                }
            }
            return chains;
        } catch (Exception e) {
            SKIP_COUNTER.incrementAndGet();
            log.warn("worker-call-graph/v2 链解析失败（跳过，不抛出）：{}", e.getMessage());
            return Collections.emptyList();
        }
    }

    private static AuditChain toChain(JsonNode chainNode, MethodRef sink, String ruleKey, String ruleVersion,
                                      List<String> envelopeSanitizers, boolean logicalIdIdentity) {
        List<Map<String, Object>> nodeInfos = readNodeInfos(chainNode.path("nodes"));
        if (nodeInfos.isEmpty()) {
            SKIP_COUNTER.incrementAndGet();
            return null; // 无可识别节点：不物化（缺身份的链不进 audit_chain）
        }
        List<MethodRef> rawNodes = identityRefs(nodeInfos, logicalIdIdentity);
        List<MethodRef> nodes = ChainNormalizer.normalizeNodes(rawNodes);
        if (nodes.isEmpty()) {
            SKIP_COUNTER.incrementAndGet();
            return null;
        }
        ChainNormalizer.NormalizedPath path = ChainNormalizer.normalizePath(rawNodes);
        Map<String, MethodRef> nodeByLogicalId = indexByLogicalId(nodeInfos, rawNodes);

        List<AuditChainEdge> edges = new ArrayList<AuditChainEdge>(Math.max(0, nodes.size() - 1));
        JsonNode edgesNode = chainNode.path("edges");
        if (edgesNode.isArray()) {
            Map<String, Map<String, Object>> nodeInfoByLogicalId = indexInfoByLogicalId(nodeInfos);
            for (JsonNode edgeNode : edgesNode) {
                AuditChainEdge edge = toEdge(edgeNode, nodeByLogicalId, nodeInfoByLogicalId);
                if (edge != null) {
                    edges.add(edge);
                }
            }
        }
        if (edges.isEmpty() && nodes.size() > 1) {
            // 结构化边缺失时从归一化节点序列补全（相邻即边，kind=UNKNOWN）——只组装不发明
            for (int i = 1; i < nodes.size(); i++) {
                edges.add(AuditChainEdge.builder()
                        .from(nodes.get(i - 1))
                        .to(nodes.get(i))
                        .kind(ChainEdgeKind.UNKNOWN)
                        .origin(EdgeOrigin.SAST_SEEDED)
                        .build());
            }
        }

        List<String> sanitizers = readStringArray(chainNode.get("sanitizers"));
        if ((sanitizers == null || sanitizers.isEmpty()) && envelopeSanitizers != null) {
            sanitizers = envelopeSanitizers;
        }
        EntryPoint entry = readEntry(chainNode.path("entry"));
        CoverageNote coverage = readCoverage(chainNode.path("coverage"));
        if (coverage == null) {
            coverage = CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build();
        }
        // TODO-153/PR-A：身份统一走 ChainIdentity（terminal 口径）；单节点链显式落 terminalKey
        // （信封节点序的末节点，LOGICAL_ID 形态即其 logicalId），多节点由末边推导
        AuditChain.AuditChainBuilder builder = AuditChain.builder()
                .sink(sink)
                .ruleKey(ruleKey)
                .ruleVersion(ruleVersion)
                .edges(edges)
                .entry(entry)
                .eqClassKey(ChainNormalizer.equivalenceClassKey(entry, sanitizers, sink))
                .coverage(coverage)
                .source(ChainSource.SAST)
                .backEdges(new ArrayList<BackEdgeRecord>(path.getBackEdges()));
        if (edges.isEmpty()) {
            builder.terminalKey(ChainNormalizer.canonicalMethodKey(nodes.get(nodes.size() - 1)));
        }
        return ChainIdentity.normalize(builder.build());
    }

    private static AuditChainEdge toEdge(JsonNode edgeNode,
                                          Map<String, MethodRef> nodeByLogicalId,
                                          Map<String, Map<String, Object>> nodeInfoByLogicalId) {
        String from = edgeNode.path("from").asText("");
        String to = edgeNode.path("to").asText("");
        if (from.trim().isEmpty() || to.trim().isEmpty()) {
            SKIP_COUNTER.incrementAndGet();
            return null;
        }
        MethodRef fromRef = nodeByLogicalId.get(from.trim());
        MethodRef toRef = nodeByLogicalId.get(to.trim());
        AuditChainEdge.AuditChainEdgeBuilder builder = AuditChainEdge.builder()
                .from(fromRef != null ? fromRef : MethodRef.builder().method(from.trim()).build())
                .to(toRef != null ? toRef : MethodRef.builder().method(to.trim()).build())
                .kind(enumValue(ChainEdgeKind.class, edgeNode.path("kind").asText(null), ChainEdgeKind.UNKNOWN))
                .origin(EdgeOrigin.SAST_SEEDED);
        JsonNode callSiteLine = edgeNode.get("callSiteLine");
        Map<String, Object> fromInfo = nodeInfoByLogicalId.get(from.trim());
        Object fromFile = fromInfo == null ? null : fromInfo.get("file");
        if (callSiteLine != null && callSiteLine.canConvertToInt()
                && fromFile != null && StringUtils.hasText(String.valueOf(fromFile))) {
            // 边行号只进证据（身份不含行号）：调用点所在文件取 from 节点的证据属性 file
            builder.evidence(EvidenceRef.builder()
                    .file(String.valueOf(fromFile))
                    .lineStart(Integer.valueOf(callSiteLine.asInt()))
                    .lineEnd(Integer.valueOf(callSiteLine.asInt()))
                    .build());
        }
        return builder.build();
    }

    /** 节点原始信息（logicalId + 证据属性），身份构造与其解耦。 */
    private static List<Map<String, Object>> readNodeInfos(JsonNode nodesNode) {
        if (!nodesNode.isArray()) {
            return Collections.emptyList();
        }
        List<Map<String, Object>> infos = new ArrayList<Map<String, Object>>(nodesNode.size());
        for (JsonNode node : nodesNode) {
            String logicalId = node.path("logicalId").asText("").trim();
            if (logicalId.isEmpty()) {
                continue;
            }
            Map<String, Object> info = new LinkedHashMap<String, Object>();
            info.put("logicalId", logicalId);
            String file = node.path("file").asText(null);
            if (StringUtils.hasText(file)) {
                info.put("file", file.trim());
            }
            JsonNode line = node.get("line");
            if (line != null && line.canConvertToInt() && line.asInt() > 0) {
                info.put("line", Integer.valueOf(line.asInt()));
            }
            JsonNode paramTypes = node.get("paramTypes");
            if (paramTypes != null) {
                List<String> types = readStringArray(paramTypes);
                if (types != null) {
                    info.put("paramTypes", types);
                }
            }
            infos.add(info);
        }
        return infos;
    }

    /**
     * 身份构造（方案 §4.3）：LOGICAL_ID 直通（Go/Node P0——与存量快照/∪ 图节点键一致，
     * file 只作证据）；FILE_METHOD(_PARAMS) 时 file 进身份，且 C# 形态 logicalId
     * （csharp:Controllers/U.cs#Uc.Search）自含 file 路径，method 取 # 后方法段。
     */
    private static List<MethodRef> identityRefs(List<Map<String, Object>> nodeInfos,
                                                boolean logicalIdIdentity) {
        List<MethodRef> nodes = new ArrayList<MethodRef>(nodeInfos.size());
        for (Map<String, Object> info : nodeInfos) {
            String logicalId = String.valueOf(info.get("logicalId"));
            String file = info.get("file") == null ? null : String.valueOf(info.get("file"));
            MethodRef.MethodRefBuilder builder = MethodRef.builder();
            if (logicalIdIdentity || file == null) {
                // LOGICAL_ID 直通：identityKey 承载引擎原生键（TODO-153/PR-A terminal 口径对齐）
                builder.method(logicalId).identityKey(logicalId);
                if (info.get("line") instanceof Integer) {
                    builder.line((Integer) info.get("line"));
                }
            } else {
                String method = logicalId.indexOf('#') >= 0
                        ? logicalId.substring(logicalId.lastIndexOf('#') + 1) : logicalId;
                if (method.trim().isEmpty()) {
                    method = logicalId;
                }
                builder.method(method).file(file);
                if (info.get("line") instanceof Integer) {
                    builder.line((Integer) info.get("line"));
                }
                if (info.get("paramTypes") instanceof List) {
                    @SuppressWarnings("unchecked")
                    List<String> types = (List<String>) info.get("paramTypes");
                    builder.paramTypes(types);
                }
            }
            nodes.add(builder.build());
        }
        return nodes;
    }

    /** 逻辑键（信封 logicalId 原文）→ 身份 MethodRef；edges.from/to 的键空间。 */
    private static Map<String, MethodRef> indexByLogicalId(List<Map<String, Object>> nodeInfos,
                                                           List<MethodRef> identityRefs) {
        Map<String, MethodRef> index = new LinkedHashMap<String, MethodRef>();
        for (int i = 0; i < nodeInfos.size(); i++) {
            index.putIfAbsent(String.valueOf(nodeInfos.get(i).get("logicalId")), identityRefs.get(i));
        }
        return index;
    }

    private static Map<String, Map<String, Object>> indexInfoByLogicalId(List<Map<String, Object>> nodeInfos) {
        Map<String, Map<String, Object>> index = new LinkedHashMap<String, Map<String, Object>>();
        for (Map<String, Object> info : nodeInfos) {
            index.putIfAbsent(String.valueOf(info.get("logicalId")), info);
        }
        return index;
    }

    /** entry.type 枚举严格映射；非法值回 UNKNOWN（留 ref 原文）。 */
    private static EntryPoint readEntry(JsonNode entryNode) {
        if (entryNode == null || !entryNode.isObject()) {
            return EntryPoint.builder().type(EntryPointType.UNKNOWN).ref(null).build();
        }
        EntryPointType type = enumValue(EntryPointType.class,
                entryNode.path("type").asText(null), EntryPointType.UNKNOWN);
        return EntryPoint.builder()
                .type(type)
                .ref(textOrNull(entryNode.path("ref").asText(null)))
                .build();
    }

    /** coverage 按 CoverageNote 建模；BOUNDED 必带三要素（缺者补齐为保守值）。 */
    private static CoverageNote readCoverage(JsonNode coverageNode) {
        if (coverageNode == null || !coverageNode.isObject()) {
            return null;
        }
        String status = coverageNode.path("status").asText("");
        if (!"BOUNDED".equals(status)) {
            return CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build();
        }
        CoverageNote.BoundKind boundKind = enumValue(CoverageNote.BoundKind.class,
                coverageNode.path("boundKind").asText(null), null);
        Integer boundValue = readBoundValue(coverageNode.get("boundValue"));
        String reason = textOrNull(coverageNode.path("reason").asText(null));
        if (boundKind == null || boundValue == null || !StringUtils.hasText(reason)) {
            // 契约硬约束兜底：BOUNDED 必带三要素，缺失字段补保守值（不静默降级为 COMPLETE）
            return CoverageNote.builder()
                    .status(CoverageNote.Status.BOUNDED)
                    .boundKind(boundKind != null ? boundKind : CoverageNote.BoundKind.DEPTH)
                    .boundValue(boundValue != null ? boundValue : Integer.valueOf(0))
                    .reason(StringUtils.hasText(reason) ? reason : "UNSPECIFIED_BOUND")
                    .build();
        }
        return CoverageNote.builder()
                .status(CoverageNote.Status.BOUNDED)
                .boundKind(boundKind)
                .boundValue(boundValue)
                .reason(reason)
                .build();
    }

    private static Integer readBoundValue(JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (node.canConvertToInt()) {
            return Integer.valueOf(node.asInt());
        }
        try {
            return Integer.valueOf(node.asText().trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static List<MethodRef> legacyNodesByRelationship(JsonNode root) {
        String relationship = root.path("relationship").asText("");
        if (!StringUtils.hasText(relationship)) {
            return Collections.emptyList();
        }
        List<MethodRef> nodes = new ArrayList<MethodRef>();
        for (String key : relationship.split("->")) {
            String trimmed = key.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            JsonNode properties = root.path(trimmed).path("properties");
            String logicalId = properties.path("logicalId").asText("");
            if (!StringUtils.hasText(logicalId)) {
                logicalId = properties.path("id").asText("");
            }
            if (!StringUtils.hasText(logicalId)) {
                continue;
            }
            MethodRef.MethodRefBuilder builder = MethodRef.builder().method(logicalId.trim()).identityKey(logicalId.trim());
            JsonNode line = properties.get("line");
            if (line != null && line.canConvertToInt()) {
                builder.line(Integer.valueOf(line.asInt()));
            }
            String file = properties.path("file").asText(null);
            if (StringUtils.hasText(file)) {
                builder.file(file.trim());
            }
            nodes.add(builder.build());
        }
        return nodes;
    }

    /**
     * 旧 go-call-graph/v1 信封退化为单链 relationship（存量 evidenceJson 回填专用，
     * 正常扫描路径不消费——flag 关闭时行为与现状等价）。
     */
    public static List<AuditChain> fromLegacyRelationship(String callGraphJson,
                                                          MethodRef sink,
                                                          String ruleKey,
                                                          String ruleVersion) {
        if (!StringUtils.hasText(callGraphJson)) {
            return Collections.emptyList();
        }
        try {
            JsonNode root = MAPPER.readTree(callGraphJson);
            if (!LEGACY_GO_SCHEMA.equals(root.path("schemaVersion").asText(""))) {
                return Collections.emptyList();
            }
            List<MethodRef> rawNodes = legacyNodesByRelationship(root);
            if (rawNodes.isEmpty()) {
                return Collections.emptyList();
            }
            List<MethodRef> nodes = ChainNormalizer.normalizeNodes(rawNodes);
            if (nodes.isEmpty()) {
                return Collections.emptyList();
            }
            ChainNormalizer.NormalizedPath path = ChainNormalizer.normalizePath(rawNodes);
            List<AuditChainEdge> edges = new ArrayList<AuditChainEdge>(nodes.size() - 1);
            for (int i = 1; i < nodes.size(); i++) {
                edges.add(AuditChainEdge.builder()
                        .from(nodes.get(i - 1))
                        .to(nodes.get(i))
                        .kind(ChainEdgeKind.UNKNOWN)
                        .origin(EdgeOrigin.SAST_SEEDED)
                        .build());
            }
            AuditChain.AuditChainBuilder legacyBuilder = AuditChain.builder()
                    .sink(sink)
                    .ruleKey(ruleKey)
                    .ruleVersion(ruleVersion)
                    .edges(edges)
                    .entry(EntryPoint.builder().type(EntryPointType.UNKNOWN).ref(null).build())
                    .eqClassKey(ChainNormalizer.equivalenceClassKey(
                            EntryPoint.builder().type(EntryPointType.UNKNOWN).ref(null).build(), null, sink))
                    .coverage(CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build())
                    .source(ChainSource.SAST)
                    .backEdges(new ArrayList<BackEdgeRecord>(path.getBackEdges()));
            if (edges.isEmpty()) {
                legacyBuilder.terminalKey(ChainNormalizer.canonicalMethodKey(nodes.get(nodes.size() - 1)));
            }
            return Collections.singletonList(ChainIdentity.normalize(legacyBuilder.build()));
        } catch (Exception e) {
            log.warn("go-call-graph/v1 退化解析失败（跳过，不抛出）：{}", e.getMessage());
            return Collections.emptyList();
        }
    }

    private static <E extends Enum<E>> E enumValue(Class<E> type, String name, E fallback) {
        if (!StringUtils.hasText(name)) {
            return fallback;
        }
        try {
            return Enum.valueOf(type, name.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }

    private static String textOrNull(String value) {
        return StringUtils.hasText(value) ? value : null;
    }

    private static List<String> readStringArray(JsonNode node) {
        if (node == null || !node.isArray() || node.size() == 0) {
            return null;
        }
        List<String> values = new ArrayList<String>(node.size());
        for (JsonNode item : node) {
            String text = item.asText(null);
            if (StringUtils.hasText(text)) {
                values.add(text);
            }
        }
        return values.isEmpty() ? null : values;
    }
}
