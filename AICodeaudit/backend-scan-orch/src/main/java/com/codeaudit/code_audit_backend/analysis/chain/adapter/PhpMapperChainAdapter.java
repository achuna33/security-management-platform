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
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * PHP mapperCallerGraph 链 → AuditChain 适配器（S1/TODO-069 PR-3）。
 * <p>
 * 输入是 {@code PhpFindingPersistenceService.toFindingCallGraphJson} 产出的 callGraph 包络：
 * {@code mapperCallerGraph.chains[]} 每条链形如 {@code {relationship: "php0->php1",
 * phpN: {properties: {logicalId, line, entryType, ...}}}}（节点键序由 relationship 权威给出）。
 * 包络还携带 {@code sanitizers}（进等价类键）与 {@code truncated/limit}（进覆盖标注）。
 * 判定类字段属 S2，此处不搬运；无法解析的链跳过（防御），不抛异常。
 */
@Slf4j
public final class PhpMapperChainAdapter {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private PhpMapperChainAdapter() {
    }

    /**
     * @param callGraphJson toFindingCallGraphJson 的产物
     * @param sink          漏洞 sink（来自 finding 的 file/methodName/line）
     */
    public static List<AuditChain> fromCallGraphJson(String callGraphJson,
                                                     MethodRef sink,
                                                     String ruleKey,
                                                     String ruleVersion) {
        if (!StringUtils.hasText(callGraphJson) || !callGraphJson.contains("mapperCallerGraph")) {
            return Collections.emptyList();
        }
        try {
            JsonNode envelope = MAPPER.readTree(callGraphJson);
            JsonNode mapper = envelope.path("mapperCallerGraph");
            JsonNode chainsNode = mapper.path("chains");
            if (!chainsNode.isArray() || chainsNode.size() == 0) {
                return Collections.emptyList();
            }
            List<String> sanitizers = readStringArray(envelope.get("sanitizers"));
            boolean truncated = mapper.path("truncated").asBoolean(false);
            int limit = mapper.path("limit").asInt(0);
            List<AuditChain> chains = new ArrayList<AuditChain>(chainsNode.size());
            for (JsonNode chainNode : chainsNode) {
                AuditChain chain = toChain(chainNode, sink, ruleKey, ruleVersion,
                        sanitizers, truncated, limit);
                if (chain != null) {
                    chains.add(chain);
                }
            }
            return chains;
        } catch (Exception e) {
            log.warn("PHP mapperCallerGraph 链解析失败（跳过，不抛出）：{}", e.getMessage());
            return Collections.emptyList();
        }
    }

    private static AuditChain toChain(JsonNode chainNode, MethodRef sink, String ruleKey, String ruleVersion,
                                      List<String> sanitizers, boolean truncated, int limit) {
        List<MethodRef> rawNodes = nodesByRelationship(chainNode);
        if (rawNodes.isEmpty()) {
            return null;
        }
        List<MethodRef> nodes = ChainNormalizer.normalizeNodes(rawNodes);
        if (nodes.isEmpty()) {
            return null;
        }
        if (nodes.size() == 1) {
            // 仅当 relationship 声明本身就是单节点时才算同帧传播；多节点因缺 logicalId
            // 退化为单节点的仍按防御口径跳过（缺身份的链不物化）。
            if (declaredKeyCount(chainNode) != 1) {
                return null;
            }
            // 同帧污点传播（入口与汇点同方法、entryReach 深度 0）：零边单节点链——sink 即节点本身。
            // 归一化会剔除同键自环，不能伪造 X→X 边；渲染侧（taintChain.ts）对单节点链标 SINK。
            // TODO-153/PR-A：单节点链无末边可推导，terminalKey 显式取节点规范键（logicalId）
            return ChainIdentity.normalize(AuditChain.builder()
                    .terminalKey(ChainNormalizer.canonicalMethodKey(nodes.get(0)))
                    .sink(sink)
                    .ruleKey(ruleKey)
                    .ruleVersion(ruleVersion)
                    .edges(Collections.<AuditChainEdge>emptyList())
                    .entry(entryOf(chainNode, nodes.get(0)))
                    .eqClassKey(ChainNormalizer.equivalenceClassKey(
                            entryOf(chainNode, nodes.get(0)), sanitizers, sink))
                    .coverage(CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build())
                    .source(ChainSource.SAST)
                    .backEdges(new ArrayList<BackEdgeRecord>())
                    .build());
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
        EntryPoint entry = entryOf(chainNode, rawNodes.get(0));
        CoverageNote coverage = truncated
                ? CoverageNote.builder()
                        .status(CoverageNote.Status.BOUNDED)
                        .boundKind(CoverageNote.BoundKind.CHAINS)
                        .boundValue(Integer.valueOf(limit))
                        .reason("entryReach 投影达上限截断")
                        .build()
                : CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build();
        return ChainIdentity.normalize(AuditChain.builder()
                .sink(sink)
                .ruleKey(ruleKey)
                .ruleVersion(ruleVersion)
                .edges(edges)
                .entry(entry)
                .eqClassKey(ChainNormalizer.equivalenceClassKey(entry, sanitizers, sink))
                .coverage(coverage)
                .source(ChainSource.SAST)
                .backEdges(new ArrayList<BackEdgeRecord>(path.getBackEdges()))
                .build());
    }

    /** relationship（"php0->php1->…"）是节点序权威；逐键取 properties.logicalId。 */
    private static List<MethodRef> nodesByRelationship(JsonNode chainNode) {
        String relationship = chainNode.path("relationship").asText("");
        if (!StringUtils.hasText(relationship)) {
            return Collections.emptyList();
        }
        List<MethodRef> nodes = new ArrayList<MethodRef>();
        for (String key : relationship.split("->")) {
            String trimmed = key.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            JsonNode properties = chainNode.path(trimmed).path("properties");
            String logicalId = properties.path("logicalId").asText("");
            if (!StringUtils.hasText(logicalId)) {
                continue;
            }
            MethodRef.MethodRefBuilder builder = MethodRef.builder().method(logicalId).identityKey(logicalId);
            JsonNode line = properties.get("line");
            if (line != null && line.canConvertToInt()) {
                builder.line(Integer.valueOf(line.asInt()));
            }
            nodes.add(builder.build());
        }
        return nodes;
    }

    /** relationship 声明的节点键数（与 nodesByRelationship 同口径数非空键）。 */
    private static int declaredKeyCount(JsonNode chainNode) {
        String relationship = chainNode.path("relationship").asText("");
        if (!StringUtils.hasText(relationship)) {
            return 0;
        }
        int count = 0;
        for (String key : relationship.split("->")) {
            if (!key.trim().isEmpty()) {
                count++;
            }
        }
        return count;
    }

    /** 首节点 entryType → 入口类型的宽松映射（file=file-scope 入口，归 UNKNOWN 留 ref）。 */
    private static EntryPoint entryOf(JsonNode chainNode, MethodRef firstNode) {
        String entryType = chainNode.path("php0").path("properties").path("entryType").asText("");
        if (!StringUtils.hasText(entryType)) {
            return EntryPoint.builder().type(EntryPointType.UNKNOWN).ref(null).build();
        }
        String lowered = entryType.trim().toLowerCase(Locale.ROOT);
        EntryPointType type;
        if (lowered.contains("http") || lowered.contains("route")) {
            type = EntryPointType.HTTP_ROUTE;
        } else if (lowered.contains("cli")) {
            type = EntryPointType.CLI;
        } else if (lowered.contains("cron")) {
            type = EntryPointType.CRON;
        } else if (lowered.contains("mq") || lowered.contains("kafka")) {
            type = EntryPointType.MQ_LISTENER;
        } else {
            type = EntryPointType.UNKNOWN;
        }
        return EntryPoint.builder().type(type).ref(entryType.trim()).build();
    }

    private static List<String> readStringArray(JsonNode node) {
        if (node == null || !node.isArray()) {
            return null;
        }
        List<String> values = new ArrayList<String>(node.size());
        for (JsonNode item : node) {
            if (item.isTextual() && StringUtils.hasText(item.asText())) {
                values.add(item.asText());
            }
        }
        return values.isEmpty() ? null : values;
    }
}
