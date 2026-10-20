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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 存量链快照 → AuditChain 适配器（S1 PR-3 骨架，先吃 Java Neo4j 引擎形态）。
 * <p>
 * 输入是 {@code UnifiedFinding.chains} 的元素结构（{@code TaintConfidencePolicy.ChainSnapshot.toMap()}）：
 * {@code nodes=List<String>（JVM logicalId，如 com.foo.Bar.baz()V）}，另有 verdict/sourceKind 等注解字段。
 * 节点不带 file 与参数形态，走 logicalId 直通（file=null，携带 identityKey）；
 * chainId 统一由 {@code ChainIdentity} 以 terminal 口径计算（TODO-153/PR-A）——
 * 与图枚举（S3 节点键对齐后携带 file）比较时，logicalId 与 file 键的对齐由 S3 的身份桥负责，
 * 本适配器不改写节点内容。判定类字段（verdict/confidence 等）属 S2 判定层，此处不搬运。
 */
public final class ChainSnapshotAdapter {

    private ChainSnapshotAdapter() {
    }

    /**
     * 把 finding.chains 快照列表转成 AuditChain。无法解析 nodes 的条目跳过（防御旧数据），不抛异常。
     *
     * @param snapshots  ChainSnapshot.toMap() 形态的列表（UnifiedFinding.getChains()）
     * @param sink       漏洞 sink（来自 finding 的 file/line/methodName）
     * @param ruleKey    规则键（ruleCode）
     * @param ruleVersion 规则版本
     */
    public static List<AuditChain> fromSnapshots(List<Map<String, Object>> snapshots,
                                                 MethodRef sink,
                                                 String ruleKey,
                                                 String ruleVersion) {
        if (snapshots == null || snapshots.isEmpty()) {
            return Collections.emptyList();
        }
        List<AuditChain> chains = new ArrayList<AuditChain>(snapshots.size());
        for (Map<String, Object> snapshot : snapshots) {
            List<MethodRef> rawNodes = extractNodes(snapshot);
            if (rawNodes.size() < 2) {
                continue; // 单节点/空 nodes 不构成链
            }
            // 边序列契约：已归一化（自环剔除、环折叠）——从归一化节点序列建边
            List<MethodRef> nodes = ChainNormalizer.normalizeNodes(rawNodes);
            if (nodes.size() < 2) {
                continue; // 折叠后只剩单节点（自环/重复）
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
            String sourceKind = readString(snapshot, "sourceKind");
            EntryPoint entry = entryFrom(sourceKind);
            // TODO-153/PR-A：身份统一走 ChainIdentity（terminal 口径），不再以 finding sink 作 sinkRef
            chains.add(ChainIdentity.normalize(AuditChain.builder()
                    .sink(sink)
                    .ruleKey(ruleKey)
                    .ruleVersion(ruleVersion)
                    .edges(edges)
                    .entry(entry)
                    .eqClassKey(ChainNormalizer.equivalenceClassKey(entry, null, sink))
                    .coverage(CoverageNote.builder()
                            .status(CoverageNote.Status.COMPLETE)
                            .build())
                    .source(ChainSource.SAST)
                    .backEdges(new ArrayList<BackEdgeRecord>(path.getBackEdges()))
                    .build()));
        }
        return chains;
    }

    private static List<MethodRef> extractNodes(Map<String, Object> snapshot) {
        Object nodesObj = snapshot == null ? null : snapshot.get("nodes");
        if (!(nodesObj instanceof List)) {
            return Collections.emptyList();
        }
        List<MethodRef> nodes = new ArrayList<MethodRef>();
        for (Object node : (List<?>) nodesObj) {
            if (node == null) {
                continue;
            }
            String value = String.valueOf(node).trim();
            if (value.isEmpty()) {
                continue;
            }
            nodes.add(MethodRef.builder().method(value).identityKey(value).build());
        }
        return nodes;
    }

    /** sourceKind → 入口类型的宽松映射（http/mq/cron/cli/rpc 关键词匹配，其余 UNKNOWN）。 */
    private static EntryPoint entryFrom(String sourceKind) {
        if (sourceKind == null || sourceKind.trim().isEmpty()) {
            return EntryPoint.builder().type(EntryPointType.UNKNOWN).ref(null).build();
        }
        String lowered = sourceKind.trim().toLowerCase(Locale.ROOT);
        EntryPointType type;
        if (lowered.contains("http") || lowered.contains("servlet") || lowered.contains("request")) {
            type = EntryPointType.HTTP_ROUTE;
        } else if (lowered.contains("mq") || lowered.contains("kafka") || lowered.contains("rabbit")) {
            type = EntryPointType.MQ_LISTENER;
        } else if (lowered.contains("cron") || lowered.contains("sched")) {
            type = EntryPointType.CRON;
        } else if (lowered.contains("cli") || lowered.contains("main")) {
            type = EntryPointType.CLI;
        } else if (lowered.contains("rpc") || lowered.contains("dubbo") || lowered.contains("feign")) {
            type = EntryPointType.RPC;
        } else {
            type = EntryPointType.UNKNOWN;
        }
        return EntryPoint.builder().type(type).ref(sourceKind.trim()).build();
    }

    private static String readString(Map<String, Object> map, String key) {
        Object value = map == null ? null : map.get(key);
        return value == null ? null : String.valueOf(value);
    }
}
