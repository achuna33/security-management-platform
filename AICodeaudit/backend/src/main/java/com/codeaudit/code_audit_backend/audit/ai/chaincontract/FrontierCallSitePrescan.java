package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.CallSiteClassifier;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.VerifyNoCallersTool;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * TODO-172：断点前沿调用点预扫描——编排期对 frontier 断点做一次共享遍历的全文调用点
 * 检索，产出「每断点计数」（zeroHit / 调用点数 / 提及数），由
 * {@link ChainContractPrompts#buildFrontierSection} 注入断点行尾。
 * <p>
 * 设计边界（方案讨论结论）：
 * <ul>
 * <li><b>只注计数不注明细</b>——grep 命中多为同名/注释噪音，预注明细会锚定模型
 *     「链存在」的误判；明细仍按需走 verify_no_callers；</li>
 * <li><b>zeroHit 即预填认识论缺口</b>——图 total=0 只证「图里没有」，预扫零命中把
 *     它升级为「全文也没有」，模型可直接引用下不可达裁决（免复核合取的文本证据）；</li>
 * <li><b>多 token 单次遍历</b>——N 个断点方法名共享一次 zip IO（grepSourceLinesMulti），
 *     成本 ≈ 单次 grep，替代逐断点 N 次全库遍历；</li>
 * <li><b>失败开放</b>——会话未就绪/签名解析失败/异常时返回空结果，注入段降级为现状
 *     （无预扫标注），不阻塞审计链路。</li>
 * </ul>
 */
@Component
@Slf4j
public class FrontierCallSitePrescan {

    /** 预扫 per-token 命中收集上限（计数用途：超过此数的命中计数仍精确到上限即止，标注按「≥N」呈现）。 */
    static final int MAX_HITS_PER_TOKEN = 200;

    /** 预扫描预算（毫秒）——超预算记 FRONTIER_PRESCAN 事件（耗时观测），不硬中断（单次遍历中断即浪费）。 */
    @Value("${ai.audit.chain-frontier-prescan-budget-ms:5000}")
    private long budgetMs;

    /** 单断点预扫结果。 */
    public static final class NodePrescan {
        /** 断点节点签名原文（frontier 注入行的 nodeText 同源）。 */
        public final String nodeSignature;
        public final int callSites;
        public final int ambiguousMentions;
        /** 签名解析失败（非方法形态节点）→ 无预扫标注。 */
        public final boolean parsed;
        /** callSites 达收集上限（计数下限语义）。 */
        public final boolean saturated;

        NodePrescan(String nodeSignature, boolean parsed, int callSites, int ambiguousMentions, boolean saturated) {
            this.nodeSignature = nodeSignature;
            this.parsed = parsed;
            this.callSites = callSites;
            this.ambiguousMentions = ambiguousMentions;
            this.saturated = saturated;
        }

        public boolean isZeroHit() {
            return parsed && callSites == 0 && ambiguousMentions == 0;
        }
    }

    /** 预扫描整体结果（断点计数 + 覆盖统计 + 耗时）。 */
    public static final class PrescanResult {
        /** 断点签名（原样）→ 计数。 */
        public final Map<String, NodePrescan> byNode;
        public final int scannedFiles;
        public final long elapsedMs;

        PrescanResult(Map<String, NodePrescan> byNode, int scannedFiles, long elapsedMs) {
            this.byNode = byNode;
            this.scannedFiles = scannedFiles;
            this.elapsedMs = elapsedMs;
        }

        public boolean isEmpty() {
            return byNode.isEmpty();
        }
    }

    /**
     * 对 frontier 断点（INTERNAL/UNKNOWN 入口链的首跳来源节点）做调用点预扫描。
     * 返回空结果表示降级（不注预扫标注），不抛异常。
     *
     * @param chains 与 frontier 注入同源的链清单（cap 后）
     * @param maxFrontierNodes 与注入同源上限（只扫会注入的断点）
     */
    public PrescanResult prescan(List<AuditChain> chains, int maxFrontierNodes,
                                 ProjectArchiveSession archiveSession) {
        if (chains == null || chains.isEmpty() || archiveSession == null || !archiveSession.isZipReady()) {
            return empty(0);
        }
        long startedAt = System.currentTimeMillis();
        try {
            // 与 ChainContractPrompts.buildFrontierSection 同源挑断点：INTERNAL/UNKNOWN 入口链的首跳 from 节点
            // 键用 ChainNormalizer.canonicalMethodKey（与注入行 nodeText 同源规范化）
            List<com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef> nodes = new ArrayList<>();
            List<String> nodeSignatures = new ArrayList<>();
            for (AuditChain chain : chains) {
                if (chain.getEntry() == null
                        || chain.getEntry().getType() == EntryPointType.INTERNAL
                        || chain.getEntry().getType() == EntryPointType.UNKNOWN) {
                    if (nodeSignatures.size() >= Math.max(1, maxFrontierNodes)) {
                        break;
                    }
                    com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef node =
                            chain.getEdges() != null && !chain.getEdges().isEmpty()
                                    ? chain.getEdges().get(0).getFrom() : null;
                    if (node != null) {
                        String key = com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer
                                .canonicalMethodKey(node);
                        if (!nodeSignatures.contains(key)) {
                            nodeSignatures.add(key);
                            nodes.add(node);
                        }
                    }
                }
            }
            if (nodeSignatures.isEmpty()) {
                return empty(System.currentTimeMillis() - startedAt);
            }
            // 签名解析：method 字段（方法名或 logicalId）喂共享解析器；声明类 simple name
            // 兜底从 file 字段提取（声明类文件排除口径与 verify_no_callers 一致）
            Map<String, VerifyNoCallersTool.MethodRef> refsByNode = new LinkedHashMap<>();
            List<String> methodNames = new ArrayList<>();
            for (int i = 0; i < nodes.size(); i++) {
                String key = nodeSignatures.get(i);
                com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef node = nodes.get(i);
                VerifyNoCallersTool.MethodRef parsed = node.getMethod() != null
                        ? VerifyNoCallersTool.parseMethodRef(node.getMethod()) : null;
                if (parsed == null) {
                    refsByNode.put(key, null);
                    continue;
                }
                String classSimpleName = parsed.classSimpleName;
                if (classSimpleName == null && node.getFile() != null) {
                    String base = node.getFile();
                    int slash = Math.max(base.lastIndexOf('/'), base.lastIndexOf('\\'));
                    String fileName = slash >= 0 ? base.substring(slash + 1) : base;
                    int dot = fileName.lastIndexOf('.');
                    classSimpleName = dot > 0 ? fileName.substring(0, dot) : null;
                }
                refsByNode.put(key, classSimpleName != null && !classSimpleName.equals(parsed.classSimpleName)
                        ? new VerifyNoCallersTool.MethodRef(parsed.methodName, classSimpleName)
                        : parsed);
                if (!methodNames.contains(parsed.methodName)) {
                    methodNames.add(parsed.methodName);
                }
            }
            if (methodNames.isEmpty()) {
                return empty(System.currentTimeMillis() - startedAt);
            }
            Map<String, List<ProjectArchiveSession.GrepHit>> hitsByToken =
                    archiveSession.grepSourceLinesMulti(methodNames, MAX_HITS_PER_TOKEN);
            int scannedFiles = archiveSession.countSourceTextEntries();
            Map<String, NodePrescan> byNode = new LinkedHashMap<>();
            for (String node : nodeSignatures) {
                VerifyNoCallersTool.MethodRef ref = refsByNode.get(node);
                if (ref == null) {
                    byNode.put(node, new NodePrescan(node, false, 0, 0, false));
                    continue;
                }
                List<ProjectArchiveSession.GrepHit> hits = hitsByToken.get(ref.methodName);
                CallSiteClassifier.Stats stats = CallSiteClassifier.classify(
                        hits != null ? hits : java.util.Collections.<ProjectArchiveSession.GrepHit>emptyList(),
                        ref, true);
                boolean saturated = hits != null && hits.size() >= MAX_HITS_PER_TOKEN;
                byNode.put(node, new NodePrescan(node, true,
                        stats.callSites, stats.ambiguousMentions, saturated));
            }
            return new PrescanResult(byNode, scannedFiles, System.currentTimeMillis() - startedAt);
        } catch (Exception e) {
            log.warn("断点前沿预扫描失败（降级为无标注）nodes={}：{}", chains.size(), e.getMessage());
            return empty(System.currentTimeMillis() - startedAt);
        }
    }

    private static PrescanResult empty(long elapsedMs) {
        return new PrescanResult(new LinkedHashMap<String, NodePrescan>(), 0, elapsedMs);
    }

    public long budgetMs() {
        return budgetMs;
    }
}
