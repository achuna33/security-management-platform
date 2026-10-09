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
 */
@RestController
@RequestMapping("/api/ai-audit")
@RequiredArgsConstructor
@Slf4j
public class AuditChainViewController {

    private final AuditChainStoreService auditChainStoreService;
    private final FindingEvidencePersistenceService findingEvidencePersistenceService;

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
