package com.codeaudit.code_audit_backend.analysis.chain.evidence;

import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.analysis.chain.graph.Neo4jAdjacencyProvider;
import com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphEdgeWriter;
import com.codeaudit.code_audit_backend.model.AuditEdgeProposalEntity;
import com.codeaudit.code_audit_backend.repository.AuditEdgeProposalRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * S4/TODO-072 深接线：边提议收口服务——VERIFIED 后以 origin=LLM_PROPOSED 带证据入图，
 * REJECTED 留痕不入图（每条提议的结局全量落 audit_edge_proposal，可复盘）。
 * <p>
 * 图已核（corroborated）不重复写边（SAST_SEEDED 优先级保护），仍留痕；
 * 图设施缺席（无 Neo4j/writer）时降级为「只验证文件证据 + 留痕」，不注入。
 * 机械可核性：CodeSource 由调用方提供（生产侧接 codestore，单测用内存源）；
 * null CodeSource 下文件类证据统一 FILE_NOT_FOUND 拒绝并留痕（诚实降级）。
 */
@Slf4j
@Service
public class EdgeProposalIntakeService {

    public static final String STATUS_VERIFIED_INJECTED = "VERIFIED_INJECTED";
    public static final String STATUS_VERIFIED_CORROBORATED = "VERIFIED_CORROBORATED";
    public static final String STATUS_REJECTED_PREFIX = "REJECTED_";

    private final EdgeEvidenceVerifier verifier;
    private final UnionGraphEdgeWriter edgeWriter;
    private final Neo4jAdjacencyProvider adjacencyProvider;
    private final AuditEdgeProposalRepository proposalRepository;
    private final ObjectMapper objectMapper;
    private final boolean injectionEnabled;

    public EdgeProposalIntakeService(
            @Autowired(required = false) UnionGraphEdgeWriter edgeWriter,
            @Autowired(required = false) Neo4jAdjacencyProvider adjacencyProvider,
            @Autowired(required = false) AuditEdgeProposalRepository proposalRepository,
            ObjectMapper objectMapper,
            @Value("${ai.audit.edge-injection-enabled:true}") boolean injectionEnabled) {
        this.edgeWriter = edgeWriter;
        this.adjacencyProvider = adjacencyProvider;
        this.proposalRepository = proposalRepository;
        this.objectMapper = objectMapper;
        this.injectionEnabled = injectionEnabled;
        this.verifier = new EdgeEvidenceVerifier(
                (from, to) -> {
                    if (adjacencyProvider == null) {
                        return false;
                    }
                    List<CallGraphAdjacency.CallerEdge> callers = adjacencyProvider.callersOf(to);
                    if (callers == null) {
                        return false;
                    }
                    for (CallGraphAdjacency.CallerEdge edge : callers) {
                        if (from.equals(edge.getFromKey())) {
                            return true;
                        }
                    }
                    return false;
                },
                file -> null); // 默认无代码源：文件类证据降级拒绝；submit 时按次注入
    }

    public static class IntakeResult {
        public final String fromKey;
        public final String toKey;
        public final String status;
        public final boolean injected;

        IntakeResult(String fromKey, String toKey, String status, boolean injected) {
            this.fromKey = fromKey;
            this.toKey = toKey;
            this.status = status;
            this.injected = injected;
        }
    }

    /**
     * @param proposals  模型输出的边提议（from/to/kind/evidence）
     * @param codeSource 本次审计可用的代码源（可为 null——文件类证据将诚实拒绝留痕）
     */
    public List<IntakeResult> submit(Long projectId, Long vulnerabilityId, String model,
                                     List<EdgeEvidenceVerifier.EdgeProposal> proposals,
                                     EdgeEvidenceVerifier.CodeSource codeSource) {
        List<IntakeResult> results = new ArrayList<IntakeResult>();
        if (proposals == null || proposals.isEmpty()) {
            return results;
        }
        for (EdgeEvidenceVerifier.EdgeProposal proposal : proposals) {
            if (proposal == null || !StringUtils.hasText(proposal.getFromKey())
                    || !StringUtils.hasText(proposal.getToKey())) {
                continue;
            }
            EdgeEvidenceVerifier.VerifyResult verify = verifyWith(codeSource, proposal);
            boolean injected = false;
            String status;
            if (!verify.isVerified()) {
                status = STATUS_REJECTED_PREFIX + verify.getReason();
            } else if (verify.isCorroborated()) {
                status = STATUS_VERIFIED_CORROBORATED; // 图已有（SAST_SEEDED 优先），不重写
            } else if (injectionEnabled && edgeWriter != null) {
                edgeWriter.writeProposedEdge(proposal.getFromKey(), proposal.getToKey(),
                        proposal.getKind(), "LLM", null,
                        evidenceJson(proposal));
                injected = true;
                status = STATUS_VERIFIED_INJECTED;
            } else {
                // 图设施缺席/开关关闭：验证通过但不注入，留痕如实记录
                status = STATUS_VERIFIED_INJECTED + "_SKIPPED";
            }
            record(projectId, vulnerabilityId, proposal, status, model);
            results.add(new IntakeResult(proposal.getFromKey(), proposal.getToKey(), status, injected));
        }
        return results;
    }

    private EdgeEvidenceVerifier.VerifyResult verifyWith(
            EdgeEvidenceVerifier.CodeSource codeSource, EdgeEvidenceVerifier.EdgeProposal proposal) {
        if (codeSource == null) {
            // 无代码源：直接走默认验证器（图已核可过，文件类证据 FILE_NOT_FOUND）
            return verifier.verify(proposal);
        }
        EdgeEvidenceVerifier withSource = new EdgeEvidenceVerifier(
                (from, to) -> adjacencyProvider != null && containsCaller(adjacencyProvider.callersOf(to), from),
                codeSource);
        return withSource.verify(proposal);
    }

    private static boolean containsCaller(List<CallGraphAdjacency.CallerEdge> callers, String from) {
        if (callers == null) {
            return false;
        }
        for (CallGraphAdjacency.CallerEdge edge : callers) {
            if (from.equals(edge.getFromKey())) {
                return true;
            }
        }
        return false;
    }

    private String evidenceJson(EdgeEvidenceVerifier.EdgeProposal proposal) {
        try {
            Map<String, Object> evidence = new LinkedHashMap<String, Object>();
            evidence.put("file", proposal.getEvidenceFile());
            evidence.put("lineStart", proposal.getEvidenceLineStart());
            evidence.put("lineEnd", proposal.getEvidenceLineEnd());
            evidence.put("snippet", proposal.getEvidenceSnippet());
            return objectMapper.writeValueAsString(evidence);
        } catch (Exception e) {
            return null;
        }
    }

    private void record(Long projectId, Long vulnerabilityId,
                        EdgeEvidenceVerifier.EdgeProposal proposal, String status, String model) {
        if (proposalRepository == null) {
            return;
        }
        try {
            AuditEdgeProposalEntity entity = new AuditEdgeProposalEntity();
            entity.setProjectId(projectId);
            entity.setVulnerabilityId(vulnerabilityId);
            entity.setFromKey(proposal.getFromKey());
            entity.setToKey(proposal.getToKey());
            entity.setKind(proposal.getKind());
            entity.setStatus(status);
            entity.setOrigin("LLM_PROPOSED");
            entity.setEvidenceJson(evidenceJson(proposal));
            entity.setModel(model);
            proposalRepository.save(entity);
        } catch (Exception e) {
            log.warn("边提议留痕失败（不影响主流程）{}->{}: {}",
                    proposal.getFromKey(), proposal.getToKey(), e.getMessage());
        }
    }
}
