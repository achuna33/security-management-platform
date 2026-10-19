package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.common.security.HttpRequestSanitizer;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.ChainSnapshotAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.PhpMapperChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.finding.FindingFingerprintService;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.time.LocalDateTime;

/** Atomically stores the compatibility vulnerability row and its replayable evidence. */
@Slf4j
@Service
@RequiredArgsConstructor
public class FindingEvidencePersistenceService {

    private final VulnerabilityService vulnerabilityService;
    private final FindingEvidenceRepository findingEvidenceRepository;
    private final ObjectMapper objectMapper;
    private final AuditChainStoreService auditChainStoreService;
    private final FindingFingerprintService fingerprintService;
    private final com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService aiConclusionBackupService;

    /** S3/TODO-071：∪ 图物化写入器（Neo4j 缺席时为 null，跳过——零影响）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphEdgeWriter unionGraphEdgeWriter;

    /** S3：finding 污点链物化开关（增量 MERGE、失败容错；关=false 时行为与现状一致）。 */
    @org.springframework.beans.factory.annotation.Value("${ai.audit.union-graph-materialize-enabled:true}")
    private boolean unionGraphMaterializeEnabled;

    @Transactional
    public Long persist(String analysisRunId,
                        UnifiedFinding finding,
                        String callGraphJson,
                        boolean persistVulnerability) {
        return persist(analysisRunId, finding, callGraphJson, persistVulnerability, null);
    }

    /**
     * T1/TODO-148：带扫描级 AI 结论回填索引的版本——落库循环内逐 finding 零回填 SELECT。
     * restoreIndex 可空（等价旧行为，走逐行查询）。
     */
    @Transactional
    public Long persist(String analysisRunId,
                        UnifiedFinding finding,
                        String callGraphJson,
                        boolean persistVulnerability,
                        com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService.RestoreIndex restoreIndex) {
        if (finding == null) {
            throw new IllegalArgumentException("finding must not be null");
        }
        String runId = StringUtils.hasText(analysisRunId) ? analysisRunId : "unknown-run";
        ConfidenceScoreDefaults.applyBeforePersist(finding);
        FindingVerdict verdict = finding.getProofStatus();
        String fingerprint = StringUtils.hasText(finding.getFindingKey())
                ? finding.getFindingKey() : UnifiedFindingFingerprint.compute(finding);
        fingerprint = UnifiedFindingFingerprint.foldToStorageLimit(fingerprint);
        Long vulnerabilityId = finding.getVulnerabilityId();
        if (persistVulnerability) {
            VulnerabilityDTO dto = toVulnerabilityDto(finding, verdict, callGraphJson);
            // TODO-089：全量重扫场景——同指纹回填上一轮 AI 结论（本轮已有新判定时不覆盖）
            if (restoreIndex != null) {
                aiConclusionBackupService.restoreInto(finding.getProjectId(), restoreIndex,
                        dto.getFindingFingerprint(), dto);
            } else {
                aiConclusionBackupService.restoreInto(finding.getProjectId(), dto.getFindingFingerprint(), dto);
            }
            vulnerabilityId = vulnerabilityService.addVulnerabilityReturnId(dto, finding.getAuditTaskId());
            finding.setVulnerabilityId(vulnerabilityId);
        }

        FindingEvidence evidence = findingEvidenceRepository
                .findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                        runId, fingerprint, defaultText(finding.getEngine(), "INTERNAL_FAST"))
                .orElseGet(FindingEvidence::new);
        evidence.setAnalysisRunId(runId);
        evidence.setProjectId(finding.getProjectId());
        evidence.setAuditTaskId(finding.getAuditTaskId());
        evidence.setVulnerabilityId(vulnerabilityId);
        evidence.setFindingFingerprint(fingerprint);
        evidence.setEngine(defaultText(finding.getEngine(), "INTERNAL_FAST"));
        evidence.setRuleCode(finding.getRuleCode());
        evidence.setRuleVersion(finding.getRuleVersion());
        evidence.setEngineVersion(finding.getEngineVersion());
        evidence.setAlgorithmVersion(finding.getAlgorithmVersion());
        evidence.setProofStatus(verdict.name());
        evidence.setConfidenceScore(finding.getConfidenceScore());
        evidence.setDegradationReason(finding.getDegradationReason());
        evidence.setEvidenceJson(toEvidenceJson(finding, callGraphJson));
        if (!StringUtils.hasText(evidence.getVulnNo())) {
            evidence.setVulnNo(generateVulnNo());
        }
        findingEvidenceRepository.save(evidence);
        persistAuditChains(finding, vulnerabilityId, evidence.getId(), callGraphJson);
        return vulnerabilityId;
    }

    /**
     * S3/TODO-071：finding 污点链物化入 ∪ 图——逐边 origin=SAST_SEEDED 写入（logicalId 合并、
     * key 回填，与存量图零重复）；非 UNKNOWN 入口写 EXPOSES。失败只告警不阻塞链落库。
     */
    private void materializeIntoUnionGraph(
            java.util.List<com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain> chains,
            UnifiedFinding finding) {
        if (!unionGraphMaterializeEnabled || unionGraphEdgeWriter == null
                || chains == null || chains.isEmpty()) {
            return;
        }
        try {
            String engine = defaultText(finding.getEngine(), "UNKNOWN");
            String ruleVersion = finding.getRuleVersion();
            java.util.List<com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphEdgeWriter.EdgeSpec> specs =
                    new java.util.ArrayList<com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphEdgeWriter.EdgeSpec>();
            for (com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain chain : chains) {
                if (chain.getEdges() == null || chain.getEdges().isEmpty()) {
                    continue;
                }
                for (com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge edge : chain.getEdges()) {
                    specs.add(com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphEdgeWriter.EdgeSpec.of(
                            canonicalKey(edge.getFrom()), canonicalKey(edge.getTo()),
                            edge.getKind() == null ? "UNKNOWN" : edge.getKind().name(),
                            engine, ruleVersion, false));
                }
                if (chain.getEntry() != null && chain.getEntry().getType() != null
                        && chain.getEntry().getType() != com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType.INTERNAL
                        && chain.getEntry().getType() != com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType.UNKNOWN) {
                    unionGraphEdgeWriter.writeEntry(canonicalKey(chain.getEdges().get(0).getFrom()),
                            chain.getEntry().getType().name(), chain.getEntry().getRef());
                }
            }
            unionGraphEdgeWriter.writeEdges(specs);
        } catch (Exception graphError) {
            log.warn("∪ 图物化失败（不阻塞链落库）ruleCode={}: {}", finding.getRuleCode(), graphError.getMessage());
        }
    }

    private static String canonicalKey(
            com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef ref) {
        if (ref == null) {
            return null;
        }
        try {
            return com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer.canonicalMethodKey(ref);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * S1/TODO-069：链落库统一挂载点。优先 finding.chains（Java Neo4j SAST / 制品检测器通道）；
     * 为空且 callGraphJson 携带 mapperCallerGraph 时走 PHP 适配器（PHP 链在 callGraph 包络内，
     * 不设 finding.chains）。两条路都为空则零写入（存量行为等价）；失败只告警不抛。
     *
     * @return 本次物化的链数（storeChains 按 chainId upsert，重放不重复）
     */
    private int persistAuditChains(UnifiedFinding finding, Long vulnerabilityId,
                                    Long findingEvidenceId, String callGraphJson) {
        List<Map<String, Object>> snapshots = finding.getChains();
        boolean hasSnapshots = snapshots != null && !snapshots.isEmpty();
        boolean phpEnvelope = !hasSnapshots && StringUtils.hasText(callGraphJson)
                && callGraphJson.contains("mapperCallerGraph");
        if (!hasSnapshots && !phpEnvelope) {
            return 0;
        }
        try {
            MethodRef sink = MethodRef.builder()
                    .file(finding.getFile())
                    .method(defaultText(finding.getMethodName(), "unknown-sink"))
                    .line(finding.getLine())
                    .build();
            java.util.List<com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain> materialized;
            if (hasSnapshots) {
                auditChainStoreService.storeFromSnapshots(finding.getProjectId(), vulnerabilityId,
                        findingEvidenceId, snapshots, sink, finding.getRuleCode(), finding.getRuleVersion());
                materialized = ChainSnapshotAdapter.fromSnapshots(snapshots, sink,
                        finding.getRuleCode(), finding.getRuleVersion());
            } else {
                materialized = PhpMapperChainAdapter.fromCallGraphJson(callGraphJson, sink,
                        finding.getRuleCode(), finding.getRuleVersion());
                auditChainStoreService.storeChains(finding.getProjectId(), vulnerabilityId, findingEvidenceId,
                        materialized);
            }
            // S3/TODO-071：finding 污点链以 origin=SAST_SEEDED 物化入 ∪ 图（节点键 S1 canonical 对齐）
            materializeIntoUnionGraph(materialized, finding);
            return materialized.size();
        } catch (Exception chainError) {
            log.error("audit chain 落库失败（不阻塞 finding 主流程）ruleCode={} sink={}: {}",
                    finding.getRuleCode(), finding.getMethodName(), chainError.getMessage(), chainError);
            return 0;
        }
    }

    /**
     * 链回填：对存量 finding_evidence 按存储包络（finding + callGraph）重建链物化。
     * 同帧链（单节点零边）能力上线后的存量补建入口；幂等——storeChains 按 chainId upsert，
     * 已有链不重复。重扫同样会走新逻辑，本方法只服务「不重扫即补看链」的场景。
     *
     * @return evidenceRows=证据行数、withChains=产出链的行数、chains=物化链总数
     */
    @org.springframework.transaction.annotation.Transactional
    public Map<String, Integer> replayChainsForProject(Long projectId) {
        List<FindingEvidence> rows = findingEvidenceRepository.findByProjectIdOrderByIdAsc(projectId);
        int withChains = 0;
        int chains = 0;
        for (FindingEvidence row : rows) {
            if (!StringUtils.hasText(row.getEvidenceJson()) || row.getVulnerabilityId() == null) {
                continue;
            }
            try {
                com.fasterxml.jackson.databind.JsonNode envelope =
                        objectMapper.readTree(row.getEvidenceJson());
                com.fasterxml.jackson.databind.JsonNode findingNode = envelope.path("finding");
                if (!findingNode.isObject()) {
                    continue;
                }
                UnifiedFinding finding = objectMapper.convertValue(findingNode, UnifiedFinding.class);
                finding.setProjectId(projectId);
                String callGraphJson = envelope.path("callGraph").isTextual()
                        ? envelope.path("callGraph").asText() : null;
                int stored = persistAuditChains(finding, row.getVulnerabilityId(), row.getId(), callGraphJson);
                if (stored > 0) {
                    withChains++;
                    chains += stored;
                }
            } catch (Exception e) {
                log.warn("链回填单行失败（跳过）evidenceId={}：{}", row.getId(), e.getMessage());
            }
        }
        Map<String, Integer> result = new LinkedHashMap<String, Integer>();
        result.put("evidenceRows", rows == null ? 0 : rows.size());
        result.put("withChains", Integer.valueOf(withChains));
        result.put("chains", Integer.valueOf(chains));
        return result;
    }

    /** 漏洞编号：VN-日期-6 位随机十六进制（如 VN-20260903-7K3X9Q 风格），单次落库前生成。 */
    public static String generateVulnNo() {
        return "VN-" + LocalDateTime.now().format(java.time.format.DateTimeFormatter.ofPattern("yyyyMMdd"))
                + "-" + java.util.UUID.randomUUID().toString().replace("-", "")
                .substring(0, 6).toUpperCase();
    }

    public List<FindingEvidence> listByVulnerabilityId(Long vulnerabilityId) {
        return findingEvidenceRepository.findByVulnerabilityIdOrderByIdAsc(vulnerabilityId);
    }

    public List<FindingEvidence> listByVulnerabilityId(Long projectId, Long vulnerabilityId) {
        return findingEvidenceRepository.findByProjectIdAndVulnerabilityIdOrderByIdAsc(projectId, vulnerabilityId);
    }

    public List<FindingEvidence> listByRun(String analysisRunId, String proofStatus) {
        if (StringUtils.hasText(proofStatus)) {
            return findingEvidenceRepository.findByAnalysisRunIdAndProofStatusOrderByIdAsc(
                    analysisRunId, proofStatus.trim().toUpperCase());
        }
        return findingEvidenceRepository.findByAnalysisRunIdOrderByIdAsc(analysisRunId);
    }

    public List<FindingEvidence> listByRun(Long projectId, String analysisRunId, String proofStatus) {
        if (StringUtils.hasText(proofStatus)) {
            return findingEvidenceRepository.findByProjectIdAndAnalysisRunIdAndProofStatusOrderByIdAsc(
                    projectId, analysisRunId, proofStatus.trim().toUpperCase());
        }
        return findingEvidenceRepository.findByProjectIdAndAnalysisRunIdOrderByIdAsc(projectId, analysisRunId);
    }

    private VulnerabilityDTO toVulnerabilityDto(UnifiedFinding finding,
                                                 FindingVerdict verdict,
                                                 String callGraphJson) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setProjectId(finding.getProjectId());
        dto.setFile(defaultText(finding.getFile(), ""));
        dto.setLine(finding.getLine() != null ? String.valueOf(finding.getLine()) : "");
        dto.setMethodName(defaultText(finding.getMethodName(), ""));
        dto.setType(defaultText(finding.getType(), "java_sast"));
        dto.setSeverity(defaultText(finding.getSeverity(), "MEDIUM"));
        dto.setName(defaultText(finding.getTitle(), finding.getRuleCode()));
        dto.setDescription(defaultText(finding.getDescription(), defaultText(finding.getTitle(), "默认引擎发现")));
        dto.setRecommendation(defaultText(finding.getRecommendation(), "查看证据链并修复 Sink"));
        dto.setStatus("open");
        dto.setDetectedTime(LocalDateTime.now());
        dto.setHit(verdict.toLegacyHit());
        dto.setProofStatus(verdict.name());
        dto.setConfidenceScore(finding.getConfidenceScore());
        // TODO-089：slink 取 ruleCode 优先（稳定规则键，pattern 仅兜底）——指纹与台账的规则锚
        // 不随规则中心 pattern 升级而变；finding_fingerprint 统一走位置指纹（v3），
        // 覆盖制品检测器等不产引擎 findingKey 的通道（消除 NULL 指纹行）。
        String slink = defaultText(finding.getRuleCode(), finding.getRulePattern());
        dto.setSlink(slink);
        dto.setFindingFingerprint(fingerprintService.sastFingerprintV3(
                finding.getProjectId(), dto.getFile(), dto.getLine(),
                dto.getMethodName(), dto.getType(), slink));
        // 发现来源：白名单反转——SAST 规则引擎（含外部 SARIF）标记 SAST，其余（AI_MEM 及未来
        // AI 检测通道）标记 LLM，避免新增 AI 通道被静默误标为 SAST
        dto.setDiscoverySource(AnalysisEngineCodes.isSastEngine(finding.getEngine()) ? "SAST" : "LLM");
        dto.setCallGraph(callGraphJson != null ? callGraphJson : toEvidenceJson(finding, null));
        return dto;
    }

    private String toEvidenceJson(UnifiedFinding finding, String callGraphJson) {
        // Apply the same boundary policy immediately before serialization.  Findings can
        // originate from engines other than AiMemFindingParser, and this is the last common
        // write path before untrusted model supplied HTTP examples enter MEDIUMTEXT.
        if (finding != null) {
            HttpRequestSanitizer.Result packets = HttpRequestSanitizer.sanitizePackets(
                    finding.getHttpRequests());
            finding.setHttpRequests(packets.getPackets());
            finding.setHttpRequestsTruncated(finding.isHttpRequestsTruncated() || packets.isTruncated());
        }
        Map<String, Object> envelope = new LinkedHashMap<String, Object>();
        envelope.put("schemaVersion", "finding-evidence/v1");
        Map<String, Object> coverage = new LinkedHashMap<String, Object>();
        // Deep language workers currently provide project-local evidence; heap, dynamic dispatch
        // and whole-pipeline coverage remain partial, so the envelope must not claim completeness.
        coverage.put("complete", Boolean.FALSE);
        coverage.put("reason", coverageReason(finding));
        envelope.put("coverage", coverage);
        envelope.put("finding", finding);
        if (callGraphJson != null) {
            envelope.put("callGraph", callGraphJson);
        }
        try {
            return objectMapper.writeValueAsString(envelope);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("序列化统一漏洞证据失败", e);
        }
    }

    private String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }

    private String coverageReason(UnifiedFinding finding) {
        if (finding != null
                && StringUtils.hasText(finding.getAlgorithmVersion())
                && finding.getAlgorithmVersion().startsWith("java-deep-semantic/")) {
            return "VALUE_FLOW_PARTIAL";
        }
        if (finding != null
                && StringUtils.hasText(finding.getAlgorithmVersion())
                && (finding.getAlgorithmVersion().startsWith("go-deep-semantic/")
                || finding.getAlgorithmVersion().startsWith("go-deep-ast-taint/"))) {
            return "GO_VALUE_FLOW_PARTIAL";
        }
        if (finding != null
                && StringUtils.hasText(finding.getAlgorithmVersion())
                && finding.getAlgorithmVersion().startsWith("ai-mem-semantic/")) {
            return "AI_MEM_PLAYBOOK_PARTIAL";
        }
        return "METHOD_PATH_ONLY";
    }
}
