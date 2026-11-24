package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.common.security.HttpRequestSanitizer;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.ChainSnapshotAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.PhpMapperChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainAdapter;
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
    /** L3：worker 单帧链图枚举回填（失败只告警；开关见 WorkerGraphChainBackfillService）。 */
    private final WorkerGraphChainBackfillService workerGraphChainBackfillService;

    /** S3/TODO-071：∪ 图物化写入器（Neo4j 缺席时为 null，跳过——零影响）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphEdgeWriter unionGraphEdgeWriter;

    /** TODO-153/PR-E：链落库分支计数器（可观测，H1–H5 归因；缺席时跳过打点）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.analysis.chain.store.ChainPersistenceStats chainPersistenceStats;

    /** S3：finding 污点链物化开关（增量 MERGE、失败容错；关=false 时行为与现状一致）。 */
    @org.springframework.beans.factory.annotation.Value("${ai.audit.union-graph-materialize-enabled:true}")
    private boolean unionGraphMaterializeEnabled;

    /** PR-6 观测面：per-run 链证据累计（runId → 指标；引擎收尾 logChainEvidenceRunSummary 消费后移除）。 */
    private static final java.util.concurrent.ConcurrentHashMap<String, ChainRunStats> RUN_CHAIN_STATS =
            new java.util.concurrent.ConcurrentHashMap<String, ChainRunStats>();

    /** 单次扫描运行的链证据指标（与 ChainPersistenceStats 的进程级口径互补：这里是运行级）。 */
    static final class ChainRunStats {
        final java.util.concurrent.atomic.AtomicLong findings = new java.util.concurrent.atomic.AtomicLong();
        final java.util.concurrent.atomic.AtomicLong withCallGraphV2 = new java.util.concurrent.atomic.AtomicLong();
        final java.util.concurrent.atomic.AtomicLong envelopeCharsTotal = new java.util.concurrent.atomic.AtomicLong();
        final java.util.concurrent.atomic.AtomicLong envelopeCharsMax = new java.util.concurrent.atomic.AtomicLong();
        final java.util.concurrent.atomic.AtomicLong chainsMaterialized = new java.util.concurrent.atomic.AtomicLong();

        void recordFinding(String callGraphJson) {
            findings.incrementAndGet();
            if (callGraphJson != null && callGraphJson.contains("worker-call-graph/v2")) {
                withCallGraphV2.incrementAndGet();
                int length = callGraphJson.length();
                envelopeCharsTotal.addAndGet(length);
                envelopeCharsMax.accumulateAndGet(length, Math::max);
            }
        }

        void recordChains(int count) {
            chainsMaterialized.addAndGet(count);
        }

        Map<String, Object> snapshot() {
            Map<String, Object> out = new LinkedHashMap<String, Object>();
            out.put("findings", Long.valueOf(findings.get()));
            out.put("withCallGraphV2", Long.valueOf(withCallGraphV2.get()));
            out.put("chainsMaterialized", Long.valueOf(chainsMaterialized.get()));
            long findings = this.findings.get();
            long with = withCallGraphV2.get();
            out.put("chainRatePercent", findings == 0 ? null : Double.valueOf(with * 100.0d / findings));
            out.put("envelopeCharsAvg", with == 0 ? Long.valueOf(0)
                    : Long.valueOf(envelopeCharsTotal.get() / with));
            out.put("envelopeCharsMax", Long.valueOf(envelopeCharsMax.get()));
            return out;
        }
    }

    /** 引擎收尾调用：打 INFO 摘要日志并清理运行级累计（幂等：无记录时返回 null）。 */
    public Map<String, Object> logChainEvidenceRunSummary(String analysisRunId) {
        String runId = StringUtils.hasText(analysisRunId) ? analysisRunId : "unknown-run";
        ChainRunStats stats = RUN_CHAIN_STATS.remove(runId);
        if (stats == null) {
            return null;
        }
        Map<String, Object> snapshot = stats.snapshot();
        log.info("[链证据运行摘要] runId={} findings={} withCallGraphV2={} chainsMaterialized={} "
                        + "chainRatePercent={} envelopeCharsAvg={} envelopeCharsMax={}",
                runId, snapshot.get("findings"), snapshot.get("withCallGraphV2"),
                snapshot.get("chainsMaterialized"), snapshot.get("chainRatePercent"),
                snapshot.get("envelopeCharsAvg"), snapshot.get("envelopeCharsMax"));
        return snapshot;
    }

    @Transactional
    public Long persist(String analysisRunId,
                        UnifiedFinding finding,
                        String callGraphJson,
                        boolean persistVulnerability) {
        return persist(analysisRunId, finding, callGraphJson, persistVulnerability, null);
    }

    /**
     * 不属于任何扫描任务的 Agent 发现（入口巡检及其深审、情报、范围审计）：没有"重扫先删后插"
     * 这一层去重，只能按指纹幂等。带扫描任务的发现与 SAST 引擎产物保持新插；引擎留空按历史
     * 默认引擎处理，不改变既有调用方的行为。
     */
    static boolean isTasklessAgentFinding(UnifiedFinding finding) {
        String engine = StringUtils.hasText(finding.getEngine()) ? finding.getEngine() : "INTERNAL_FAST";
        return finding.getAuditTaskId() == null && !AnalysisEngineCodes.isSastEngine(engine);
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
            // 不属于扫描任务的 Agent 发现按指纹幂等；扫描产物（先删后插去重）与带任务的发现照常新插
            vulnerabilityId = isTasklessAgentFinding(finding)
                    ? vulnerabilityService.saveTasklessLlmFinding(dto)
                    : vulnerabilityService.addVulnerabilityReturnId(dto, finding.getAuditTaskId());
            finding.setVulnerabilityId(vulnerabilityId);
        }

        // 定位键含 projectId：任务无关的 Agent 发现（巡检 / 范围审计）runId 是常量、findingKey 只含
        // 项目内相对路径，不带项目会让同源码的多个项目互相改挂对方的证据行。
        FindingEvidence evidence = findingEvidenceRepository
                .findFirstByProjectIdAndAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                        finding.getProjectId(), runId, fingerprint,
                        defaultText(finding.getEngine(), "INTERNAL_FAST"))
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
        // PR-6 观测面：per-run 链证据指标累计（引擎收尾时 logChainEvidenceRunSummary 消费）
        ChainRunStats stats = RUN_CHAIN_STATS.computeIfAbsent(runId, k -> new ChainRunStats());
        stats.recordFinding(callGraphJson);
        findingEvidenceRepository.save(evidence);
        stats.recordChains(persistAuditChains(finding, vulnerabilityId, evidence.getId(), callGraphJson));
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
     * S1/TODO-069：链落库统一挂载点。多语言链证据方案 PR-2 后优先级（同一 finding 只走一条，
     * 避免双写 chainId）：
     * <ol>
     *   <li>v2 信封（schemaVersion 前缀 {@code worker-call-graph/}）→ WorkerChainAdapter
     *       （C#/Node/Go 新通路——判别只认 schemaVersion，不再子串嗅探）；</li>
     *   <li>finding.chains 非空 → ChainSnapshotAdapter（Java Neo4j SAST / Go worker 快照现状）；</li>
     *   <li>callGraphJson 含 mapperCallerGraph → PhpMapperChainAdapter（PHP 现状，保持）；</li>
     *   <li>其它 → 零写入（存量等价）。</li>
     * </ol>
     * 失败只告警不抛。
     *
     * @return 本次物化的链数（storeChains 按 chainId upsert，重放不重复）
     */
    private int persistAuditChains(UnifiedFinding finding, Long vulnerabilityId,
                                    Long findingEvidenceId, String callGraphJson) {
        if (chainPersistenceStats != null) {
            chainPersistenceStats.incrementAttempted();
        }
        boolean workerChainEnvelope = WorkerChainAdapter.isWorkerChainEnvelope(callGraphJson);
        List<Map<String, Object>> snapshots = finding.getChains();
        boolean hasSnapshots = !workerChainEnvelope && snapshots != null && !snapshots.isEmpty();
        boolean phpEnvelope = !workerChainEnvelope && !hasSnapshots && StringUtils.hasText(callGraphJson)
                && callGraphJson.contains("mapperCallerGraph");
        if (!workerChainEnvelope && !hasSnapshots && !phpEnvelope) {
            // TODO-153/PR-E（H4 归因）：callGraphJson 非空但非 v2 信封/无快照/无 mapperCallerGraph
            // 记未知格式（附前 80 字符脱敏预览）；完全无输入记 skippedNoInput（H1 存量形态）
            if (StringUtils.hasText(callGraphJson) && chainPersistenceStats != null) {
                chainPersistenceStats.incrementSkippedUnknownFormat();
                log.debug("链落库跳过（未知 callGraph 格式）ruleCode={} preview={}", finding.getRuleCode(),
                        callGraphJson.length() > 80 ? callGraphJson.substring(0, 80) : callGraphJson);
            } else if (chainPersistenceStats != null) {
                chainPersistenceStats.incrementSkippedNoInput();
            }
            // L3（2026-11 链横评修复）：PHP worker 的零链信封（php-call-graph/v1 单节点/
            // call_graph 空）落在这里——图与 sink 锚已在 Neo4j，尝试图枚举回填真实链
            return backfillFrameOnlyChains(finding, vulnerabilityId, findingEvidenceId, callGraphJson,
                    java.util.Collections.<com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain>emptyList());
        }
        try {
            MethodRef sink = MethodRef.builder()
                    .file(finding.getFile())
                    .method(defaultText(finding.getMethodName(), "unknown-sink"))
                    .line(finding.getLine())
                    .build();
            java.util.List<com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain> materialized;
            if (workerChainEnvelope) {
                materialized = WorkerChainAdapter.fromCallGraphJson(callGraphJson, sink,
                        finding.getRuleCode(), finding.getRuleVersion());
                auditChainStoreService.storeChains(finding.getProjectId(), vulnerabilityId, findingEvidenceId,
                        materialized);
                if (chainPersistenceStats != null) {
                    chainPersistenceStats.addEnvelopeChains(materialized.size());
                }
            } else if (hasSnapshots) {
                auditChainStoreService.storeFromSnapshots(finding.getProjectId(), vulnerabilityId,
                        findingEvidenceId, snapshots, sink, finding.getRuleCode(), finding.getRuleVersion());
                materialized = ChainSnapshotAdapter.fromSnapshots(snapshots, sink,
                        finding.getRuleCode(), finding.getRuleVersion());
                if (chainPersistenceStats != null) {
                    chainPersistenceStats.addSnapshotChains(materialized.size());
                }
            } else {
                materialized = PhpMapperChainAdapter.fromCallGraphJson(callGraphJson, sink,
                        finding.getRuleCode(), finding.getRuleVersion());
                auditChainStoreService.storeChains(finding.getProjectId(), vulnerabilityId, findingEvidenceId,
                        materialized);
                if (chainPersistenceStats != null) {
                    chainPersistenceStats.addPhpMapperChains(materialized.size());
                }
            }
            // S3/TODO-071：finding 污点链以 origin=SAST_SEEDED 物化入 ∪ 图（节点键 S1 canonical 对齐）
            materializeIntoUnionGraph(materialized, finding);
            // L3：worker findings 全单帧（零边占位）时用 Neo4j 图反向枚举补真实入口→sink 链。
            // 幂等：回填链与单帧链 terminalKey 相同 → chainId 相同 → 证据更全者胜自然升级。
            int backfilled = backfillFrameOnlyChains(finding, vulnerabilityId, findingEvidenceId,
                    callGraphJson, materialized);
            return materialized.size() + backfilled;
        } catch (Exception chainError) {
            if (chainPersistenceStats != null) {
                chainPersistenceStats.incrementFailures();
            }
            log.error("audit chain 落库失败（不阻塞 finding 主流程）ruleCode={} sink={}: {}",
                    finding.getRuleCode(), finding.getMethodName(), chainError.getMessage(), chainError);
            return 0;
        }
    }

    /**
     * L3 图枚举回填：materialized 全单帧（或零链）时按引擎白名单尝试 Neo4j 反向枚举。
     * 回填链单独 storeChains（chainId 幂等）+ 物化 ∪ 图；失败回 0 不影响已落库链。
     */
    private int backfillFrameOnlyChains(UnifiedFinding finding, Long vulnerabilityId,
                                        Long findingEvidenceId, String callGraphJson,
                                        java.util.List<com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain> materialized) {
        java.util.List<com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain> backfilled =
                workerGraphChainBackfillService.backfillIfFrameOnly(finding, callGraphJson, materialized);
        if (backfilled.isEmpty()) {
            return 0;
        }
        try {
            auditChainStoreService.storeChains(finding.getProjectId(), vulnerabilityId, findingEvidenceId, backfilled);
            materializeIntoUnionGraph(backfilled, finding);
            log.debug("图枚举回填链落库 ruleCode={} chains={}", finding.getRuleCode(), backfilled.size());
        } catch (Exception backfillError) {
            log.warn("图枚举回填链落库失败（不影响已物化链）ruleCode={}: {}",
                    finding.getRuleCode(), backfillError.getMessage());
            return 0;
        }
        return backfilled.size();
    }

    /**
     * 给既有漏洞行的证据行补挂请求包（统一口径 {@code finding.httpRequests}）。深审覆写分支用：
     * 一审落库时还没有深审结果，深审确认后把归一化的 pocRequest 写回该行在本项目的证据行，
     * 与深审新建分支（{@link UnifiedFinding#getHttpRequests()} 随证据包落库）同口径。
     *
     * <p>只补不改：证据行已有请求包的不覆盖；报文经 {@link HttpRequestSanitizer} 脱敏后才入库。
     * 证据行缺失 / 信封损坏 / 落库失败只告警不抛——读侧仍可按
     * {@code entry_patrol_results.deep_result_json} 查询期派生。</p>
     *
     * @return 补挂成功的证据行数
     */
    @Transactional
    public int attachHttpRequestsToVulnerabilityEvidence(Long projectId, Long vulnerabilityId,
                                                         List<Map<String, Object>> packets) {
        if (projectId == null || vulnerabilityId == null || packets == null || packets.isEmpty()) {
            return 0;
        }
        List<Map<String, Object>> sanitized = HttpRequestSanitizer.sanitizePackets(packets).getPackets();
        if (sanitized.isEmpty()) {
            return 0;
        }
        List<FindingEvidence> changed = new java.util.ArrayList<FindingEvidence>();
        try {
            for (FindingEvidence row : findingEvidenceRepository
                    .findByProjectIdAndVulnerabilityIdOrderByIdAsc(projectId, vulnerabilityId)) {
                if (row == null || !StringUtils.hasText(row.getEvidenceJson())) {
                    continue;
                }
                com.fasterxml.jackson.databind.JsonNode root = objectMapper.readTree(row.getEvidenceJson());
                com.fasterxml.jackson.databind.JsonNode finding = root == null ? null : root.get("finding");
                if (!(root instanceof com.fasterxml.jackson.databind.node.ObjectNode)
                        || finding == null || !finding.isObject()) {
                    continue;
                }
                com.fasterxml.jackson.databind.JsonNode existing = finding.get("httpRequests");
                if (existing != null && existing.isArray() && existing.size() > 0) {
                    continue;
                }
                ((com.fasterxml.jackson.databind.node.ObjectNode) finding)
                        .set("httpRequests", objectMapper.valueToTree(sanitized));
                row.setEvidenceJson(objectMapper.writeValueAsString(root));
                changed.add(row);
            }
            if (!changed.isEmpty()) {
                findingEvidenceRepository.saveAll(changed);
            }
        } catch (Exception e) {
            log.warn("[深审覆写] 证据行补挂请求包失败 vulnerabilityId={} reason={}", vulnerabilityId, e.getMessage());
            return 0;
        }
        return changed.size();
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
                if (stored == 0 && callGraphJson != null
                        && callGraphJson.contains("go-call-graph/v1")) {
                    // 存量回填专用：旧 go-call-graph/v1 信封退化为单链 relationship
                    // （正常扫描路径不消费——flag 关闭时新扫描行为与现状等价）
                    stored = replayLegacyGoEnvelope(finding, row, callGraphJson);
                }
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

    /** 旧 go-call-graph/v1 信封的回填通道：退化为单链 relationship 后落库（幂等）。 */
    private int replayLegacyGoEnvelope(UnifiedFinding finding, FindingEvidence row, String callGraphJson) {
        try {
            MethodRef sink = MethodRef.builder()
                    .file(finding.getFile())
                    .method(defaultText(finding.getMethodName(), "unknown-sink"))
                    .line(finding.getLine())
                    .build();
            java.util.List<com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain> materialized =
                    WorkerChainAdapter.fromLegacyRelationship(callGraphJson, sink,
                            finding.getRuleCode(), finding.getRuleVersion());
            if (materialized.isEmpty()) {
                return 0;
            }
            auditChainStoreService.storeChains(finding.getProjectId(), row.getVulnerabilityId(),
                    row.getId(), materialized);
            materializeIntoUnionGraph(materialized, finding);
            return materialized.size();
        } catch (Exception chainError) {
            log.warn("go-call-graph/v1 存量链回填失败（跳过）evidenceId={}：{}",
                    row.getId(), chainError.getMessage());
            return 0;
        }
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
        // AI 检测通道）标记 LLM，避免新增 AI 通道被静默误标为 SAST。
        // INV-A1（TODO-159）：本派生点只产 SAST/LLM 二值；HYBRID 只能由
        // CrossStreamMergeService（跨引擎合并服务）写入，此处不得扩展三值。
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
        // TODO-194：携带可达性证明的 finding 例外——NOT_REACHABLE 为四事实证明性终局，
        // 该 finding 的证据集对"不可达"这一结论是完备的，AI 审计守门据此放行否定结论。
        boolean reachabilityProven = finding != null && finding.getReachabilityProof() != null
                && !finding.getReachabilityProof().isEmpty();
        coverage.put("complete", Boolean.valueOf(reachabilityProven));
        coverage.put("reason", reachabilityProven ? "REACHABILITY_PROVEN" : coverageReason(finding));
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
