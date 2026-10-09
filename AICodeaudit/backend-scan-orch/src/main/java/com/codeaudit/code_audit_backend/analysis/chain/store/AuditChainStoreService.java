package com.codeaudit.code_audit_backend.analysis.chain.store;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.ChainSnapshotAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.BackEdgeRecord;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainVerdict;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.EvidenceRef;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.model.AuditChainEdgeEntity;
import com.codeaudit.code_audit_backend.model.AuditChainEntity;
import com.codeaudit.code_audit_backend.model.AuditChainVerdictEntity;
import com.codeaudit.code_audit_backend.repository.AuditChainEdgeRepository;
import com.codeaudit.code_audit_backend.repository.AuditChainRepository;
import com.codeaudit.code_audit_backend.repository.AuditChainVerdictRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Optional;

/**
 * 审计链存取服务（S1/TODO-069 PR-2）。
 * <p>
 * 写路径幂等：按 (vulnerability_id, chain_id) / (finding_evidence_id, chain_id) 作用域查重，
 * 冲突时取「证据更全」者（携带 EvidenceRef 的边数更多才重写边，见方案 §4.3）。
 * 读路径重建 AuditChain 模型（含边、覆盖标注、回边留痕），判定按需另查（S2 消费）。
 * 空输入零写入——存量 finding 无 chains 时行为与现状完全一致。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuditChainStoreService {

    private final AuditChainRepository chainRepository;
    private final AuditChainEdgeRepository edgeRepository;
    private final AuditChainVerdictRepository verdictRepository;
    private final ObjectMapper objectMapper;

    /** 存量链快照便捷入口（UnifiedFinding.chains → AuditChain → 落库）。 */
    @Transactional
    public List<AuditChainEntity> storeFromSnapshots(Long projectId,
                                                     Long vulnerabilityId,
                                                     Long findingEvidenceId,
                                                     List<Map<String, Object>> snapshots,
                                                     MethodRef sink,
                                                     String ruleKey,
                                                     String ruleVersion) {
        List<AuditChain> chains = ChainSnapshotAdapter.fromSnapshots(snapshots, sink, ruleKey, ruleVersion);
        return storeChains(projectId, vulnerabilityId, findingEvidenceId, chains);
    }

    @Transactional
    public List<AuditChainEntity> storeChains(Long projectId,
                                              Long vulnerabilityId,
                                              Long findingEvidenceId,
                                              List<AuditChain> chains) {
        List<AuditChainEntity> stored = new ArrayList<AuditChainEntity>();
        if (chains == null || chains.isEmpty()) {
            return stored; // 空输入零写入（存量兼容硬要求）
        }
        for (AuditChain chain : chains) {
            if (chain == null || !StringUtils.hasText(chain.getChainId())) {
                continue;
            }
            AuditChainEntity entity = upsertChain(projectId, vulnerabilityId, findingEvidenceId, chain);
            if (entity != null) {
                stored.add(entity);
            }
        }
        return stored;
    }

    /** 链级判定追加（同链多轮不覆盖，读取侧取最新）。REFUTED 必须带原因与至少一条证据。 */
    @Transactional
    public AuditChainVerdictEntity attachVerdict(Long chainEntityId, ChainVerdict verdict) {
        if (chainEntityId == null || verdict == null || verdict.getVerdict() == null) {
            throw new IllegalArgumentException("chainEntityId 与 verdict（含判定值）必须非空");
        }
        if (verdict.getVerdict() == ChainVerdict.Verdict.REFUTED
                && (verdict.getRefuteReason() == null || verdict.getEvidenceRefs() == null
                || verdict.getEvidenceRefs().isEmpty())) {
            throw new IllegalArgumentException("REFUTED 判定必须携带否决原因与至少一条证据（KD4 逃生门）");
        }
        AuditChainVerdictEntity entity = new AuditChainVerdictEntity();
        entity.setChainEntityId(chainEntityId);
        entity.setChainId(verdict.getChainId());
        entity.setVerdict(verdict.getVerdict().name());
        entity.setRefuteReason(verdict.getRefuteReason() == null ? null : verdict.getRefuteReason().name());
        entity.setEvidenceRefsJson(toJson(verdict.getEvidenceRefs()));
        entity.setNote(verdict.getNote());
        entity.setModel(verdict.getModel());
        // S5：等价类折叠的继承标记落库（verdictInherited + 来源代表元）
        entity.setVerdictInherited(verdict.getVerdictInherited());
        entity.setRepresentativeOf(verdict.getRepresentativeOf());
        return verdictRepository.save(entity);
    }

    /**
     * 按 chainId 定位链后追加判定（S2 编排器入口：以漏洞视角定位）。
     * @return 落库后的判定实体；链不存在返回 null（调用方按需标记，不抛出）。
     */
    @Transactional
    public AuditChainVerdictEntity attachVerdictByChainId(Long vulnerabilityId, String chainId,
                                                          ChainVerdict verdict) {
        if (chainId == null || chainId.trim().isEmpty()) {
            return null;
        }
        AuditChainEntity entity = null;
        if (vulnerabilityId != null) {
            entity = chainRepository.findByVulnerabilityIdAndChainId(vulnerabilityId, chainId).orElse(null);
        }
        if (entity == null) {
            List<AuditChainEntity> globals = chainRepository.findByChainIdOrderByIdAsc(chainId);
            if (!globals.isEmpty()) {
                entity = globals.get(0);
            }
        }
        if (entity == null) {
            return null;
        }
        verdict.setChainId(chainId);
        return attachVerdict(entity.getId(), verdict);
    }

    /**
     * 链级判定汇总（S2 双发布载荷）：按「每链取最新判定」统计
     * {total, CONFIRMED, REFUTED, INCONCLUSIVE, undisposed}——无判定的链计 undisposed。
     */
    public Map<String, Integer> verdictSummary(Long vulnerabilityId) {
        Map<String, Integer> summary = new java.util.LinkedHashMap<String, Integer>();
        summary.put("total", Integer.valueOf(0));
        summary.put("CONFIRMED", Integer.valueOf(0));
        summary.put("REFUTED", Integer.valueOf(0));
        summary.put("INCONCLUSIVE", Integer.valueOf(0));
        summary.put("undisposed", Integer.valueOf(0));
        List<AuditChainEntity> chains = vulnerabilityId == null
                ? Collections.<AuditChainEntity>emptyList()
                : chainRepository.findByVulnerabilityIdOrderByIdAsc(vulnerabilityId);
        for (AuditChainEntity chain : chains) {
            summary.put("total", Integer.valueOf(summary.get("total").intValue() + 1));
            List<AuditChainVerdictEntity> verdicts =
                    verdictRepository.findByChainEntityIdOrderByIdAsc(chain.getId());
            String latest = verdicts.isEmpty() ? null
                    : verdicts.get(verdicts.size() - 1).getVerdict();
            if (latest == null || !summary.containsKey(latest)) {
                summary.put("undisposed", Integer.valueOf(summary.get("undisposed").intValue() + 1));
            } else {
                summary.put(latest, Integer.valueOf(summary.get(latest).intValue() + 1));
            }
        }
        return summary;
    }

    public List<AuditChain> findByVulnerabilityId(Long vulnerabilityId) {
        return toModels(chainRepository.findByVulnerabilityIdOrderByIdAsc(vulnerabilityId));
    }

    /** TODO-095 项目黑板总览：项目全部链（含未处置）。 */
    public List<AuditChain> findByProjectId(Long projectId) {
        return toModels(chainRepository.findByProjectIdOrderByIdAsc(projectId));
    }

    public List<AuditChain> findByFindingEvidenceId(Long findingEvidenceId) {
        return toModels(chainRepository.findByFindingEvidenceIdOrderByIdAsc(findingEvidenceId));
    }

    public List<AuditChain> findByChainId(String chainId) {
        return toModels(chainRepository.findByChainIdOrderByIdAsc(chainId));
    }

    public List<ChainVerdict> findVerdicts(Long chainEntityId) {
        List<ChainVerdict> verdicts = new ArrayList<ChainVerdict>();
        for (AuditChainVerdictEntity entity : verdictRepository.findByChainEntityIdOrderByIdAsc(chainEntityId)) {
            ChainVerdict verdict = new ChainVerdict();
            verdict.setChainId(entity.getChainId());
            verdict.setVerdict(enumValue(ChainVerdict.Verdict.class, entity.getVerdict()));
            verdict.setRefuteReason(enumValue(ChainVerdict.RefuteReason.class, entity.getRefuteReason()));
            verdict.setEvidenceRefs(fromJsonList(entity.getEvidenceRefsJson(), EvidenceRef.class));
            verdict.setNote(entity.getNote());
            verdict.setModel(entity.getModel());
            verdict.setVerdictInherited(entity.getVerdictInherited());
            verdict.setRepresentativeOf(entity.getRepresentativeOf());
            verdicts.add(verdict);
        }
        return verdicts;
    }

    /** 按链身份查全部判定（写入序，取尾即最新）——S2 只读端点用。 */
    public List<ChainVerdict> findVerdictsByChainId(String chainId) {
        List<ChainVerdict> verdicts = new ArrayList<ChainVerdict>();
        if (chainId == null || chainId.trim().isEmpty()) {
            return verdicts;
        }
        for (AuditChainVerdictEntity entity : verdictRepository.findByChainIdOrderByIdAsc(chainId)) {
            ChainVerdict verdict = new ChainVerdict();
            verdict.setChainId(entity.getChainId());
            verdict.setVerdict(enumValue(ChainVerdict.Verdict.class, entity.getVerdict()));
            verdict.setRefuteReason(enumValue(ChainVerdict.RefuteReason.class, entity.getRefuteReason()));
            verdict.setEvidenceRefs(fromJsonList(entity.getEvidenceRefsJson(), EvidenceRef.class));
            verdict.setNote(entity.getNote());
            verdict.setModel(entity.getModel());
            verdict.setVerdictInherited(entity.getVerdictInherited());
            verdict.setRepresentativeOf(entity.getRepresentativeOf());
            verdicts.add(verdict);
        }
        return verdicts;
    }

    // ------------------------------------------------------------------
    // 内部：幂等 upsert 与模型映射
    // ------------------------------------------------------------------

    private AuditChainEntity upsertChain(Long projectId, Long vulnerabilityId, Long findingEvidenceId,
                                         AuditChain chain) {
        Optional<AuditChainEntity> existing = locate(vulnerabilityId, findingEvidenceId, chain.getChainId());
        AuditChainEntity entity = existing.isPresent() ? existing.get() : new AuditChainEntity();
        if (!existing.isPresent()) {
            entity.setChainId(chain.getChainId());
            entity.setProjectId(projectId);
        }
        // 2026-09-26 修复：作用域字段始终回填——旧行可能挂在已删除漏洞/异证据上
        // （重扫新建漏洞、evidence 行按 runId 幂等复用），命中旧链行时重指向当前作用域
        entity.setVulnerabilityId(vulnerabilityId);
        entity.setFindingEvidenceId(findingEvidenceId);
        entity.setSinkRef(sinkRef(chain));
        entity.setSinkFile(chain.getSink() == null ? null : chain.getSink().getFile());
        entity.setSinkMethod(chain.getSink() == null ? null : chain.getSink().getMethod());
        entity.setSinkLine(chain.getSink() == null ? null : chain.getSink().getLine());
        entity.setRuleKey(chain.getRuleKey());
        entity.setRuleVersion(chain.getRuleVersion());
        entity.setEntryType(chain.getEntry() == null || chain.getEntry().getType() == null
                ? null : chain.getEntry().getType().name());
        entity.setEntryRef(chain.getEntry() == null ? null : chain.getEntry().getRef());
        entity.setEqClassKey(chain.getEqClassKey());
        entity.setCoverageJson(toJson(chain.getCoverage()));
        entity.setBackEdgesJson(toJson(chain.getBackEdges()));
        entity.setSource(chain.getSource() == null ? null : chain.getSource().name());
        entity = chainRepository.save(entity);

        boolean rewriteEdges = !existing.isPresent();
        if (existing.isPresent()) {
            // 冲突时取证据更全者：新边集携带 EvidenceRef 的边数更多才重写（方案 §4.3）
            List<AuditChainEdgeEntity> current = edgeRepository
                    .findByChainEntityIdOrderBySeqAsc(entity.getId());
            rewriteEdges = countEvidenceEdges(chain.getEdges()) > countEvidenceEdges(toModelEdges(current));
        }
        if (rewriteEdges) {
            edgeRepository.deleteByChainEntityId(entity.getId());
            edgeRepository.flush();
            int seq = 0;
            for (AuditChainEdge edge : chain.getEdges()) {
                edgeRepository.save(toEdgeEntity(entity.getId(), seq++, edge));
            }
        }
        return entity;
    }

    private Optional<AuditChainEntity> locate(Long vulnerabilityId, Long findingEvidenceId, String chainId) {
        if (findingEvidenceId != null) {
            Optional<AuditChainEntity> byEvidence =
                    chainRepository.findByFindingEvidenceIdAndChainId(findingEvidenceId, chainId);
            if (byEvidence.isPresent()) {
                return byEvidence;
            }
        }
        if (vulnerabilityId != null) {
            Optional<AuditChainEntity> byVuln =
                    chainRepository.findByVulnerabilityIdAndChainId(vulnerabilityId, chainId);
            if (byVuln.isPresent()) {
                return byVuln;
            }
            // 2026-09-26 修复：不得按 chainId 全局兜底——链内容寻址（chainId 稳定）而漏洞
            // 每次重扫新建，全局命中会把新漏洞的链写进已删除/异漏洞的旧行（vuln 永不回填），
            // 新漏洞 thus 永远无链。作用域查不到即 miss → 为当前 (vuln, evidence) 新建行。
            return Optional.empty();
        }
        List<AuditChainEntity> globals = chainRepository.findByChainIdOrderByIdAsc(chainId);
        return globals.isEmpty() ? Optional.<AuditChainEntity>empty() : Optional.of(globals.get(0));
    }

    private AuditChainEdgeEntity toEdgeEntity(Long chainEntityId, int seq, AuditChainEdge edge) {
        AuditChainEdgeEntity entity = new AuditChainEdgeEntity();
        entity.setChainEntityId(chainEntityId);
        entity.setSeq(Integer.valueOf(seq));
        entity.setFromRef(ChainNormalizer.canonicalMethodKey(edge.getFrom()));
        entity.setToRef(ChainNormalizer.canonicalMethodKey(edge.getTo()));
        entity.setFromJson(toJson(edge.getFrom()));
        entity.setToJson(toJson(edge.getTo()));
        entity.setKind(edge.getKind() == null ? null : edge.getKind().name());
        entity.setOrigin(edge.getOrigin() == null ? null : edge.getOrigin().name());
        entity.setEvidenceJson(toJson(edge.getEvidence()));
        return entity;
    }

    private List<AuditChain> toModels(List<AuditChainEntity> entities) {
        List<AuditChain> models = new ArrayList<AuditChain>(entities.size());
        for (AuditChainEntity entity : entities) {
            AuditChain chain = new AuditChain();
            chain.setChainId(entity.getChainId());
            chain.setVulnerabilityId(entity.getVulnerabilityId());
            chain.setSink(MethodRef.builder()
                    .file(entity.getSinkFile())
                    .method(entity.getSinkMethod())
                    .line(entity.getSinkLine())
                    .build());
            chain.setRuleKey(entity.getRuleKey());
            chain.setRuleVersion(entity.getRuleVersion());
            chain.setEntry(EntryPoint.builder()
                    .type(enumValue(EntryPointType.class, entity.getEntryType()))
                    .ref(entity.getEntryRef())
                    .build());
            chain.setEqClassKey(entity.getEqClassKey());
            chain.setCoverage(fromJson(entity.getCoverageJson(), CoverageNote.class));
            chain.setBackEdges(fromJsonList(entity.getBackEdgesJson(), BackEdgeRecord.class));
            chain.setSource(enumValue(ChainSource.class, entity.getSource()));
            chain.setEdges(toModelEdges(edgeRepository.findByChainEntityIdOrderBySeqAsc(entity.getId())));
            models.add(chain);
        }
        return models;
    }

    private List<AuditChainEdge> toModelEdges(List<AuditChainEdgeEntity> entities) {
        List<AuditChainEdge> edges = new ArrayList<AuditChainEdge>(entities.size());
        for (AuditChainEdgeEntity entity : entities) {
            AuditChainEdge edge = new AuditChainEdge();
            edge.setFrom(fromJson(entity.getFromJson(), MethodRef.class) != null
                    ? fromJson(entity.getFromJson(), MethodRef.class)
                    : MethodRef.builder().method(entity.getFromRef()).build());
            edge.setTo(fromJson(entity.getToJson(), MethodRef.class) != null
                    ? fromJson(entity.getToJson(), MethodRef.class)
                    : MethodRef.builder().method(entity.getToRef()).build());
            edge.setKind(enumValue(com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind.class,
                    entity.getKind()));
            edge.setOrigin(enumValue(com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin.class,
                    entity.getOrigin()));
            edge.setEvidence(fromJson(entity.getEvidenceJson(), EvidenceRef.class));
            edges.add(edge);
        }
        return edges;
    }

    private static int countEvidenceEdges(List<AuditChainEdge> edges) {
        if (edges == null) {
            return 0;
        }
        int count = 0;
        for (AuditChainEdge edge : edges) {
            if (edge != null && edge.getEvidence() != null) {
                count++;
            }
        }
        return count;
    }

    private static String sinkRef(AuditChain chain) {
        if (chain.getSink() != null) {
            return ChainNormalizer.canonicalMethodKey(chain.getSink());
        }
        List<AuditChainEdge> edges = chain.getEdges();
        if (edges != null && !edges.isEmpty()) {
            return ChainNormalizer.canonicalMethodKey(edges.get(edges.size() - 1).getTo());
        }
        return null;
    }

    private String toJson(Object value) {
        if (value == null) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(value);
        } catch (Exception e) {
            log.warn("audit chain json 序列化失败，降级为 null: {}", e.getMessage());
            return null;
        }
    }

    private <T> T fromJson(String json, Class<T> type) {
        if (!StringUtils.hasText(json)) {
            return null;
        }
        try {
            return objectMapper.readValue(json, type);
        } catch (Exception e) {
            log.warn("audit chain json 反序列化失败（{}）：{}", type.getSimpleName(), e.getMessage());
            return null;
        }
    }

    private <T> List<T> fromJsonList(String json, Class<T> type) {
        if (!StringUtils.hasText(json)) {
            return new ArrayList<T>();
        }
        try {
            return objectMapper.readValue(json,
                    objectMapper.getTypeFactory().constructCollectionType(List.class, type));
        } catch (Exception e) {
            log.warn("audit chain json 列表反序列化失败（{}）：{}", type.getSimpleName(), e.getMessage());
            return new ArrayList<T>();
        }
    }

    private static <E extends Enum<E>> E enumValue(Class<E> type, String name) {
        if (!StringUtils.hasText(name)) {
            return null;
        }
        try {
            return Enum.valueOf(type, name);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
