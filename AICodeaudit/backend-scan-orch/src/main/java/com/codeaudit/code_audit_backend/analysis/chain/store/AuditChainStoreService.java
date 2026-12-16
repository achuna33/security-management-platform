package com.codeaudit.code_audit_backend.analysis.chain.store;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.ChainSnapshotAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.identity.ChainIdentity;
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
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 审计链存取服务（S1/TODO-069 PR-2）。
 * <p>
 * 写路径幂等：按 (vulnerability_id, chain_id) / (finding_evidence_id, chain_id) 作用域查重，
 * 冲突时取「证据更全」者（携带 EvidenceRef 的边数更多才重写边，见方案 §4.3）。
 * 读路径重建 AuditChain 模型（含边、覆盖标注、回边留痕），判定按需另查（S2 消费）。
 * 空输入零写入——存量 finding 无 chains 时行为与现状完全一致。
 * <p>
 * P2/TODO-147：写路径批量化——定位（一次 IN 查询）、旧边预载（一次 IN 查询）、
 * 链实体 saveAll、边实体经 JDBC batchUpdate 真批量插入（IDENTITY 主键下 JPA 无法
 * 批插，audit_chain_edge 又是行数大头）。单 finding 内重复 chainId 的二跳冲突
 * 以首跳写入前的快照比较（上游快照已按 chainId 内容寻址去重，正常不触达）。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuditChainStoreService {

    /** 边批量插入（与 AuditChainEdgeEntity 列一一对应；created_at 由库端 NOW() 填充）。 */
    public static final String EDGE_INSERT_SQL = "INSERT INTO audit_chain_edge "
            + "(chain_entity_id, seq, from_ref, to_ref, from_json, to_json, kind, origin, evidence_json, created_at) "
            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())";

    private final AuditChainRepository chainRepository;
    private final AuditChainEdgeRepository edgeRepository;
    private final AuditChainVerdictRepository verdictRepository;
    private final ObjectMapper objectMapper;
    private final JdbcTemplate jdbcTemplate;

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
        if (chains == null || chains.isEmpty()) {
            return new ArrayList<AuditChainEntity>(); // 空输入零写入（存量兼容硬要求）
        }
        List<AuditChain> valid = new ArrayList<AuditChain>(chains.size());
        for (AuditChain chain : chains) {
            if (chain != null && StringUtils.hasText(chain.getChainId())) {
                valid.add(chain);
            }
        }
        if (valid.isEmpty()) {
            return new ArrayList<AuditChainEntity>();
        }

        // 1) 批量定位现存链（一次查询；evidence 作用域优先，vuln 作用域兜底，
        //    两者皆空才按全局 chainId 兜底——与原逐链 locate 同口径）
        Map<String, AuditChainEntity> existingByChainId = locateBatch(vulnerabilityId, findingEvidenceId, valid);

        // 2) 现存链旧边批量预载（冲突「证据更全者胜」比较用）
        Map<Long, List<AuditChainEdgeEntity>> currentEdgesByChainId = new HashMap<Long, List<AuditChainEdgeEntity>>();
        if (!existingByChainId.isEmpty()) {
            List<Long> existingIds = new ArrayList<Long>(existingByChainId.size());
            for (AuditChainEntity entity : existingByChainId.values()) {
                if (entity.getId() != null) {
                    existingIds.add(entity.getId());
                }
            }
            if (!existingIds.isEmpty()) {
                for (AuditChainEdgeEntity edge : edgeRepository.findByChainEntityIdIn(existingIds)) {
                    List<AuditChainEdgeEntity> bucket = currentEdgesByChainId.get(edge.getChainEntityId());
                    if (bucket == null) {
                        bucket = new ArrayList<AuditChainEdgeEntity>();
                        currentEdgesByChainId.put(edge.getChainEntityId(), bucket);
                    }
                    bucket.add(edge);
                }
            }
        }

        // 3) 实体构建/回填 + 一次 saveAll（IDENTITY 主键逐行 INSERT，行数仅边表的 1/K）
        List<AuditChainEntity> toSave = new ArrayList<AuditChainEntity>(valid.size());
        boolean[] isNew = new boolean[valid.size()];
        for (int i = 0; i < valid.size(); i++) {
            AuditChain chain = valid.get(i);
            AuditChainEntity existing = existingByChainId.get(chain.getChainId());
            AuditChainEntity entity = existing != null ? existing : new AuditChainEntity();
            isNew[i] = existing == null;
            if (existing == null) {
                entity.setChainId(chain.getChainId());
                entity.setProjectId(projectId);
            }
            // 2026-09-26 修复：作用域字段始终回填——旧行可能挂在已删除漏洞/异证据上
            // （重扫新建漏洞、evidence 行按 runId 幂等复用），命中旧链行时重指向当前作用域
            entity.setVulnerabilityId(vulnerabilityId);
            entity.setFindingEvidenceId(findingEvidenceId);
            entity.setSinkRef(sinkRef(chain));
            // TODO-153/PR-A：terminal 口径身份键持久化（模型缺失时自愈回填——遗留链归一化兜底）
            entity.setTerminalKey(StringUtils.hasText(chain.getTerminalKey())
                    ? chain.getTerminalKey()
                    : ChainIdentity.terminalKey(chain));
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
            toSave.add(entity);
        }
        List<AuditChainEntity> saved = chainRepository.saveAll(toSave);

        // 4) 边集：新链全量插入；现存链按「证据更全者胜」重写（方案 §4.3）
        List<Object[]> edgeBatch = new ArrayList<Object[]>();
        List<Long> rewriteChainIds = new ArrayList<Long>();
        for (int i = 0; i < saved.size(); i++) {
            AuditChainEntity entity = saved.get(i);
            AuditChain chain = valid.get(i);
            if (isNew[i]) {
                appendEdges(edgeBatch, entity.getId(), chain.getEdges());
                continue;
            }
            List<AuditChainEdgeEntity> current = currentEdgesByChainId.get(entity.getId());
            boolean rewrite = countEvidenceEdges(chain.getEdges())
                    > countEvidenceEdges(toModelEdges(current == null
                            ? Collections.<AuditChainEdgeEntity>emptyList() : current));
            if (rewrite) {
                rewriteChainIds.add(entity.getId());
                appendEdges(edgeBatch, entity.getId(), chain.getEdges());
            }
        }
        if (!rewriteChainIds.isEmpty()) {
            edgeRepository.deleteByChainEntityIdIn(rewriteChainIds);
            edgeRepository.flush();
        }
        batchInsertEdges(edgeBatch);
        return saved;
    }

    private void appendEdges(List<Object[]> edgeBatch, Long chainEntityId, List<AuditChainEdge> edges) {
        if (edges == null || edges.isEmpty()) {
            return;
        }
        int seq = 0;
        for (AuditChainEdge edge : edges) {
            edgeBatch.add(new Object[] {
                    chainEntityId,
                    Integer.valueOf(seq++),
                    ChainNormalizer.canonicalMethodKey(edge.getFrom()),
                    ChainNormalizer.canonicalMethodKey(edge.getTo()),
                    toJson(edge.getFrom()),
                    toJson(edge.getTo()),
                    edge.getKind() == null ? null : edge.getKind().name(),
                    edge.getOrigin() == null ? null : edge.getOrigin().name(),
                    toJson(edge.getEvidence())
            });
        }
    }

    /** JDBC 真批量插入边行（空批次零交互；单事务内与 JPA 写入同连接提交）。 */
    private void batchInsertEdges(List<Object[]> edgeBatch) {
        if (edgeBatch.isEmpty()) {
            return;
        }
        jdbcTemplate.batchUpdate(EDGE_INSERT_SQL, edgeBatch);
    }

    /** P2/TODO-147：批量定位——与原逐链 locate 同口径（evidence→vuln→全局），一次 IN 查询。 */
    private Map<String, AuditChainEntity> locateBatch(Long vulnerabilityId, Long findingEvidenceId,
                                                      List<AuditChain> chains) {
        List<String> chainIds = new ArrayList<String>(chains.size());
        for (AuditChain chain : chains) {
            chainIds.add(chain.getChainId());
        }
        Map<String, AuditChainEntity> byChainId = new LinkedHashMap<String, AuditChainEntity>();
        if (findingEvidenceId != null) {
            for (AuditChainEntity entity : chainRepository
                    .findByFindingEvidenceIdAndChainIdIn(findingEvidenceId, chainIds)) {
                byChainId.putIfAbsent(entity.getChainId(), entity);
            }
        }
        List<String> remaining = new ArrayList<String>();
        for (AuditChain chain : chains) {
            if (!byChainId.containsKey(chain.getChainId())) {
                remaining.add(chain.getChainId());
            }
        }
        if (vulnerabilityId != null && !remaining.isEmpty()) {
            for (AuditChainEntity entity : chainRepository
                    .findByVulnerabilityIdAndChainIdIn(vulnerabilityId, remaining)) {
                byChainId.putIfAbsent(entity.getChainId(), entity);
            }
        } else if (vulnerabilityId == null && findingEvidenceId == null && !remaining.isEmpty()) {
            // 两者皆空才允许全局 chainId 兜底（与原 locate 口径一致）
            for (AuditChain chain : chains) {
                if (byChainId.containsKey(chain.getChainId())) {
                    continue;
                }
                List<AuditChainEntity> globals = chainRepository.findByChainIdOrderByIdAsc(chain.getChainId());
                if (!globals.isEmpty()) {
                    byChainId.put(chain.getChainId(), globals.get(0));
                }
            }
        }
        return byChainId;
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
     * TODO-250 Tier B：等价类成员继承——同 eqClassKey 组内取「有判定」代表，
     * 无判定成员补写继承判定（verdictInherited=true + representativeOf 溯源）。
     * <p>
     * 判定存在性按链身份（chainId 全局取、写入序取尾）判，与 {@link #verdictSummary} 同口径，
     * 避免出现「汇总仍计待处理、继承却跳过」的错位。幂等：成员已有任意判定即跳过；
     * 组内无有判定代表或代表判定不满足 KD4（REFUTED 缺原因/证据）则整组/该成员跳过。
     *
     * @return 继承写落条数（0 = 无可继承）
     */
    @Transactional
    public int inheritWithinEqClass(Long vulnerabilityId, String model) {
        if (vulnerabilityId == null) {
            return 0;
        }
        List<AuditChainEntity> chains = chainRepository.findByVulnerabilityIdOrderByIdAsc(vulnerabilityId);
        if (chains == null || chains.isEmpty()) {
            return 0;
        }
        // 分组：无 eqClassKey 各自成类（S5 口径）——单成员类无代表可继承，直接不参与
        Map<String, List<AuditChainEntity>> groups = new LinkedHashMap<String, List<AuditChainEntity>>();
        for (AuditChainEntity chain : chains) {
            String key = chain.getEqClassKey();
            if (StringUtils.hasText(key)) {
                List<AuditChainEntity> bucket = groups.get(key.trim());
                if (bucket == null) {
                    bucket = new ArrayList<AuditChainEntity>();
                    groups.put(key.trim(), bucket);
                }
                bucket.add(chain);
            }
        }
        int inherited = 0;
        for (List<AuditChainEntity> group : groups.values()) {
            ChainVerdict representative = null;
            String representativeChainId = null;
            List<AuditChainEntity> pending = new ArrayList<AuditChainEntity>();
            for (AuditChainEntity member : group) {
                ChainVerdict latest = latestVerdict(findVerdictsByChainId(member.getChainId()));
                if (latest != null && latest.getVerdict() != null) {
                    if (representative == null) {
                        representative = latest;
                        representativeChainId = member.getChainId();
                    }
                } else {
                    pending.add(member);
                }
            }
            if (representative == null || pending.isEmpty()) {
                continue;
            }
            for (AuditChainEntity member : pending) {
                try {
                    attachVerdict(member.getId(), inheritedVerdict(
                            member.getChainId(), representative, representativeChainId, model));
                    inherited++;
                } catch (IllegalArgumentException e) {
                    // 代表判定不满足 KD4（如历史 REFUTED 缺证据）：该成员跳过，不中断其余继承
                    log.warn("等价类继承写落被校验拒绝（跳过该成员）vulnerabilityId={} chainId={}：{}",
                            vulnerabilityId, member.getChainId(), e.getMessage());
                }
            }
        }
        return inherited;
    }

    /**
     * TODO-250 Tier A：全局零命中证据继承——对本漏洞全部未判定链写落 REFUTED（服务端复验通过后）。
     * <p>
     * KD4（REFUTED 须带原因与证据）在此的证据是「复验产物」：证据引用指向断言中的
     * pattern 与服务端复验标记（file=<closure-verify>），行号留空——读取侧
     * {@code chainEvidenceText} 对空行号只显文件名，语义为「该判定依据是全局检索而非单点 file:line」。
     * 幂等：仅补当前无判定的链（chainId 全局取尾判，与 verdictSummary 同口径）。
     *
     * @param claims   复验通过的断言（调用方保证已整组通过）
     * @param verifiedNote 复验来源说明（如「服务端复验通过 · 共 N 条断言」）
     * @return 继承写落条数
     */
    @Transactional
    public int inheritGlobalRefutation(Long vulnerabilityId,
                                       List<String> claims,
                                       String verifiedNote,
                                       String model) {
        if (vulnerabilityId == null || claims == null || claims.isEmpty()) {
            return 0;
        }
        List<AuditChainEntity> chains = chainRepository.findByVulnerabilityIdOrderByIdAsc(vulnerabilityId);
        if (chains == null || chains.isEmpty()) {
            return 0;
        }
        StringBuilder claimText = new StringBuilder();
        for (String claim : claims) {
            if (claimText.length() > 0) {
                claimText.append("；");
            }
            claimText.append(claim);
        }
        List<EvidenceRef> evidence = new ArrayList<EvidenceRef>();
        evidence.add(EvidenceRef.builder().file("<closure-verify>").build());
        String note = "全局证据继承：" + claimText
                + (StringUtils.hasText(verifiedNote) ? "（" + verifiedNote + "）" : "");
        int inherited = 0;
        for (AuditChainEntity chain : chains) {
            if (latestVerdict(findVerdictsByChainId(chain.getChainId())) != null) {
                continue;
            }
            try {
                attachVerdict(chain.getId(), ChainVerdict.builder()
                        .chainId(chain.getChainId())
                        .verdict(ChainVerdict.Verdict.REFUTED)
                        .refuteReason(ChainVerdict.RefuteReason.OTHER)
                        .evidenceRefs(evidence)
                        .note(note)
                        .model(model)
                        .verdictInherited(Boolean.TRUE)
                        .build());
                inherited++;
            } catch (IllegalArgumentException e) {
                log.warn("全局证据继承写落被校验拒绝（跳过该链）vulnerabilityId={} chainId={}：{}",
                        vulnerabilityId, chain.getChainId(), e.getMessage());
            }
        }
        return inherited;
    }

    /**
     * TODO-250 Tier C：本漏洞下当前无任何判定的链 id 清单（写入序取尾判，与 verdictSummary 同口径）。
     * 供闭环补码轮锁定追问目标链；判定挂在本漏洞链行或同 chainId 的其他链行上都算已判定。
     */
    public List<String> undisposedChainIds(Long vulnerabilityId) {
        List<String> result = new ArrayList<String>();
        if (vulnerabilityId == null) {
            return result;
        }
        List<AuditChainEntity> chains = chainRepository.findByVulnerabilityIdOrderByIdAsc(vulnerabilityId);
        java.util.Set<String> seen = new java.util.HashSet<String>();
        for (AuditChainEntity chain : chains != null ? chains : Collections.<AuditChainEntity>emptyList()) {
            String chainId = chain.getChainId();
            if (chainId == null || chainId.trim().isEmpty() || !seen.add(chainId)) {
                continue;
            }
            if (latestVerdict(findVerdictsByChainId(chainId)) == null) {
                result.add(chainId);
            }
        }
        return result;
    }

    /** 继承判定构造：verdict/原因/证据沿用代表元，note 与 representativeOf 标注来源。 */
    private static ChainVerdict inheritedVerdict(String chainId, ChainVerdict representative,
                                                 String representativeChainId, String model) {
        StringBuilder note = new StringBuilder("等价类继承自 ")
                .append(shortChainId(representativeChainId));
        if (StringUtils.hasText(representative.getNote())) {
            note.append("：").append(representative.getNote());
        }
        return ChainVerdict.builder()
                .chainId(chainId)
                .verdict(representative.getVerdict())
                .refuteReason(representative.getRefuteReason())
                .evidenceRefs(representative.getEvidenceRefs())
                .note(note.toString())
                .model(model)
                .verdictInherited(Boolean.TRUE)
                .representativeOf(representativeChainId)
                .build();
    }

    private static String shortChainId(String chainId) {
        if (chainId == null) {
            return "";
        }
        return chainId.length() <= 12 ? chainId : chainId.substring(0, 12);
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
     * <p>
     * 判定按链身份（chainId）全局取、写入序取尾，与链列表接口（AuditChainViewController#defectChains）
     * 同一口径：判定挂在同 chainId 的另一条链行上时（如项目级链行），这里同样算数。
     * 只查本漏洞链行自己的判定会让汇总显示「待处理」而链列表显示「已否决」。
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
        // 同一 chainId 在本漏洞下只出现一次时无差别；重复出现时也只查一遍
        Map<String, String> latestByChainId = new java.util.HashMap<String, String>();
        for (AuditChainEntity chain : chains) {
            summary.put("total", Integer.valueOf(summary.get("total").intValue() + 1));
            String chainId = chain.getChainId();
            String latest;
            if (chainId != null && !chainId.trim().isEmpty()) {
                latest = latestByChainId.get(chainId);
                if (latest == null && !latestByChainId.containsKey(chainId)) {
                    latest = latestVerdictName(findVerdictsByChainId(chainId));
                    latestByChainId.put(chainId, latest);
                }
            } else {
                // 没有链身份的存量链行：退回按链行 id 查
                latest = latestVerdictNameOfEntities(
                        verdictRepository.findByChainEntityIdOrderByIdAsc(chain.getId()));
            }
            if (latest == null || !summary.containsKey(latest)) {
                summary.put("undisposed", Integer.valueOf(summary.get("undisposed").intValue() + 1));
            } else {
                summary.put(latest, Integer.valueOf(summary.get(latest).intValue() + 1));
            }
        }
        return summary;
    }

    /** 全部判定里写入序最后一条（无判定或判定值为空时返回 null）——TODO-250 继承代表元取用。 */
    private static ChainVerdict latestVerdict(List<ChainVerdict> verdicts) {
        ChainVerdict latest = verdicts != null && !verdicts.isEmpty() ? verdicts.get(verdicts.size() - 1) : null;
        return latest != null && latest.getVerdict() != null ? latest : null;
    }

    /** 全部判定里写入序最后一条的判定名（无判定或判定名为空时返回 null）。 */
    private static String latestVerdictName(List<ChainVerdict> verdicts) {
        if (verdicts == null || verdicts.isEmpty()) {
            return null;
        }
        ChainVerdict latest = verdicts.get(verdicts.size() - 1);
        return latest != null && latest.getVerdict() != null ? latest.getVerdict().name() : null;
    }

    private static String latestVerdictNameOfEntities(List<AuditChainVerdictEntity> verdicts) {
        if (verdicts == null || verdicts.isEmpty()) {
            return null;
        }
        AuditChainVerdictEntity latest = verdicts.get(verdicts.size() - 1);
        return latest != null ? latest.getVerdict() : null;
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

    private List<AuditChain> toModels(List<AuditChainEntity> entities) {
        List<AuditChain> models = new ArrayList<AuditChain>(entities.size());
        for (AuditChainEntity entity : entities) {
            AuditChain chain = new AuditChain();
            chain.setChainId(entity.getChainId());
            chain.setVulnerabilityId(entity.getVulnerabilityId());
            chain.setTerminalKey(entity.getTerminalKey());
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
