package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.analysis.DiscoverySources;
import com.codeaudit.code_audit_backend.model.AuditChainEntity;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditChainRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * 跨引擎发现合并（TODO-159 / A1，P1 两条发现路径分治）。
 * <p>
 * 与 {@link FindingMergeService}（扫描行 → 项目台账 ProjectFinding 的指纹生命周期合并）正交：
 * 本服务处理 <b>同一张 vulnerabilities 表内 SAST 与 LLM 双源同 sink 行的收敛</b>。
 * <ul>
 *   <li>合并条件（保守）：同项目同 sinkRef（file#method）且 <b>同 chainId</b> → 合并（HYBRID）；
 *       双方均无链时按 file+line+method 精确相等兜底；同 sink 不同链 → VARIANT_OF（保留两行，仅折叠展示）；</li>
 *   <li>INV-A1：HYBRID 只能由本服务写入；引擎/派生点仍只产 SAST/LLM；</li>
 *   <li>INV-A6：幂等——同输入重复合并，行数与指纹集不变；<b>绝不物理删除行</b>
 *       （TODO-153 教训：删行会孤儿化 audit_chain.vulnerability_id 关联）；被合并行原样保留，
 *       主行证据信封记 crossStreamMerge 指针（行号/指纹/来源），证据本体仍在被合并行上可追溯；</li>
 *   <li>回滚：关 {@code ai.audit.cross-stream-merge-enabled} 即停写入与列表折叠，HYBRID 行保留只展示。</li>
 * </ul>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class CrossStreamMergeService {

    private final VulnerabilityRepository vulnerabilityRepository;
    private final AuditChainRepository auditChainRepository;
    private final ObjectMapper objectMapper;

    @Value("${ai.audit.cross-stream-merge-enabled:false}")
    private boolean enabled;

    public boolean isEnabled() {
        return enabled;
    }

    // ------------------------------------------------------------------ 视图模型

    /** 已合并组：主行（HYBRID）+ 被合并行（保留但列表折叠）。 */
    public static class MergedGroup {
        private final Long primaryId;
        private final List<Long> secondaryIds;
        private final Set<String> sources;

        MergedGroup(Long primaryId, List<Long> secondaryIds, Set<String> sources) {
            this.primaryId = primaryId;
            this.secondaryIds = Collections.unmodifiableList(new ArrayList<>(secondaryIds));
            this.sources = Collections.unmodifiableSet(new LinkedHashSet<>(sources));
        }

        public Long getPrimaryId() {
            return primaryId;
        }

        public List<Long> getSecondaryIds() {
            return secondaryIds;
        }

        public Set<String> getSources() {
            return sources;
        }
    }

    /** VARIANT_OF 组：同 sink 不同链——不合并不折叠，仅锚行挂变体数供展示。 */
    public static class VariantGroup {
        private final Long anchorId;
        private final List<Long> memberIds;
        private final Set<String> sources;

        VariantGroup(Long anchorId, List<Long> memberIds, Set<String> sources) {
            this.anchorId = anchorId;
            this.memberIds = Collections.unmodifiableList(new ArrayList<>(memberIds));
            this.sources = Collections.unmodifiableSet(new LinkedHashSet<>(sources));
        }

        public Long getAnchorId() {
            return anchorId;
        }

        public List<Long> getMemberIds() {
            return memberIds;
        }

        public Set<String> getSources() {
            return sources;
        }
    }

    /** 项目级合并视图：分组是行数据的纯函数（写入与查询两侧同口径，幂等前提）。 */
    public static class MergeView {
        private final List<MergedGroup> mergedGroups;
        private final List<VariantGroup> variantGroups;
        private final Map<Long, String> resolvedSourceById;
        private final List<ConflictGroup> conflictGroups;

        MergeView(List<MergedGroup> mergedGroups,
                  List<VariantGroup> variantGroups,
                  Map<Long, String> resolvedSourceById) {
            this(mergedGroups, variantGroups, resolvedSourceById,
                    Collections.<ConflictGroup>emptyList());
        }

        MergeView(List<MergedGroup> mergedGroups,
                  List<VariantGroup> variantGroups,
                  Map<Long, String> resolvedSourceById,
                  List<ConflictGroup> conflictGroups) {
            this.mergedGroups = mergedGroups;
            this.variantGroups = variantGroups;
            this.resolvedSourceById = resolvedSourceById;
            this.conflictGroups = conflictGroups == null
                    ? Collections.<ConflictGroup>emptyList()
                    : Collections.unmodifiableList(new ArrayList<>(conflictGroups));
        }

        public List<MergedGroup> getMergedGroups() {
            return mergedGroups;
        }

        public List<VariantGroup> getVariantGroups() {
            return variantGroups;
        }

        /** A5：同 sink 一报一否的立场冲突组（派生、实时重算、不自动否决）。 */
        public List<ConflictGroup> getConflictGroups() {
            return conflictGroups;
        }

        /** 组来源解析结果（含未入组行，空→SAST 口径）。 */
        public Map<Long, String> getResolvedSourceById() {
            return resolvedSourceById;
        }

        /** 折叠映射：被合并行 id → 主行 id（列表/导出用）。 */
        public Map<Long, Long> collapseMapping() {
            Map<Long, Long> mapping = new HashMap<Long, Long>();
            for (MergedGroup group : mergedGroups) {
                for (Long secondaryId : group.getSecondaryIds()) {
                    mapping.put(secondaryId, group.getPrimaryId());
                }
            }
            return mapping;
        }

        /** 主行 id → 合并来源数（HYBRID 展示徽标用，含主行自身）。 */
        public Map<Long, Integer> mergedSourceCountByPrimary() {
            Map<Long, Integer> counts = new HashMap<Long, Integer>();
            for (MergedGroup group : mergedGroups) {
                counts.put(group.getPrimaryId(), group.getSources().size());
            }
            return counts;
        }

        /** 锚行 id → 变体行数（VARIANT_OF 徽标用，不含锚行）。 */
        public Map<Long, Integer> variantCountByAnchor() {
            Map<Long, Integer> counts = new HashMap<Long, Integer>();
            for (VariantGroup group : variantGroups) {
                counts.put(group.getAnchorId(), group.getMemberIds().size());
            }
            return counts;
        }

        public boolean isEmpty() {
            return mergedGroups.isEmpty() && variantGroups.isEmpty();
        }
    }

    /** 合并执行结果（触发端点/日志口径）。 */
    public static class MergeResult {
        private final boolean enabled;
        private final int mergedGroups;
        private final int hybridRowsWritten;
        private final int evidenceEntriesAppended;
        private final int variantGroups;
        private final int conflictGroups;

        MergeResult(boolean enabled, int mergedGroups, int hybridRowsWritten,
                    int evidenceEntriesAppended, int variantGroups) {
            this(enabled, mergedGroups, hybridRowsWritten, evidenceEntriesAppended, variantGroups, 0);
        }

        MergeResult(boolean enabled, int mergedGroups, int hybridRowsWritten,
                    int evidenceEntriesAppended, int variantGroups, int conflictGroups) {
            this.enabled = enabled;
            this.mergedGroups = mergedGroups;
            this.hybridRowsWritten = hybridRowsWritten;
            this.evidenceEntriesAppended = evidenceEntriesAppended;
            this.variantGroups = variantGroups;
            this.conflictGroups = conflictGroups;
        }

        public static MergeResult disabled() {
            return new MergeResult(false, 0, 0, 0, 0, 0);
        }

        public boolean isEnabled() {
            return enabled;
        }

        public int getMergedGroups() {
            return mergedGroups;
        }

        public int getHybridRowsWritten() {
            return hybridRowsWritten;
        }

        public int getEvidenceEntriesAppended() {
            return evidenceEntriesAppended;
        }

        public int getVariantGroups() {
            return variantGroups;
        }

        /** A5：本次合并视图中的立场冲突组数（冻结传播、进人工队列）。 */
        public int getConflictGroups() {
            return conflictGroups;
        }
    }

    // ------------------------------------------------- 冲突队列（A5/TODO-163 方向三）

    /** 行立场：报（正向命中/确认）= POSITIVE，否（否定结论/否定判定）= NEGATIVE，未定 = UNSET。 */
    enum RowStance {
        POSITIVE, NEGATIVE, UNSET
    }

    /**
     * A5/TODO-163：同 sink 跨源组的立场冲突（一报一否）。
     * <p>冲突**不自动否决/不自动确认**——组内双方立场与理由原样保留，进人工复核队列
     * （{@code GET /api/ai-audit/cross-stream-merge/conflicts/{projectId}} 派生视图，
     * 随行状态实时重算）；写入侧仅冻结该组的双轨结论传播（见 mergeProject）。</p>
     */
    public static class ConflictGroup {
        private final Long anchorId;
        private final List<Long> memberIds;
        private final Map<Long, String> stanceById;

        ConflictGroup(Long anchorId, List<Long> memberIds, Map<Long, String> stanceById) {
            this.anchorId = anchorId;
            this.memberIds = Collections.unmodifiableList(new ArrayList<>(memberIds));
            this.stanceById = Collections.unmodifiableMap(new HashMap<>(stanceById));
        }

        public Long getAnchorId() {
            return anchorId;
        }

        public List<Long> getMemberIds() {
            return memberIds;
        }

        /** 行 id → 立场（POSITIVE/NEGATIVE，冲突组内不含 UNSET 行）。 */
        public Map<Long, String> getStanceById() {
            return stanceById;
        }
    }

    /**
     * 行立场解析（A5 口径）：AI 结论优先（终局极性，经 AiAuditAnswerParser 权威判定），
     * 无结论回退 proofStatus（命中即报：PROVEN/CANDIDATE=报；SANITIZED/NOT_REACHABLE=否；
     * 空/INCONCLUSIVE=未定——未定不构成冲突，需人工复核不算否定）。
     */
    static RowStance stanceOf(Vulnerability row) {
        if (row == null) {
            return RowStance.UNSET;
        }
        String conclusion = row.getAiAuditConclusion();
        if (conclusion != null && !conclusion.trim().isEmpty()) {
            switch (com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser
                    .conclusionPolarity(conclusion)) {
                case POSITIVE:
                    return RowStance.POSITIVE;
                case NEGATIVE:
                    return RowStance.NEGATIVE;
                default:
                    return RowStance.UNSET;
            }
        }
        String proof = row.getProofStatus();
        if ("SANITIZED".equalsIgnoreCase(proof) || "NOT_REACHABLE".equalsIgnoreCase(proof)) {
            return RowStance.NEGATIVE;
        }
        if ("PROVEN".equalsIgnoreCase(proof) || "CANDIDATE".equalsIgnoreCase(proof)) {
            return RowStance.POSITIVE;
        }
        return RowStance.UNSET;
    }

    // ------------------------------------------------------------------ 分组计算（纯读）

    /**
     * 计算项目合并视图。分组确定性：同输入同输出（写入与查询两侧共用，INV-A6 前提）。
     * 主行选择稳定：已有 HYBRID 行（id 最小）→ SAST 来源行（id 最小）→ id 最小行。
     */
    public MergeView computeMergeView(Long projectId) {
        if (projectId == null) {
            return new MergeView(Collections.<MergedGroup>emptyList(),
                    Collections.<VariantGroup>emptyList(), Collections.<Long, String>emptyMap());
        }
        List<Vulnerability> rows = loadMergeableRows(projectId);
        Map<Long, Set<String>> chainIdsByRow = loadChainIdsByRow(projectId);

        Map<Long, String> resolvedSourceById = new HashMap<Long, String>();
        Map<String, List<Vulnerability>> bySink = new LinkedHashMap<String, List<Vulnerability>>();
        for (Vulnerability row : rows) {
            resolvedSourceById.put(row.getId(), DiscoverySources.resolve(row.getDiscoverySource()));
            String sinkKey = sinkKey(row);
            if (sinkKey != null) {
                List<Vulnerability> group = bySink.get(sinkKey);
                if (group == null) {
                    group = new ArrayList<Vulnerability>();
                    bySink.put(sinkKey, group);
                }
                group.add(row);
            }
        }

        List<MergedGroup> mergedGroups = new ArrayList<MergedGroup>();
        List<VariantGroup> variantGroups = new ArrayList<VariantGroup>();
        List<ConflictGroup> conflictGroups = new ArrayList<ConflictGroup>();
        for (List<Vulnerability> group : bySink.values()) {
            if (group.size() < 2) {
                continue;
            }
            Set<String> sources = new LinkedHashSet<String>();
            for (Vulnerability row : group) {
                sources.add(resolvedSourceById.get(row.getId()));
            }
            // 同源组交给既有指纹去重（FindingMergeService），跨引擎才收敛
            if (sources.size() < 2) {
                continue;
            }
            List<Vulnerability> ordered = new ArrayList<Vulnerability>(group);
            ordered.sort((a, b) -> Long.compare(a.getId(), b.getId()));
            Vulnerability primary = pickPrimary(ordered, resolvedSourceById);

            List<Long> mergedSecondaryIds = new ArrayList<Long>();
            List<Long> variantMemberIds = new ArrayList<Long>();
            Set<String> primaryChains = chainIdsByRow.containsKey(primary.getId())
                    ? chainIdsByRow.get(primary.getId())
                    : Collections.<String>emptySet();
            for (Vulnerability other : ordered) {
                if (other.getId().equals(primary.getId())) {
                    continue;
                }
                if (sharesChain(primaryChains, chainIdsByRow.get(other.getId()))
                        || chainlessSameLocation(primary, other, primaryChains, chainIdsByRow.get(other.getId()))) {
                    mergedSecondaryIds.add(other.getId());
                } else {
                    variantMemberIds.add(other.getId());
                }
            }
            if (!mergedSecondaryIds.isEmpty()) {
                Set<String> mergedSources = new LinkedHashSet<String>();
                mergedSources.add(resolvedSourceById.get(primary.getId()));
                for (Long id : mergedSecondaryIds) {
                    mergedSources.add(resolvedSourceById.get(id));
                }
                mergedGroups.add(new MergedGroup(primary.getId(), mergedSecondaryIds, mergedSources));
            }
            if (!variantMemberIds.isEmpty()) {
                variantGroups.add(new VariantGroup(primary.getId(), variantMemberIds, sources));
            }
            // A5/TODO-163：同 sink 跨源组立场冲突（一报一否）——不问链配对（sink 级矛盾），
            // UNSET 行不参与；冲突组保留双方立场进人工队列，不自动否决/确认
            Map<Long, String> stances = new LinkedHashMap<Long, String>();
            boolean hasPositive = false;
            boolean hasNegative = false;
            for (Vulnerability row : ordered) {
                RowStance stance = stanceOf(row);
                if (stance == RowStance.POSITIVE) {
                    hasPositive = true;
                    stances.put(row.getId(), "POSITIVE");
                } else if (stance == RowStance.NEGATIVE) {
                    hasNegative = true;
                    stances.put(row.getId(), "NEGATIVE");
                }
            }
            if (hasPositive && hasNegative) {
                List<Long> members = new ArrayList<Long>(stances.keySet());
                conflictGroups.add(new ConflictGroup(primary.getId(), members, stances));
            }
        }
        return new MergeView(mergedGroups, variantGroups, resolvedSourceById, conflictGroups);
    }

    // ------------------------------------------------------------------ 合并写入（幂等，不删行）

    /**
     * 执行项目合并写入：主行标 HYBRID + 证据信封并入 crossStreamMerge 指针（去重追加）。
     * 幂等（INV-A6）：重跑不改行数、不重复追加、指纹集不变；被合并行原样保留。
     */
    @Transactional
    public MergeResult mergeProject(Long projectId) {
        if (!enabled) {
            return MergeResult.disabled();
        }
        MergeView view = computeMergeView(projectId);
        if (view.isEmpty()) {
            return new MergeResult(true, 0, 0, 0, view.getVariantGroups().size(),
                    view.getConflictGroups().size());
        }
        Map<Long, Vulnerability> rowById = new HashMap<Long, Vulnerability>();
        for (Vulnerability row : loadMergeableRows(projectId)) {
            rowById.put(row.getId(), row);
        }
        int hybridWritten = 0;
        int entriesAppended = 0;
        // A5/TODO-163：冲突组（一报一否）冻结双轨结论传播——冲突不自动否决，也不自动确认，
        // 双方立场原样保留进人工队列（GET conflicts 端点），证据指针照常并入
        Set<Long> conflictAnchors = new HashSet<Long>();
        for (ConflictGroup conflict : view.getConflictGroups()) {
            conflictAnchors.add(conflict.getAnchorId());
        }
        for (MergedGroup group : view.getMergedGroups()) {
            Vulnerability primary = rowById.get(group.getPrimaryId());
            if (primary == null) {
                continue;
            }
            boolean changed = false;
            if (!DiscoverySources.HYBRID.equals(DiscoverySources.resolve(primary.getDiscoverySource()))) {
                primary.setDiscoverySource(DiscoverySources.HYBRID);
                changed = true;
                hybridWritten++;
            }
            if (conflictAnchors.contains(primary.getId())) {
                log.info("[CrossStreamMerge] 冲突组冻结双轨结论传播（进人工队列）: primary={} members={}",
                        primary.getId(), group.getSecondaryIds());
            }
            // 双轨结论传播（2026-11-01）：巡检（LLM）行已确认且 SAST/HYBRID 行是复核或空 →
            // 传播巡检确认结论到主行（操作员看到的是确认状态而非卡在复核）；
            // A5：冲突组跳过（一报一否时任何方向的传播都等于替人工裁决）
            boolean conflictFrozen = conflictAnchors.contains(primary.getId());
            String primaryConcl = primary.getAiAuditConclusion();
            boolean primaryNeedsUpgrade = !conflictFrozen
                    && (primaryConcl == null || primaryConcl.trim().isEmpty()
                    || primaryConcl.contains("复核") || primaryConcl.contains("review"));
            // 结论传播的来源行：随结论一起记进主行证据信封（crossStreamMerge.conclusionSourceId）。
            // 列表里被合并行折叠进主行，读侧据此把来源行的请求包带到主行——结论与包同源同走。
            Long conclusionSourceId = null;
            if (primaryNeedsUpgrade) {
                for (Long secondaryId : group.getSecondaryIds()) {
                    Vulnerability secondary = rowById.get(secondaryId);
                    if (secondary == null) continue;
                    String secondaryConcl = secondary.getAiAuditConclusion();
                    if (secondaryConcl != null && secondaryConcl.contains("存在漏洞")) {
                        primary.setAiAuditConclusion(
                                secondaryConcl + "（双轨合流：SAST 与巡检同 sink 收敛）");
                        changed = true;
                        conclusionSourceId = secondaryId;
                        log.info("[CrossStreamMerge] 双轨结论传播: {} ← secondary #{} {} 的确认结论",
                                primary.getId(), secondaryId, secondaryConcl);
                        break;
                    }
                }
            }
            List<Long> missing = new ArrayList<Long>();
            for (Long secondaryId : group.getSecondaryIds()) {
                if (!hasMergeEntry(primary.getCallGraph(), secondaryId)) {
                    missing.add(secondaryId);
                }
            }
            if (!missing.isEmpty() || conclusionSourceId != null) {
                String updated = appendMergeEntries(primary.getCallGraph(), rowById, missing,
                        view.getResolvedSourceById(), conclusionSourceId);
                if (updated != null) {
                    primary.setCallGraph(updated);
                    changed = true;
                    entriesAppended += missing.size();
                }
            }
            if (changed) {
                vulnerabilityRepository.save(primary);
            }
        }
        log.info("Cross-stream merge projectId={} mergedGroups={} hybridWritten={} entriesAppended={} variantGroups={}",
                projectId, view.getMergedGroups().size(), hybridWritten, entriesAppended,
                view.getVariantGroups().size());
        return new MergeResult(true, view.getMergedGroups().size(), hybridWritten, entriesAppended,
                view.getVariantGroups().size(), view.getConflictGroups().size());
    }

    // ------------------------------------------------------------------ 内部

    /** SCA 行与无 file/method 行不参与跨引擎合并（SCA 走组件指纹体系，语义不同）。 */
    private List<Vulnerability> loadMergeableRows(Long projectId) {
        List<Vulnerability> rows = new ArrayList<Vulnerability>();
        for (Vulnerability row : vulnerabilityRepository.findByProjectId(projectId)) {
            if (row == null || row.getId() == null) {
                continue;
            }
            if ("SCA".equalsIgnoreCase(StringUtils.hasText(row.getType()) ? row.getType() : "")) {
                continue;
            }
            rows.add(row);
        }
        return rows;
    }

    private Map<Long, Set<String>> loadChainIdsByRow(Long projectId) {
        Map<Long, Set<String>> byRow = new HashMap<Long, Set<String>>();
        for (AuditChainEntity chain : auditChainRepository.findByProjectIdOrderByIdAsc(projectId)) {
            if (chain == null || chain.getVulnerabilityId() == null
                    || !StringUtils.hasText(chain.getChainId())) {
                continue;
            }
            Set<String> ids = byRow.get(chain.getVulnerabilityId());
            if (ids == null) {
                ids = new HashSet<String>();
                byRow.put(chain.getVulnerabilityId(), ids);
            }
            ids.add(chain.getChainId());
        }
        return byRow;
    }

    /**
     * 分组键：有 method 行按 file#method（链配对 + VARIANT_OF 语义）；
     * 无 method 行（配置/资源类发现，如 yml 密钥）按 file#line + CFG 标记——
     * 同位置双源直接兜底合并，同文件不同行是不同漏洞（不做变体分组）。
     * file 缺失不参与跨引擎合并。
     */
    private static String sinkKey(Vulnerability row) {
        if (!StringUtils.hasText(row.getFile())) {
            return null;
        }
        if (StringUtils.hasText(row.getMethodName())) {
            return normalizePath(row.getFile()) + "#" + row.getMethodName().trim();
        }
        if (StringUtils.hasText(row.getLine())) {
            return normalizePath(row.getFile()) + "#L" + row.getLine().trim() + "#CFG";
        }
        return null;
    }

    private static String normalizePath(String file) {
        return file.trim().replace('\\', '/');
    }

    private static Vulnerability pickPrimary(List<Vulnerability> orderedById,
                                             Map<Long, String> resolvedSourceById) {
        Vulnerability sastOrHybrid = null;
        for (Vulnerability row : orderedById) {
            String source = resolvedSourceById.get(row.getId());
            if (DiscoverySources.HYBRID.equals(source)) {
                return row;
            }
            if (DiscoverySources.SAST.equals(source) && sastOrHybrid == null) {
                sastOrHybrid = row;
            }
        }
        return sastOrHybrid != null ? sastOrHybrid : orderedById.get(0);
    }

    private static boolean sharesChain(Set<String> primaryChains, Set<String> otherChains) {
        if (primaryChains == null || primaryChains.isEmpty()
                || otherChains == null || otherChains.isEmpty()) {
            return false;
        }
        for (String chainId : otherChains) {
            if (primaryChains.contains(chainId)) {
                return true;
            }
        }
        return false;
    }

    /** 无链兜底：双方都无链且 file+line+method 精确相等（A1 方案"无链按 file+line+sink 指纹合并"）。 */
    private static boolean chainlessSameLocation(Vulnerability primary, Vulnerability other,
                                                 Set<String> primaryChains, Set<String> otherChains) {
        if ((primaryChains != null && !primaryChains.isEmpty())
                || (otherChains != null && !otherChains.isEmpty())) {
            return false;
        }
        return equalsTrimmed(primary.getFile(), other.getFile())
                && equalsTrimmed(primary.getLine(), other.getLine())
                && equalsTrimmed(primary.getMethodName(), other.getMethodName());
    }

    /** null==null 视为相等（配置类发现 methodName 双空是同位置，不是不匹配）。 */
    private static boolean equalsTrimmed(String a, String b) {
        String left = a == null ? null : a.trim();
        String right = b == null ? null : b.trim();
        return left == null ? right == null : left.equals(right);
    }

    /** 证据信封中是否已记录该被合并行（幂等去重键=行 id）。 */
    private boolean hasMergeEntry(String callGraphJson, Long secondaryId) {
        try {
            JsonNode root = parseEnvelope(callGraphJson);
            if (root == null) {
                return false;
            }
            JsonNode entries = root.path("crossStreamMerge").path("entries");
            if (!entries.isArray()) {
                return false;
            }
            for (JsonNode entry : entries) {
                if (entry.path("vulnerabilityId").asLong(-1L) == secondaryId.longValue()) {
                    return true;
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 向主行证据信封追加 crossStreamMerge 指针（非破坏：只增不改既有键）。
     * 信封不可解析（遗留自由文本）时跳过追加并告警——HYBRID 标记照写，证据本体在被合并行上不丢。
     *
     * @param conclusionSourceId 本轮结论传播的来源行 id；非空时写入
     *        {@code crossStreamMerge.conclusionSourceId}（为空不动既有值——重跑幂等，INV-A6）
     */
    private String appendMergeEntries(String callGraphJson,
                                      Map<Long, Vulnerability> rowById,
                                      List<Long> secondaryIds,
                                      Map<Long, String> resolvedSourceById,
                                      Long conclusionSourceId) {
        try {
            ObjectNode root;
            if (!StringUtils.hasText(callGraphJson)) {
                root = objectMapper.createObjectNode();
                root.put("schemaVersion", "finding-evidence/v1");
            } else {
                JsonNode parsed = objectMapper.readTree(callGraphJson);
                if (parsed == null || !parsed.isObject()) {
                    log.warn("跨引擎合并证据追加跳过：主行证据信封不是 JSON 对象（保留原样），secondaryIds={}",
                            secondaryIds);
                    return null;
                }
                root = (ObjectNode) parsed;
            }
            ObjectNode merge = (ObjectNode) root.get("crossStreamMerge");
            if (merge == null) {
                merge = objectMapper.createObjectNode();
                root.set("crossStreamMerge", merge);
            }
            merge.put("version", 1);
            ArrayNode entries = (ArrayNode) merge.get("entries");
            if (entries == null) {
                entries = objectMapper.createArrayNode();
                merge.set("entries", entries);
            }
            String mergedAt = java.time.LocalDateTime.now().toString();
            for (Long secondaryId : secondaryIds) {
                Vulnerability secondary = rowById.get(secondaryId);
                if (secondary == null) {
                    continue;
                }
                ObjectNode entry = objectMapper.createObjectNode();
                entry.put("vulnerabilityId", secondaryId.longValue());
                entry.put("discoverySource", resolvedSourceById.get(secondaryId));
                entry.put("findingFingerprint", defaultText(secondary.getFindingFingerprint()));
                entry.put("file", defaultText(secondary.getFile()));
                entry.put("line", defaultText(secondary.getLine()));
                entry.put("methodName", defaultText(secondary.getMethodName()));
                entry.put("mergedAt", mergedAt);
                entries.add(entry);
            }
            if (conclusionSourceId != null) {
                merge.put("conclusionSourceId", conclusionSourceId.longValue());
            }
            merge.put("updatedAt", mergedAt);
            return objectMapper.writeValueAsString(root);
        } catch (Exception e) {
            log.warn("跨引擎合并证据追加失败（保留原样）：{}", e.getMessage());
            return null;
        }
    }

    private JsonNode parseEnvelope(String callGraphJson) {
        if (!StringUtils.hasText(callGraphJson)) {
            return null;
        }
        try {
            return objectMapper.readTree(callGraphJson);
        } catch (Exception e) {
            return null;
        }
    }

    private static String defaultText(String value) {
        return StringUtils.hasText(value) ? value : "";
    }

    /** 按来源统计（bySource 口径，报告/基准复用）：返回排序稳定的 TreeMap。 */
    public Map<String, Long> countBySource(Long projectId) {
        Map<String, Long> counts = new TreeMap<String, Long>();
        for (Vulnerability row : loadMergeableRows(projectId)) {
            String source = DiscoverySources.resolve(row.getDiscoverySource());
            Long current = counts.get(source);
            counts.put(source, current == null ? 1L : current + 1L);
        }
        return counts;
    }
}
