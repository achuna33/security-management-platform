package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.repository.VulnerabilityAuditPathRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 派生链路入口一致性存量修复（AVUL-SAST-00022004 复发形态整改 W3）。
 *
 * <p>背景：组键入口锚化（W1）与派生入口守门（W2）生效前，语义分组曾把「链截断到 Service 层、
 * 真实入口不同」的链路折叠进同一组，代表会话 POC 经派生回填复制给不同 Controller 入口的成员
 * （avatar 链打出 upload 路由）；增量扫描克隆又把错误聚合带进新扫描行。本服务按项目清点并
 * 修复两类存量：</p>
 * <ol>
 *   <li>派生成员路径行：代表行缺失（孤儿），或成员/代表入口锚可解析且不一致 →
 *       {@link VulnerabilityAuditPathService#resetPathForReaudit}（回 pending，下次批量重审
 *       各自开会话拿自己的 POC）；任一方锚不可解析（入口事实不可得）→ 不裁决跳过；</li>
 *   <li>克隆聚合漏洞行：聚合 JSON 的 {@code pathResults[].vulnerabilityId ≠ 本行 id}
 *       （跨行嵌入 = 增量克隆产物，聚合与请求包整体不可信）→ 清空 ai_audit_result/结论回未审。</li>
 * </ol>
 *
 * <p>缺省 dryRun 只出清单不写库（对齐 {@code FindingEvidenceRepairService} 口径）；
 * 上限保护：路径行/漏洞行各自 500，超限标 truncated 防误伤全库。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class DerivedEntryRepairService {

    /** 单次处理上限：超限标 truncated（先清点后分批，防一次扫全库）。 */
    static final int SCAN_LIMIT = 500;

    private final VulnerabilityAuditPathRepository pathRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final VulnerabilityAuditPathService pathService;
    private final VulnerabilityService vulnerabilityService;
    private final ChainEntryAnchorResolver entryAnchorResolver;
    private final CallChainCodeExtractor callChainCodeExtractor;

    /** 修复报告；dryRun 时各清单为「将修复」项（不落执行计数）。 */
    @Getter
    public static final class RepairReport {
        private final boolean dryRun;
        private final long projectId;
        /** 派生成员行扫描数（derived_from 非空且 active）。 */
        private final int scannedDerivedPaths;
        /** 扫描的漏洞行数（ai_audit_result 非空）。 */
        private final int scannedVulnRows;
        /** 超过上限被截断（清单不完整，需分批处理）。 */
        private final boolean truncated;
        /** 入口锚不一致的派生成员行。 */
        private final List<PathFinding> entryMismatchPaths;
        /** 派生来源行已不存在的孤儿成员行。 */
        private final List<PathFinding> orphanDerivedPaths;
        /** 聚合内嵌他行路径（克隆产物）的漏洞行。 */
        private final List<AggregateFinding> cloneAggregates;
        /** 实际重置的路径行数（dryRun=false）。 */
        private final int resetPaths;
        /** 实际清空聚合的漏洞行数（dryRun=false）。 */
        private final int clearedAggregates;

        public RepairReport(boolean dryRun, long projectId, int scannedDerivedPaths,
                            int scannedVulnRows, boolean truncated,
                            List<PathFinding> entryMismatchPaths,
                            List<PathFinding> orphanDerivedPaths,
                            List<AggregateFinding> cloneAggregates,
                            int resetPaths, int clearedAggregates) {
            this.dryRun = dryRun;
            this.projectId = projectId;
            this.scannedDerivedPaths = scannedDerivedPaths;
            this.scannedVulnRows = scannedVulnRows;
            this.truncated = truncated;
            this.entryMismatchPaths = entryMismatchPaths;
            this.orphanDerivedPaths = orphanDerivedPaths;
            this.cloneAggregates = cloneAggregates;
            this.resetPaths = resetPaths;
            this.clearedAggregates = clearedAggregates;
        }
    }

    /** 派生成员行发现项：pathId + 代表 pathId + 原因码 + 锚明细。 */
    @Getter
    public static final class PathFinding {
        private final long pathId;
        private final long vulnerabilityId;
        private final Long representativePathId;
        private final String reason;
        private final String memberAnchor;
        private final String representativeAnchor;

        public PathFinding(long pathId, long vulnerabilityId, Long representativePathId,
                           String reason, String memberAnchor, String representativeAnchor) {
            this.pathId = pathId;
            this.vulnerabilityId = vulnerabilityId;
            this.representativePathId = representativePathId;
            this.reason = reason;
            this.memberAnchor = memberAnchor;
            this.representativeAnchor = representativeAnchor;
        }
    }

    /** 克隆聚合漏洞行发现项：vulnId + 聚合内嵌的他行 vulnerabilityId 集合。 */
    @Getter
    public static final class AggregateFinding {
        private final long vulnerabilityId;
        private final Set<Long> foreignEmbeddedVulnIds;

        public AggregateFinding(long vulnerabilityId, Set<Long> foreignEmbeddedVulnIds) {
            this.vulnerabilityId = vulnerabilityId;
            this.foreignEmbeddedVulnIds = foreignEmbeddedVulnIds;
        }
    }

    public RepairReport repair(Long projectId, boolean dryRun) {
        List<PathFinding> mismatches = new ArrayList<PathFinding>();
        List<PathFinding> orphans = new ArrayList<PathFinding>();
        List<AggregateFinding> cloneAggregates = new ArrayList<AggregateFinding>();
        boolean truncated = false;

        // ① 派生成员路径行：孤儿代表 / 入口锚不一致
        List<VulnerabilityAuditPath> derivedRows =
                pathRepository.findByProjectIdAndActiveTrueAndDerivedFromIsNotNull(projectId);
        int scannedDerived = 0;
        for (VulnerabilityAuditPath row : derivedRows) {
            if (scannedDerived >= SCAN_LIMIT) {
                truncated = true;
                break;
            }
            scannedDerived++;
            Long repId = row.getDerivedFrom();
            VulnerabilityAuditPath rep = repId != null ? pathService.findPath(repId) : null;
            if (rep == null) {
                orphans.add(new PathFinding(row.getId(), nz(row.getVulnerabilityId()), repId,
                        "ORPHAN_REPRESENTATIVE", null, null));
                continue;
            }
            // 入口事实不可得（清单空/服务缺席/开关关）→ 无事实不裁决，跳过（诚实面）
            if (!entryAnchorResolver.entryFactsAvailable(projectId)) {
                continue;
            }
            String memberAnchor = entryAnchorResolver.entryAnchorOf(
                    projectId, parseChainNodes(row.getCallGraphJson()));
            String repAnchor = entryAnchorResolver.entryAnchorOf(
                    projectId, parseChainNodes(rep.getCallGraphJson()));
            // 双方锚都可解析且不同才裁决；任一方不可解析（截断链）不误拦
            if (memberAnchor != null && repAnchor != null && !memberAnchor.equals(repAnchor)) {
                mismatches.add(new PathFinding(row.getId(), nz(row.getVulnerabilityId()), repId,
                        "ENTRY_MISMATCH", memberAnchor, repAnchor));
            }
        }

        // ② 克隆聚合漏洞行：pathResults[].vulnerabilityId ≠ 本行 id
        int scannedVulns = 0;
        for (Vulnerability vuln : vulnerabilityRepository.findByProjectId(projectId)) {
            if (vuln == null || vuln.getId() == null || !StringUtils.hasText(vuln.getAiAuditResult())) {
                continue;
            }
            if (scannedVulns >= SCAN_LIMIT) {
                truncated = true;
                break;
            }
            scannedVulns++;
            Set<Long> foreign = foreignEmbeddedVulnIds(vuln.getId(), vuln.getAiAuditResult());
            if (!foreign.isEmpty()) {
                cloneAggregates.add(new AggregateFinding(vuln.getId(), foreign));
            }
        }

        int resetCount = 0;
        int clearCount = 0;
        if (!dryRun) {
            for (PathFinding finding : orphans) {
                resetPath(finding.getPathId(), projectId, "ORPHAN_REPRESENTATIVE");
                resetCount++;
            }
            for (PathFinding finding : mismatches) {
                resetPath(finding.getPathId(), projectId, "ENTRY_MISMATCH");
                resetCount++;
            }
            for (AggregateFinding finding : cloneAggregates) {
                try {
                    // 清空回未审（结果/结论/模型快照置空），下次批量重审按链路各自开会话再生
                    vulnerabilityService.saveVulnerabilityAiAuditResult(
                            finding.getVulnerabilityId(), null, null, null);
                    clearCount++;
                } catch (Exception e) {
                    log.warn("[DerivedEntryRepair] 清空聚合失败 vulnerabilityId={}: {}",
                            finding.getVulnerabilityId(), e.getMessage());
                }
            }
        }
        log.info("[DerivedEntryRepair] projectId={} dryRun={} scannedPaths={} scannedVulns={} "
                        + "orphan={} mismatch={} cloneAggregates={} reset={} cleared={} truncated={}",
                projectId, dryRun, scannedDerived, scannedVulns, orphans.size(), mismatches.size(),
                cloneAggregates.size(), resetCount, clearCount, truncated);
        return new RepairReport(dryRun, projectId, scannedDerived, scannedVulns, truncated,
                mismatches, orphans, cloneAggregates, resetCount, clearCount);
    }

    private void resetPath(Long pathId, Long projectId, String reason) {
        try {
            pathService.resetPathForReaudit(pathId);
        } catch (Exception e) {
            log.warn("[DerivedEntryRepair] 重置派生行失败 pathId={} projectId={} reason={}: {}",
                    pathId, projectId, reason, e.getMessage());
        }
    }

    /**
     * 聚合 JSON pathResults[].vulnerabilityId 与本行 id 不符的跨行嵌入集合（克隆产物判据）。
     * JSON 解析失败/结构不符返回空（不裁决）。
     */
    static Set<Long> foreignEmbeddedVulnIds(Long vulnId, String aggregateJson) {
        Set<Long> foreign = new LinkedHashSet<Long>();
        try {
            Map<String, Object> root = JSON.parseObject(aggregateJson, Map.class);
            if (root == null) {
                return foreign;
            }
            Object rows = root.get("pathResults");
            if (!(rows instanceof List)) {
                return foreign;
            }
            for (Object item : (List<?>) rows) {
                if (!(item instanceof Map)) {
                    continue;
                }
                Object embedded = ((Map<?, ?>) item).get("vulnerabilityId");
                Long embeddedId = toLong(embedded);
                if (embeddedId != null && !embeddedId.equals(vulnId)) {
                    foreign.add(embeddedId);
                }
            }
        } catch (Exception ignore) {
            // 聚合非预期形态不裁决
        }
        return foreign;
    }

    private List<CallChainNode> parseChainNodes(String callGraphJson) {
        if (!StringUtils.hasText(callGraphJson)) {
            return java.util.Collections.emptyList();
        }
        try {
            return callChainCodeExtractor.parseCallChainNodes(callGraphJson);
        } catch (Exception e) {
            return java.util.Collections.emptyList();
        }
    }

    private static Long toLong(Object value) {
        if (value instanceof Number) {
            return ((Number) value).longValue();
        }
        try {
            return value != null ? Long.parseLong(String.valueOf(value)) : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static long nz(Long value) {
        return value != null ? value : 0L;
    }
}
