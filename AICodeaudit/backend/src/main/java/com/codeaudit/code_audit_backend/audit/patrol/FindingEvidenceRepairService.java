package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.DeepAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.HttpRequestPacketNormalizer;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 巡检证据行补建（存量归位）。
 *
 * <p>背景：finding_evidence 行曾按 (analysis_run_id, finding_fingerprint, engine) 定位而不含
 * 项目；巡检的 runId 是常量（entry-patrol 等）、findingKey 只含项目内相对路径。同一份源码
 * 导入成多个项目后，后跑的项目把先跑项目的证据行改挂到自己名下（项目 226 实测 53 条 LLM
 * 漏洞行没有证据行）。定位键已加 projectId，新数据不再发生；本服务处理存量：项目内
 * 「有巡检结果行指向、却没有证据行指向」的 LLM 漏洞行，按结果行 + 漏洞行重建证据行。</p>
 *
 * <p>只补不改：只插入缺失行；项目内已有同键证据行（指向另一条漏洞行）时跳过、不改挂。
 * 缺省 dryRun，只出清单不写库。原证据 JSON 已被后写者覆盖、无从找回，重建的是核心 finding
 * 字段 + 结果行里的巡检事实（patrolEvidence 目前没有读取方，展示不受影响）。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class FindingEvidenceRepairService {

    static final String ONE_STAGE_RUN_ID = "entry-patrol";
    static final String DEEP_RUN_ID = "entry-patrol-deep";
    static final String DEEP_RULE_CODE = "entry-patrol-deep-auth-bypass";
    private static final String PATROL_RULE_PREFIX = "entry-patrol";
    /**
     * 情报 pass（已知漏洞指纹定位）：结果行的 logicalId 固定为 project-intel，发现键按公告号去重、
     * 运行号独立（与 {@code EntryPatrolOrchestrator#persistIntelFinding} 同锚点）。
     */
    static final String INTEL_RUN_ID = "entry-patrol-intel";
    static final String INTEL_LOGICAL_ID = "project-intel";
    static final String INTEL_RULE_CODE = "entry-patrol-known-cve";
    /** 情报行 description 首段的公告号（CVE / GHSA）；原始落库把它拼在 description 开头。 */
    private static final Pattern LEADING_ADVISORY = Pattern.compile("^\\s*\\[((?:CVE|GHSA)-[A-Za-z0-9-]+)\\]");

    /** 原因码：非巡检来源（范围审计等，无结果行）/ 项目内同键证据行已归属另一条漏洞行 / 落库失败。 */
    static final String REASON_NO_PATROL_RESULT = "NO_PATROL_RESULT";
    static final String REASON_SHARED_KEY = "SHARED_KEY_IN_PROJECT";
    static final String REASON_PERSIST_FAILED = "PERSIST_FAILED";

    private final VulnerabilityRepository vulnerabilityRepository;
    private final FindingEvidenceRepository findingEvidenceRepository;
    private final EntryPatrolResultRepository patrolResultRepository;
    private final FindingEvidencePersistenceService findingPersistenceService;

    /** 补建报告；dryRun 时 rebuilt 为「将补建」清单（evidenceId 为空）。 */
    @Getter
    public static final class RepairReport {
        private final boolean dryRun;
        private final long projectId;
        /** 任务无关的 LLM 漏洞行总数。 */
        private final int tasklessRows;
        /** 其中没有本项目证据行指向的行数（本次处理对象）。 */
        private final int gaps;
        private final List<Rebuilt> rebuilt = new ArrayList<Rebuilt>();
        private final List<Item> unresolved = new ArrayList<Item>();

        public RepairReport(boolean dryRun, long projectId, int tasklessRows, int gaps) {
            this.dryRun = dryRun;
            this.projectId = projectId;
            this.tasklessRows = tasklessRows;
            this.gaps = gaps;
        }
    }

    @Getter
    @AllArgsConstructor
    public static final class Rebuilt {
        private final long vulnerabilityId;
        private final String name;
        private final String track;
        /** 补建后的证据行 id；dryRun 为 null。 */
        private final Long evidenceId;
    }

    /** 未补建的行及原因码；detail 为可读细节（同键证据行当前指向谁等）。 */
    @Getter
    @AllArgsConstructor
    public static final class Item {
        private final long vulnerabilityId;
        private final String name;
        private final String reason;
        private final String detail;
    }

    public RepairReport repair(Long projectId, boolean dryRun) {
        List<Vulnerability> rows = nonNull(vulnerabilityRepository.findPatrolLedgerRows(projectId));
        Set<Long> covered = new HashSet<Long>();
        // 项目内已被占用的证据行定位键 → 其当前指向的漏洞行（同键即同一发现，不改挂）。
        // 处理过程中随补建动态登记，见 rebuildIfPossible。
        Map<String, Long> keyOwners = new HashMap<String, Long>();
        for (FindingEvidence evidence : nonNull(findingEvidenceRepository.findByProjectIdOrderByIdAsc(projectId))) {
            if (evidence == null) {
                continue;
            }
            if (evidence.getVulnerabilityId() != null) {
                covered.add(evidence.getVulnerabilityId());
            }
            if (StringUtils.hasText(evidence.getFindingFingerprint())) {
                keyOwners.put(evidenceKey(evidence.getAnalysisRunId(), evidence.getFindingFingerprint(),
                        evidence.getEngine()), evidence.getVulnerabilityId());
            }
        }
        List<Vulnerability> gaps = new ArrayList<Vulnerability>();
        for (Vulnerability row : rows) {
            if (row == null || row.getId() == null || covered.contains(row.getId())) {
                continue;
            }
            gaps.add(row);
        }
        RepairReport report = new RepairReport(dryRun, projectId, rows.size(), gaps.size());
        for (Vulnerability row : gaps) {
            rebuildIfPossible(projectId, row, keyOwners, dryRun, report);
        }
        log.info("[EvidenceRepair] projectId={} dryRun={} tasklessRows={} gaps={} rebuilt={} unresolved={}",
                projectId, dryRun, report.getTasklessRows(), report.getGaps(), report.getRebuilt().size(),
                report.getUnresolved().size());
        return report;
    }

    private void rebuildIfPossible(Long projectId, Vulnerability row, Map<String, Long> keyOwners,
                                   boolean dryRun, RepairReport report) {
        // 轨道以「有没有一审指针」为准：深审覆写分支把 deep_vulnerability_id 也写成一审行 id，
        // 只有深审新建行（原为 review 行、不落漏洞表）才是 vulnerability_id 为空、仅 deep 指针
        EntryPatrolResult oneStage = latest(patrolResultRepository
                .findByProjectIdAndVulnerabilityIdOrderByIdDesc(projectId, row.getId()));
        boolean deepTrack = oneStage == null;
        EntryPatrolResult result = deepTrack ? latest(patrolResultRepository
                .findByProjectIdAndDeepVulnerabilityIdOrderByIdDesc(projectId, row.getId())) : oneStage;
        if (result == null || !StringUtils.hasText(result.getLogicalId())
                || !StringUtils.hasText(result.getCategory())) {
            report.getUnresolved().add(item(row, REASON_NO_PATROL_RESULT, "无指向该行的巡检结果行"));
            return;
        }
        // 三条轨道各有自己的运行号与发现键，补建必须与原始落库同锚点——否则下次原始落库按键找不到这条证据
        boolean intelTrack = INTEL_LOGICAL_ID.equals(result.getLogicalId());
        UnifiedFinding finding = intelTrack ? intelFinding(projectId, row, result)
                : deepTrack ? deepFinding(projectId, row, result) : patrolFinding(projectId, row, result);
        String runId = intelTrack ? INTEL_RUN_ID : deepTrack ? DEEP_RUN_ID : ONE_STAGE_RUN_ID;
        String track = intelTrack ? "intel" : deepTrack ? "deep" : "patrol";
        String key = evidenceKey(runId, finding.getFindingKey(), AnalysisEngineCodes.AI_PATROL);
        Long owner = keyOwners.get(key);
        if (owner != null) {
            // 同一发现键在本项目已有一条证据行、指向另一条漏洞行（findingKey 不含行号而台账指纹含）：
            // 改挂等于把对方的证据抢过来，跳过交人工判断
            report.getUnresolved().add(item(row, REASON_SHARED_KEY, "同键证据行当前指向漏洞行 #" + owner));
            return;
        }
        if (dryRun) {
            report.getRebuilt().add(new Rebuilt(row.getId(), row.getName(), track, null));
            keyOwners.put(key, row.getId());
            return;
        }
        try {
            finding.setVulnerabilityId(row.getId());
            // persistVulnerability=false：漏洞行不动，只落证据行并指回该行
            findingPersistenceService.persist(runId, finding, null, false);
            FindingEvidence saved = findingEvidenceRepository
                    .findFirstByVulnerabilityIdOrderByIdDesc(row.getId()).orElse(null);
            if (saved == null) {
                report.getUnresolved().add(item(row, REASON_PERSIST_FAILED, "证据行未落库"));
                return;
            }
            report.getRebuilt().add(new Rebuilt(row.getId(), row.getName(), track, saved.getId()));
            // 本批刚补建的键立即登记：同批后面若有同键的重复漏洞行，按「同键已占用」跳过——
            // 否则它落库时会按定位键复用这条新证据行并改挂走，前一行又变回无证据而报告里两行都算补建
            keyOwners.put(key, row.getId());
        } catch (Exception e) {
            log.warn("[EvidenceRepair] 补建失败 vulnerabilityId={} reason={}", row.getId(), e.getMessage());
            report.getUnresolved().add(item(row, REASON_PERSIST_FAILED, e.getMessage()));
        }
    }

    private static EntryPatrolResult latest(List<EntryPatrolResult> results) {
        EntryPatrolResult best = null;
        for (EntryPatrolResult result : nonNull(results)) {
            if (result != null && (best == null || idOf(result) > idOf(best))) {
                best = result;
            }
        }
        return best;
    }

    /** 深审新建行（与 EntryPatrolDeepAuditService#escalate 新建分支同锚点同 findingKey）。 */
    private static UnifiedFinding deepFinding(Long projectId, Vulnerability row, EntryPatrolResult result) {
        UnifiedFinding finding = baseFinding(projectId, row, result);
        finding.setFindingKey("ai-patrol-deep|" + result.getLogicalId() + "|" + result.getCategory());
        finding.setAlgorithmVersion("entry-patrol-deep/1");
        finding.setRuleCode(DEEP_RULE_CODE);
        finding.setTitle("深审确认: 未授权可绕过 @ " + result.getMethodName());
        finding.setConfidenceScore(0.8d);
        finding.setSeverity("HIGH");
        Map<String, Object> evidence = new LinkedHashMap<String, Object>();
        evidence.put("deepVerdict", StringUtils.hasText(result.getDeepVerdict())
                ? result.getDeepVerdict() : DeepAuditAnswerParser.VERDICT_BYPASS_CONFIRMED);
        evidence.put("sourceVerdict", result.getVerdict());
        String pocRequest = "";
        if (StringUtils.hasText(result.getDeepResultJson())) {
            try {
                Map<String, Object> deep = JSON.parseObject(result.getDeepResultJson());
                for (String key : new String[]{"rootCause", "triggerParams", "bypassPath", "pocRequest",
                        "evidenceRefs", "fixSuggestions"}) {
                    if (deep != null && deep.get(key) != null) {
                        evidence.put(key, deep.get(key));
                    }
                }
                Object poc = deep == null ? null : deep.get("pocRequest");
                pocRequest = poc instanceof String ? (String) poc : "";
                Object fix = deep == null ? null : deep.get("fixSuggestions");
                if (fix instanceof String && StringUtils.hasText((String) fix) && !StringUtils.hasText(finding.getRecommendation())) {
                    finding.setRecommendation((String) fix);
                }
            } catch (Exception e) {
                // deep_result_json 损坏：按无深审细节处理，核心 finding 字段照常重建
            }
        }
        evidence.put("reconstructed", Integer.valueOf(1));
        finding.setPatrolEvidence(evidence);
        finding.setHttpRequests(HttpRequestPacketNormalizer.toPacket(pocRequest));
        return finding;
    }

    /**
     * 情报 pass 行（与 EntryPatrolOrchestrator#persistIntelFinding 同锚点：findingKey
     * {@code ai-patrol|project-intel|<公告号>}）。公告号取自漏洞行 description 首段——
     * 原始落库就写在那里；取不到时与原始口径一致用 unknown-cve。
     */
    private static UnifiedFinding intelFinding(Long projectId, Vulnerability row, EntryPatrolResult result) {
        UnifiedFinding finding = baseFinding(projectId, row, result);
        String advisoryId = leadingAdvisoryOf(row.getDescription());
        finding.setFindingKey("ai-patrol|" + INTEL_LOGICAL_ID + "|" + (advisoryId != null ? advisoryId : "unknown-cve"));
        finding.setAlgorithmVersion("entry-patrol-intel/1");
        finding.setRuleCode(INTEL_RULE_CODE);
        finding.setTitle("已知漏洞指纹: " + (advisoryId != null ? advisoryId : "未知编号") + " " + result.getCategory());
        Map<String, Object> evidence = new LinkedHashMap<String, Object>();
        if (advisoryId != null) {
            evidence.put("advisoryId", advisoryId);
        }
        evidence.put("sourceVerdict", result.getVerdict());
        evidence.put("reconstructed", Integer.valueOf(1));
        finding.setPatrolEvidence(evidence);
        return finding;
    }

    static String leadingAdvisoryOf(String description) {
        if (!StringUtils.hasText(description)) {
            return null;
        }
        java.util.regex.Matcher matcher = LEADING_ADVISORY.matcher(description);
        return matcher.find() ? matcher.group(1) : null;
    }

    /** 一审行（与 EntryPatrolOrchestrator#persistFinding 同锚点同 findingKey；规则码取漏洞行 slink）。 */
    private static UnifiedFinding patrolFinding(Long projectId, Vulnerability row, EntryPatrolResult result) {
        UnifiedFinding finding = baseFinding(projectId, row, result);
        finding.setFindingKey("ai-patrol|" + result.getLogicalId() + "|" + result.getCategory());
        finding.setAlgorithmVersion("entry-patrol/1");
        finding.setRuleCode(StringUtils.hasText(finding.getRuleCode())
                && finding.getRuleCode().startsWith(PATROL_RULE_PREFIX)
                ? finding.getRuleCode() : "entry-patrol-" + result.getCategory().toLowerCase(java.util.Locale.ROOT));
        Map<String, Object> evidence = new LinkedHashMap<String, Object>();
        evidence.put("route", result.getRoute());
        evidence.put("httpMethod", result.getHttpMethod());
        evidence.put("framework", result.getFramework());
        evidence.put("logicalId", result.getLogicalId());
        evidence.put("authzPresent", result.getAuthzPresent());
        evidence.put("authzDetail", result.getAuthzDetail());
        evidence.put("ownershipBinding", result.getOwnershipBinding());
        evidence.put("clientTrustViolation", result.getClientTrust());
        evidence.put("sourceVerdict", result.getVerdict());
        evidence.put("layers", parseJson(result.getLayersJson()));
        evidence.put("defectComponents", parseJson(result.getComponentsJson()));
        evidence.put("evidenceRefs", parseJson(result.getEvidenceRefsJson()));
        evidence.put("reconstructed", Integer.valueOf(1));
        finding.setPatrolEvidence(evidence);
        return finding;
    }

    /** 核心字段取漏洞行（现行权威：位置 / 论证 / 建议 / 判定 / 置信度都是它的）。 */
    private static UnifiedFinding baseFinding(Long projectId, Vulnerability row, EntryPatrolResult result) {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setProjectId(projectId);
        finding.setEngine(AnalysisEngineCodes.AI_PATROL);
        finding.setType(result.getCategory());
        finding.setFile(row.getFile());
        finding.setLine(parseLine(row.getLine()));
        finding.setMethodName(row.getMethodName());
        finding.setTitle(row.getName());
        finding.setDescription(row.getDescription());
        finding.setRecommendation(row.getRecommendation());
        finding.setRuleCode(row.getSlink());
        finding.setSeverity(StringUtils.hasText(row.getSeverity()) ? row.getSeverity() : result.getSeverity());
        finding.setProofStatus(FindingVerdict.resolve(row.getProofStatus(), row.getHit()));
        finding.setConfidenceScore(row.getConfidenceScore() != null ? row.getConfidenceScore() : 0.6d);
        return finding;
    }

    private static Object parseJson(String json) {
        if (!StringUtils.hasText(json)) {
            return null;
        }
        try {
            return JSON.parse(json);
        } catch (Exception e) {
            return json;
        }
    }

    private static Integer parseLine(String line) {
        if (!StringUtils.hasText(line)) {
            return null;
        }
        try {
            return Integer.valueOf(line.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String evidenceKey(String runId, String fingerprint, String engine) {
        return runId + "|" + fingerprint + "|" + engine;
    }

    private static Item item(Vulnerability row, String reason, String detail) {
        return new Item(row.getId(), row.getName(), reason, detail);
    }

    private static long idOf(EntryPatrolResult row) {
        return row.getId() != null ? row.getId() : 0L;
    }

    private static <T> List<T> nonNull(List<T> rows) {
        return rows != null ? rows : Arrays.<T>asList();
    }
}
