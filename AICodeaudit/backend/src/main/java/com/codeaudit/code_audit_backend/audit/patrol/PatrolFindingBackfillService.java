package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.DeepAuditAnswerParser;
import com.codeaudit.code_audit_backend.finding.FindingFingerprintService;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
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
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 孤儿巡检台账处置（TODO-226 / W0-4）：全量重扫曾连任务无关的 LLM 漏洞行一起清空
 * （W0-1 已止血），台账行（project_findings kind='llm'）却留了下来——看板有、列表无。
 * 本服务按台账指纹反查巡检结果行：<b>仍然成立</b>的孤儿重建漏洞行并回链台账（不花 LLM 成本）；
 * 已被后续批次重新定性、否定、降级或已有现行行的过时台账行不重建，逐条给出原因供人工关闭。
 *
 * <p>台账指纹即落库时的位置指纹 {@code sast|v3|项目|文件|method:方法|类型|规则码}，自带定位信息。
 * 重建走统一落库入口（任务无关的 Agent 发现按指纹幂等，W0-1），结论写规范值。</p>
 *
 * <p>口径以入口的<b>最新批次</b>结果行为准，且同轨道（一审 / 深审）已有现行漏洞行即视为过时。
 * 基线项目实测：61 条孤儿里 20 条最新仍 confirmed，但全部在库里已有另一类别的现行行
 * （同一入口跨批次换类别会生成新指纹与新台账行，旧类别那行即成孤儿）；按"历史最近一条
 * confirmed 行"回填会让同一入口双计、并把后续批次已否定（rejected）的发现复活成确认漏洞。</p>
 *
 * <p>孤儿判定在 Java 侧分步查：project_findings 与 vulnerabilities 的指纹列排序规则不同，
 * 跨表 JOIN 比较会报 Illegal mix of collations。dryRun 只出清单不写库。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class PatrolFindingBackfillService {

    static final String RUN_ID = "entry-patrol-backfill";
    /** 深审新建行的规则码（与 EntryPatrolDeepAuditService.escalate 同锚点）。 */
    static final String RULE_DEEP = "entry-patrol-deep-auth-bypass";

    private static final String PATROL_RULE_PREFIX = "entry-patrol-";
    private static final String DEEP_RULE_PREFIX = "entry-patrol-deep-";
    private static final String LEDGER_KIND_LLM = "llm";
    private static final String PATROL_VERDICT_CONFIRMED = "confirmed";
    private static final Set<String> OPEN_LEDGER_STATUSES =
            new HashSet<String>(Arrays.asList("open", "confirmed"));

    private final ProjectFindingRepository projectFindingRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final EntryPatrolResultRepository patrolResultRepository;
    private final FindingEvidencePersistenceService findingPersistenceService;
    private final FindingFingerprintService fingerprintService;

    /** 回填报告；dryRun 时 created 为「将重建」清单（vulnerabilityId 为空）。 */
    @Getter
    public static final class BackfillReport {
        private final boolean dryRun;
        private final long projectId;
        /** kind='llm' 台账行总数。 */
        private final int ledgerRows;
        /** 没有任何漏洞行引用的台账行数（本次处理对象）。 */
        private final int orphans;
        private final List<Rebuilt> created = new ArrayList<Rebuilt>();
        /** 仍被漏洞行引用的台账行（非孤儿，不处理）。 */
        private final List<Item> skipped = new ArrayList<Item>();
        /**
         * 未重建的孤儿及原因码：NOT_PATROL_ORIGIN / LEDGER_CLOSED / LIVE_SIBLING / NO_PATROL_RESULT /
         * LATEST_REJECTED / LATEST_NOT_CONFIRMED / RECATEGORISED / DEEP_NOT_CONFIRMED /
         * FINGERPRINT_MISMATCH / PERSIST_FAILED。
         */
        private final List<Item> unresolved = new ArrayList<Item>();

        public BackfillReport(boolean dryRun, long projectId, int ledgerRows, int orphans) {
            this.dryRun = dryRun;
            this.projectId = projectId;
            this.ledgerRows = ledgerRows;
            this.orphans = orphans;
        }
    }

    @Getter
    @AllArgsConstructor
    public static final class Rebuilt {
        private final long findingId;
        private final String fingerprint;
        private final Long vulnerabilityId;
        private final String title;
    }

    /** reason 为稳定原因码；detail 为可读细节（最新判定的类别 / 现行行的规则码等），供人工处置台账。 */
    @Getter
    @AllArgsConstructor
    public static final class Item {
        private final long findingId;
        private final String fingerprint;
        private final String reason;
        private final String detail;
    }

    public BackfillReport backfill(Long projectId, boolean dryRun) {
        List<ProjectFinding> ledgerRows = nonNull(projectFindingRepository.findByProject_IdAndKind(projectId, LEDGER_KIND_LLM));
        List<Item> skipped = new ArrayList<Item>();
        List<ProjectFinding> orphans = new ArrayList<ProjectFinding>();
        if (!ledgerRows.isEmpty()) {
            List<Long> ids = new ArrayList<Long>(ledgerRows.size());
            List<String> fingerprints = new ArrayList<String>(ledgerRows.size());
            for (ProjectFinding row : ledgerRows) {
                ids.add(row.getId());
                fingerprints.add(row.getFingerprint());
            }
            Set<Long> referencedIds = new HashSet<Long>(
                    vulnerabilityRepository.findFindingIdsReferencedByProject(projectId, ids));
            Set<String> heldFingerprints = new HashSet<String>(
                    vulnerabilityRepository.findFingerprintsHeldByProject(projectId, fingerprints));
            for (ProjectFinding row : ledgerRows) {
                if (referencedIds.contains(row.getId()) || heldFingerprints.contains(row.getFingerprint())) {
                    skipped.add(item(row, "ALREADY_LINKED", null));
                } else {
                    orphans.add(row);
                }
            }
        }
        BackfillReport report = new BackfillReport(dryRun, projectId, ledgerRows.size(), orphans.size());
        report.getSkipped().addAll(skipped);
        if (orphans.isEmpty()) {
            return report;
        }
        Map<String, EntryPatrolResult> latestByLocation = latestResultByLocation(projectId);
        Map<String, Vulnerability> liveRows = livePatrolRowsByLocationAndTrack(projectId);
        for (ProjectFinding ledger : orphans) {
            rebuildIfStillConfirmed(projectId, ledger, latestByLocation, liveRows, dryRun, report);
        }
        log.info("[PatrolBackfill] projectId={} dryRun={} ledgerRows={} orphans={} created={} skipped={} unresolved={}",
                projectId, dryRun, report.getLedgerRows(), report.getOrphans(), report.getCreated().size(),
                report.getSkipped().size(), report.getUnresolved().size());
        return report;
    }

    /** 入口最新批次结果行，按「文件 + 方法」定位（同一位置多个逻辑入口时取 id 最大者）。 */
    private Map<String, EntryPatrolResult> latestResultByLocation(Long projectId) {
        Map<String, EntryPatrolResult> latestByLocation = new HashMap<String, EntryPatrolResult>();
        for (EntryPatrolResult row : nonNull(patrolResultRepository.findLatestRowsPerLogicalId(projectId))) {
            if (row != null && StringUtils.hasText(row.getFilePath()) && StringUtils.hasText(row.getMethodName())) {
                latestByLocation.merge(locationKey(row.getFilePath(), row.getMethodName()), row,
                        (left, right) -> idOf(left) >= idOf(right) ? left : right);
            }
        }
        return latestByLocation;
    }

    /** 项目现行巡检漏洞行，按「文件 + 方法 + 轨道（一审 / 深审）」定位。 */
    private Map<String, Vulnerability> livePatrolRowsByLocationAndTrack(Long projectId) {
        Map<String, Vulnerability> live = new HashMap<String, Vulnerability>();
        for (Vulnerability row : nonNull(vulnerabilityRepository.findPatrolLedgerRows(projectId))) {
            if (row != null && StringUtils.hasText(row.getFile()) && StringUtils.hasText(row.getMethodName())) {
                live.put(locationKey(row.getFile(), row.getMethodName()) + "|" + trackOf(ruleCodeOf(row)), row);
            }
        }
        return live;
    }

    private void rebuildIfStillConfirmed(Long projectId, ProjectFinding ledger,
                                         Map<String, EntryPatrolResult> latestByLocation,
                                         Map<String, Vulnerability> liveRows,
                                         boolean dryRun, BackfillReport report) {
        ParsedFingerprint parsed = parsePatrolFingerprint(ledger.getFingerprint());
        if (parsed == null) {
            report.getUnresolved().add(item(ledger, "NOT_PATROL_ORIGIN", null));
            return;
        }
        if (!OPEN_LEDGER_STATUSES.contains(ledger.getStatus() == null ? "" : ledger.getStatus())) {
            report.getUnresolved().add(item(ledger, "LEDGER_CLOSED", ledger.getStatus()));
            return;
        }
        Vulnerability sibling = liveRows.get(locationKey(parsed.file, parsed.method) + "|" + trackOf(parsed.ruleCode));
        if (sibling != null) {
            // 同入口、同轨道已有现行漏洞行（多半是跨批次换了类别）：旧台账行是重复项
            report.getUnresolved().add(item(ledger, "LIVE_SIBLING", ruleCodeOf(sibling)));
            return;
        }
        EntryPatrolResult latest = latestByLocation.get(locationKey(parsed.file, parsed.method));
        if (latest == null) {
            report.getUnresolved().add(item(ledger, "NO_PATROL_RESULT", null));
            return;
        }
        UnifiedFinding finding;
        if (RULE_DEEP.equals(parsed.ruleCode)) {
            if (!DeepAuditAnswerParser.VERDICT_BYPASS_CONFIRMED.equals(latest.getDeepVerdict())) {
                report.getUnresolved().add(item(ledger, "DEEP_NOT_CONFIRMED", latest.getDeepVerdict()));
                return;
            }
            finding = deepFinding(projectId, ledger, parsed, latest);
        } else {
            if (!PATROL_VERDICT_CONFIRMED.equals(latest.getVerdict())) {
                report.getUnresolved().add(item(ledger,
                        "rejected".equals(latest.getVerdict()) ? "LATEST_REJECTED" : "LATEST_NOT_CONFIRMED",
                        latest.getVerdict()));
                return;
            }
            if (!parsed.type.equalsIgnoreCase(latest.getCategory())) {
                // 最新批次按另一类别定性：按旧类别重建会与现行定性并存，同一入口双计
                report.getUnresolved().add(item(ledger, "RECATEGORISED", latest.getCategory()));
                return;
            }
            finding = patrolFinding(projectId, ledger, parsed, latest);
        }
        // 预检：重建行必须与台账行同一指纹，否则回填出的是另一条发现
        String rebuilt = fingerprintService.sastFingerprintV3(projectId, parsed.file, null,
                parsed.method, parsed.type, parsed.ruleCode);
        if (!ledger.getFingerprint().equals(rebuilt)) {
            report.getUnresolved().add(item(ledger, "FINGERPRINT_MISMATCH", rebuilt));
            return;
        }
        if (dryRun) {
            report.getCreated().add(new Rebuilt(ledger.getId(), ledger.getFingerprint(), null, finding.getTitle()));
            return;
        }
        try {
            Long vulnerabilityId = findingPersistenceService.persist(RUN_ID, finding, null, true);
            if (vulnerabilityId == null) {
                report.getUnresolved().add(item(ledger, "PERSIST_FAILED", null));
                return;
            }
            // 回链：台账行重新被漏洞行引用，不再是孤儿
            vulnerabilityRepository.findById(vulnerabilityId).ifPresent(row -> {
                if (row.getFindingId() == null) {
                    row.setFindingId(ledger.getId());
                    vulnerabilityRepository.save(row);
                }
            });
            PatrolConclusionWriter.markConfirmed(vulnerabilityRepository, vulnerabilityId);
            report.getCreated().add(new Rebuilt(ledger.getId(), ledger.getFingerprint(), vulnerabilityId,
                    finding.getTitle()));
        } catch (Exception e) {
            log.warn("[PatrolBackfill] 重建失败 findingId={} fingerprint={} reason={}",
                    ledger.getId(), ledger.getFingerprint(), e.getMessage());
            report.getUnresolved().add(item(ledger, "PERSIST_FAILED", e.getMessage()));
        }
    }

    /** 一审确认行的重建：论证与修复建议取最新批次结果行，名称沿用台账标题。 */
    private static UnifiedFinding patrolFinding(Long projectId, ProjectFinding ledger, ParsedFingerprint parsed,
                                                EntryPatrolResult latest) {
        UnifiedFinding finding = baseFinding(projectId, ledger, parsed);
        finding.setAlgorithmVersion("entry-patrol/1");
        finding.setConfidenceScore(0.6d);
        finding.setTitle(StringUtils.hasText(ledger.getTitle()) ? ledger.getTitle()
                : "入口巡检: " + parsed.type + " @ " + parsed.method);
        finding.setDescription(StringUtils.hasText(latest.getRiskEvidence())
                ? latest.getRiskEvidence() : ledger.getTitle());
        finding.setRecommendation(latest.getFixSuggestions());
        return finding;
    }

    /** 深审确认行的重建：根因 / 触发参数 / PoC 取最新批次结果行的 deep_result_json。 */
    private static UnifiedFinding deepFinding(Long projectId, ProjectFinding ledger, ParsedFingerprint parsed,
                                              EntryPatrolResult latest) {
        UnifiedFinding finding = baseFinding(projectId, ledger, parsed);
        String rootCause = "";
        String pocRequest = "";
        String fixSuggestions = null;
        StringBuilder trigger = new StringBuilder();
        if (StringUtils.hasText(latest.getDeepResultJson())) {
            try {
                JSONObject deep = JSON.parseObject(latest.getDeepResultJson());
                rootCause = deep.getString("rootCause");
                pocRequest = deep.getString("pocRequest");
                fixSuggestions = deep.getString("fixSuggestions");
                JSONArray params = deep.getJSONArray("triggerParams");
                if (params != null) {
                    for (int i = 0; i < params.size(); i++) {
                        JSONObject param = params.getJSONObject(i);
                        if (param == null) {
                            continue;
                        }
                        if (trigger.length() > 0) {
                            trigger.append("; ");
                        }
                        trigger.append(param.getString("name")).append('(').append(param.getString("source")).append(')');
                        if (StringUtils.hasText(param.getString("construction"))) {
                            trigger.append('=').append(param.getString("construction"));
                        }
                    }
                }
            } catch (Exception e) {
                // deep_result_json 损坏：按无深审细节处理，结论仍以 deep_verdict 为准
            }
        }
        finding.setAlgorithmVersion("entry-patrol-deep/1");
        finding.setConfidenceScore(0.8d);
        finding.setSeverity("HIGH");
        finding.setTitle("深审确认: 未授权可绕过 @ " + parsed.method);
        finding.setDescription(rootCause + "\n" + PatrolConclusionWriter.DEEP_DETAIL_MARKER + " " + trigger
                + "\nPoC: " + pocRequest);
        // 与深审落库同口径：请求包进统一口径 finding.httpRequests（面板读侧认这里）
        finding.setHttpRequests(com.codeaudit.code_audit_backend.audit.ai.HttpRequestPacketNormalizer
                .toPacket(pocRequest));
        finding.setRecommendation(fixSuggestions);
        return finding;
    }

    private static UnifiedFinding baseFinding(Long projectId, ProjectFinding ledger, ParsedFingerprint parsed) {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setFindingKey(RUN_ID + "|" + ledger.getFingerprint());
        finding.setProjectId(projectId);
        finding.setEngine(AnalysisEngineCodes.AI_PATROL);
        finding.setRuleCode(parsed.ruleCode);
        finding.setType(parsed.type);
        finding.setFile(parsed.file);
        finding.setMethodName(parsed.method);
        finding.setProofStatus(FindingVerdict.CANDIDATE);
        if (StringUtils.hasText(ledger.getSeverity())) {
            finding.setSeverity(ledger.getSeverity());
        }
        return finding;
    }

    private static Item item(ProjectFinding ledger, String reason, String detail) {
        return new Item(ledger.getId(), ledger.getFingerprint(), reason, detail);
    }

    /** 台账指纹 {@code sast|v3|项目|文件|method:方法|类型|规则码}；非巡检来源（范围审计、折叠摘要等）返回 null。 */
    static ParsedFingerprint parsePatrolFingerprint(String fingerprint) {
        if (!StringUtils.hasText(fingerprint)) {
            return null;
        }
        String[] parts = fingerprint.split("\\|", -1);
        if (parts.length != 7 || !"sast".equals(parts[0]) || !"v3".equals(parts[1])
                || parts[3].isEmpty() || !parts[4].startsWith("method:") || parts[4].length() == 7
                || parts[5].isEmpty() || !parts[6].startsWith(PATROL_RULE_PREFIX)) {
            return null;
        }
        return new ParsedFingerprint(parts[3], parts[4].substring("method:".length()), parts[5], parts[6]);
    }

    static final class ParsedFingerprint {
        final String file;
        final String method;
        final String type;
        final String ruleCode;

        ParsedFingerprint(String file, String method, String type, String ruleCode) {
            this.file = file;
            this.method = method;
            this.type = type;
            this.ruleCode = ruleCode;
        }
    }

    /** 漏洞行的规则码：slink 落库即取 ruleCode；缺失时取指纹末段。 */
    private static String ruleCodeOf(Vulnerability row) {
        if (StringUtils.hasText(row.getSlink())) {
            return row.getSlink().trim();
        }
        String fingerprint = row.getFindingFingerprint();
        int last = fingerprint == null ? -1 : fingerprint.lastIndexOf('|');
        return last >= 0 ? fingerprint.substring(last + 1) : "";
    }

    /** 轨道：深审规则码 → deep，其余（一审 / 关联层 / 情报）→ patrol。 */
    private static String trackOf(String ruleCode) {
        return ruleCode != null && ruleCode.startsWith(DEEP_RULE_PREFIX) ? "deep" : "patrol";
    }

    /** 定位键：路径分隔符与首部 ./ 归一后比较（指纹服务 normalizePath 的常见差异）。 */
    private static String locationKey(String file, String method) {
        return normalizePath(file) + "|" + method.trim();
    }

    private static String normalizePath(String file) {
        String path = file.trim().replace('\\', '/');
        while (path.startsWith("./")) {
            path = path.substring(2);
        }
        return path;
    }

    private static long idOf(EntryPatrolResult row) {
        return row.getId() != null ? row.getId() : 0L;
    }

    private static <T> List<T> nonNull(List<T> rows) {
        return rows != null ? rows : java.util.Collections.<T>emptyList();
    }
}
