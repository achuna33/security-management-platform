package com.codeaudit.code_audit_backend.audit.ai.report;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.debrief.AuditDebriefService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 12-批次审计报告——把每次 LLM 扫描沉淀的审计记忆装订成交付物。
 * 四章：报告头（一句话定调）/ 风险明细（结论+链路+链处置+逐路径证据）/ 系统性发现（复盘，可选）/
 * 覆盖与质量（契约/守门/跳过——诚实面）。
 * 事实段纯模板拼装（不进 LLM）；叙述段复用复盘 Agent 并标注模型生成。
 *
 * 口径约定（与页面展示一致，避免「表格高危、汇总计低」类矛盾）：
 * - 严重度归一：库存英文（high/critical/…）与中文（高危/严重/…）统一分档，含「严重」档；
 * - 同位置同类型缺陷聚合为一行（重复上报去重），组内结论三态不一致 → 结论冲突，保守计入待人工复核；
 * - 统计一律按去重后的组计数，行内标注重复条目号。
 */
@Service
@Slf4j
public class BatchAuditReportService {

    private static final int MAX_DEFECTS = 50;

    private final VulnerabilityService vulnerabilityService;
    private final com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService chainStoreService;
    private final AuditDebriefService debriefService;
    private final JdbcTemplate jdbcTemplate;
    /** 项目配置引擎：报告取数与台账同范围（{@link AuditedDefectScope}）；缺省时退回不带引擎的口径 */
    private final com.codeaudit.code_audit_backend.service.ProjectConfigService projectConfigService;
    /** TODO-160/A2：覆盖声明出口开关（默认关；关=报告不带 coverageScope 段，运行侧字段照写）。 */
    @org.springframework.beans.factory.annotation.Value("${ai.audit.scope-report-enabled:false}")
    private boolean scopeReportEnabled;

    public BatchAuditReportService(
            @Autowired(required = false) VulnerabilityService vulnerabilityService,
            @Autowired(required = false) com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService chainStoreService,
            @Autowired(required = false) AuditDebriefService debriefService,
            @Autowired(required = false) JdbcTemplate jdbcTemplate,
            @Autowired(required = false) com.codeaudit.code_audit_backend.service.ProjectConfigService projectConfigService) {
        this.vulnerabilityService = vulnerabilityService;
        this.chainStoreService = chainStoreService;
        this.debriefService = debriefService;
        this.jdbcTemplate = jdbcTemplate;
        this.projectConfigService = projectConfigService;
    }

    /** 组装报告。withDebrief=false 跳过复盘叙述段（零 LLM 成本路径）。 */
    public Map<String, Object> buildReport(Long projectId, boolean withDebrief) {
        Map<String, Object> report = new LinkedHashMap<String, Object>();
        report.put("projectId", projectId);
        try {
            // 取数范围与台账一致（项目配置引擎的最近一次成功扫描任务）：已审与「项目发现」都从同一份行里数
            List<VulnerabilityDTO> ledgerRows = AuditedDefectScope.rows(vulnerabilityService, projectConfigService, projectId);
            // 统计用全量已审集合；明细行按去重组截断（防超大项目撑爆报告）
            List<VulnerabilityDTO> auditedAll = AuditedDefectScope.auditedOf(ledgerRows, Integer.MAX_VALUE);
            List<DefectGroup> groups = groupDefects(auditedAll);
            Map<String, Object> batch = latestBatch(projectId);
            Map<String, Object> header = buildHeader(projectId, auditedAll, ledgerRows.size(), groups, batch);
            report.put("header", header);
            report.put("defects", buildDefectRows(groups));
            report.put("coverage", buildCoverage(projectId, batch));
            if (scopeReportEnabled) {
                // TODO-160/A2 出口强制：两段式覆盖声明（运行级 scope + 批次级台账映射）；
                // 无 scope 的历史数据 displayStatus=UNDECLARED，绝不显示 COMPLETE
                report.put("coverageScope", buildCoverageScope(projectId, batch));
            }
            if (withDebrief && debriefService != null) {
                Map<String, Object> section = buildDebriefSection(projectId, false);
                if (Boolean.TRUE.equals(section.get("success"))) {
                    report.put("debrief", section.get("debrief"));
                } else {
                    report.put("debriefError", String.valueOf(section.get("message")));
                }
            }
            report.put("markdown", renderMarkdown(report));
            report.put("success", Boolean.TRUE);
        } catch (Exception e) {
            log.warn("批次报告组装失败 projectId={}：{}", projectId, e.getMessage());
            report.put("success", Boolean.FALSE);
            report.put("message", "报告组装失败：" + e.getMessage());
        }
        return report;
    }

    // ------------------------------------------------------------------
    // 一、报告头
    // ------------------------------------------------------------------

    private List<VulnerabilityDTO> collectAudited(Long projectId) {
        return collectAudited(projectId, MAX_DEFECTS);
    }

    /**
     * 已审缺陷（有 AI 结论），从最新往前取，最多 limit 条。
     * 取数范围与台账一致：项目配置引擎的最近一次成功扫描任务（{@link AuditedDefectScope}，2026-12-17 H2）——
     * 不带引擎解析任务会落到其它引擎的任务上，报告显示「已审 0」（项目 #64 实测）。
     */
    private List<VulnerabilityDTO> collectAudited(Long projectId, int limit) {
        return AuditedDefectScope.audited(vulnerabilityService, projectConfigService, projectId, limit);
    }

    /**
     * 复盘段独立组装（两段式加载的后半段）：带指纹缓存。
     * 指纹 = 已审缺陷集合的 (id:结论:建议状态:严重度) 排序哈希——审计数据不变则直接命中缓存，
     * 重审/新增/结论变化才触发 LLM 重推理。force=true 跳过读缓存（重新推理并回写）。
     */
    public Map<String, Object> buildDebriefSection(Long projectId, boolean force) {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        if (debriefService == null) {
            out.put("success", Boolean.FALSE);
            out.put("message", "复盘服务未装配");
            return out;
        }
        try {
            String fingerprint = debriefFingerprint(projectId);
            out.put("fingerprint", fingerprint);
            if (!force) {
                Map<String, Object> cached = readDebriefCache(projectId, fingerprint);
                if (cached != null) {
                    out.put("debrief", cached);
                    out.put("cached", Boolean.TRUE);
                    out.put("markdownSnippet", renderDebriefMarkdown(cached));
                    out.put("success", Boolean.TRUE);
                    return out;
                }
            }
            Map<String, Object> debrief = debriefService.debrief(projectId);
            // rawAnswer 不入报告模型（页面用结构化字段渲染）
            debrief.remove("rawAnswer");
            writeDebriefCache(projectId, fingerprint, debrief);
            out.put("debrief", debrief);
            out.put("cached", Boolean.FALSE);
            out.put("markdownSnippet", renderDebriefMarkdown(debrief));
            out.put("success", Boolean.TRUE);
        } catch (Exception e) {
            log.warn("复盘段组装失败 projectId={}：{}", projectId, e.getMessage());
            out.put("success", Boolean.FALSE);
            out.put("message", "复盘段生成失败：" + e.getMessage());
        }
        return out;
    }

    /** 缓存指纹：与复盘结论相关的判定字段集合摘要。 */
    private String debriefFingerprint(Long projectId) {
        List<VulnerabilityDTO> audited = collectAudited(projectId);
        StringBuilder sb = new StringBuilder();
        List<Long> ids = new ArrayList<Long>();
        for (VulnerabilityDTO v : audited) {
            ids.add(v.getId());
        }
        Collections.sort(ids);
        for (Long id : ids) {
            for (VulnerabilityDTO v : audited) {
                if (id.equals(v.getId())) {
                    sb.append(id).append('|')
                            .append(safeFp(v.getAiAuditConclusion())).append('|')
                            .append(safeFp(v.getAiSuggestedStatus())).append('|')
                            .append(safeFp(v.getSeverity())).append(';');
                    break;
                }
            }
        }
        return sha256Hex(sb.toString());
    }

    private String safeFp(String value) {
        return value == null ? "" : value.trim();
    }

    private String sha256Hex(String input) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : hash) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (Exception e) {
            return "fp-err-" + Integer.toHexString(input.hashCode());
        }
    }

    /** 惰性建缓存表（幂等；非 JPA 实体，ddl-auto 不会自动建）。 */
    private void ensureDebriefCacheTable() {
        if (jdbcTemplate == null) {
            return;
        }
        jdbcTemplate.execute("CREATE TABLE IF NOT EXISTS report_debrief_cache ("
                + "project_id BIGINT PRIMARY KEY,"
                + "fingerprint VARCHAR(64) NOT NULL,"
                + "payload_json MEDIUMTEXT,"
                + "updated_at DATETIME"
                + ") ");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> readDebriefCache(Long projectId, String fingerprint) {
        if (jdbcTemplate == null) {
            return null;
        }
        try {
            ensureDebriefCacheTable();
            List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                    "SELECT payload_json FROM report_debrief_cache WHERE project_id = ? AND fingerprint = ?",
                    projectId, fingerprint);
            if (rows.isEmpty()) {
                return null;
            }
            Object payload = rows.get(0).get("payload_json");
            if (payload == null) {
                return null;
            }
            return JSON.parseObject(String.valueOf(payload), LinkedHashMap.class);
        } catch (Exception e) {
            log.warn("复盘缓存读取失败 projectId={}：{}", projectId, e.getMessage());
            return null;
        }
    }

    private void writeDebriefCache(Long projectId, String fingerprint, Map<String, Object> debrief) {
        if (jdbcTemplate == null) {
            return;
        }
        try {
            ensureDebriefCacheTable();
            jdbcTemplate.update(
                    "INSERT INTO report_debrief_cache (project_id, fingerprint, payload_json, updated_at) "
                            + "VALUES (?, ?, ?, NOW()) ON DUPLICATE KEY UPDATE "
                            + "fingerprint = VALUES(fingerprint), payload_json = VALUES(payload_json), "
                            + "updated_at = NOW()",
                    projectId, fingerprint, JSON.toJSONString(debrief));
        } catch (Exception e) {
            log.warn("复盘缓存写入失败 projectId={}：{}", projectId, e.getMessage());
        }
    }

    /** 复盘段 Markdown 片段（两段式加载时与事实段拼接；含独立标题）。 */
    private String renderDebriefMarkdown(Map<String, Object> debrief) {
        StringBuilder md = new StringBuilder();
        md.append("## 系统性发现（模型生成，供参考）\n\n");
        if (debrief.get("summary") != null) {
            md.append(debrief.get("summary")).append("\n\n");
        }
        List<Map<String, Object>> patterns = (List<Map<String, Object>>) debrief.get("patterns");
        if (patterns != null) {
            for (Map<String, Object> p : patterns) {
                md.append("- **").append(safe(p.get("title"))).append("**（").append(safe(p.get("severity"))).append("）")
                        .append("：").append(safe(p.get("analysis")));
                if (p.get("suggestion") != null) {
                    md.append(" → ").append(p.get("suggestion"));
                }
                md.append('\n');
            }
            md.append('\n');
        }
        return md.toString();
    }

    private Map<String, Object> buildHeader(Long projectId, List<VulnerabilityDTO> auditedAll,
                                            int projectTotal, List<DefectGroup> groups, Map<String, Object> batch) {
        Map<String, Object> header = new LinkedHashMap<String, Object>();
        header.put("projectId", projectId);
        header.put("batch", batch);
        header.put("generatedAt", java.time.LocalDateTime.now().toString());
        // 覆盖度：已审缺陷数（含重复上报条目）与项目全部缺陷数——两者出自同一份台账范围的行（同范围，分子不会大于分母）
        header.put("auditedCount", Integer.valueOf(auditedAll.size()));
        header.put("projectTotal", Integer.valueOf(projectTotal));
        // 统计口径：按去重后的组计数；结论冲突组保守计入待人工复核
        int confirmed = 0;
        int falsePositive = 0;
        int needsReview = 0;
        int conflictCount = 0;
        // 分档下标：0=严重 1=高 2=中 3=低 4=其他/未识别
        int[] confSev = new int[5];
        int[] revSev = new int[5];
        for (DefectGroup g : groups) {
            String bucket = g.conclusionConflict ? BUCKET_REVIEW : conclusionBucket(g.representative.getAiAuditConclusion());
            if (g.conclusionConflict) {
                conflictCount++;
            }
            if (BUCKET_CONFIRMED.equals(bucket)) {
                confirmed++;
                bumpSeverity(confSev, g.representative.getSeverity());
            } else if (BUCKET_REVIEW.equals(bucket)) {
                needsReview++;
                bumpSeverity(revSev, g.representative.getSeverity());
            } else if (BUCKET_FALSE_POSITIVE.equals(bucket)) {
                falsePositive++;
            }
        }
        header.put("confirmed", Integer.valueOf(confirmed));
        header.put("falsePositive", Integer.valueOf(falsePositive));
        header.put("needsReview", Integer.valueOf(needsReview));
        header.put("conflictCount", Integer.valueOf(conflictCount));
        header.put("groupCount", Integer.valueOf(groups.size()));
        header.put("confirmedCritical", Integer.valueOf(confSev[0]));
        header.put("confirmedHigh", Integer.valueOf(confSev[1]));
        header.put("confirmedMedium", Integer.valueOf(confSev[2]));
        header.put("confirmedLow", Integer.valueOf(confSev[3]));
        header.put("confirmedOther", Integer.valueOf(confSev[4]));
        header.put("reviewCritical", Integer.valueOf(revSev[0]));
        header.put("reviewHigh", Integer.valueOf(revSev[1]));
        header.put("reviewMedium", Integer.valueOf(revSev[2]));
        header.put("reviewLow", Integer.valueOf(revSev[3]));
        header.put("reviewOther", Integer.valueOf(revSev[4]));
        StringBuilder line = new StringBuilder();
        line.append("确认 ").append(confirmed).append("（").append(severityBreakdown(confSev)).append("）");
        line.append(" · 待人工复核 ").append(needsReview);
        if (needsReview > 0) {
            line.append("（").append(severityBreakdown(revSev)).append("）");
        }
        line.append(" · 误报 ").append(falsePositive);
        if (conflictCount > 0) {
            line.append(" · 同点结论冲突 ").append(conflictCount);
        }
        header.put("verdictLine", line.toString());
        return header;
    }

    /** 严重度分档摘要文本：严重 a / 高 b / 中 c / 低 d（存在未识别时追加 其他 e）。 */
    private static String severityBreakdown(int[] sev) {
        StringBuilder sb = new StringBuilder();
        sb.append("严重 ").append(sev[0])
                .append(" / 高 ").append(sev[1])
                .append(" / 中 ").append(sev[2])
                .append(" / 低 ").append(sev[3]);
        if (sev[4] > 0) {
            sb.append(" / 其他 ").append(sev[4]);
        }
        return sb.toString();
    }

    private static void bumpSeverity(int[] sev, String severity) {
        String b = severityBucket(severity);
        if (SEV_CRITICAL.equals(b)) {
            sev[0]++;
        } else if (SEV_HIGH.equals(b)) {
            sev[1]++;
        } else if (SEV_MEDIUM.equals(b)) {
            sev[2]++;
        } else if (SEV_LOW.equals(b)) {
            sev[3]++;
        } else {
            sev[4]++;
        }
    }

    // ------------------------------------------------------------------
    // 结论三态与严重度归一（报告统一口径）
    // ------------------------------------------------------------------

    private static final String BUCKET_CONFIRMED = "CONFIRMED";
    private static final String BUCKET_REVIEW = "NEEDS_REVIEW";
    private static final String BUCKET_FALSE_POSITIVE = "FALSE_POSITIVE";
    private static final String SEV_CRITICAL = "critical";
    private static final String SEV_HIGH = "high";
    private static final String SEV_MEDIUM = "medium";
    private static final String SEV_LOW = "low";

    /** 结论三态：确认（存在漏洞）/ 待人工复核 / 误报（不是漏洞）。无法识别返回 null。批量审计收尾总结（BatchAuditSummaryBuilder）共用本口径。 */
    public static String conclusionBucket(String conclusion) {
        if (!StringUtils.hasText(conclusion)) {
            return null;
        }
        String c = conclusion.trim();
        if (c.contains("不是漏洞") || c.contains("误报")) {
            return BUCKET_FALSE_POSITIVE;
        }
        if (c.contains("人工复核") || c.contains("需要复核")) {
            return BUCKET_REVIEW;
        }
        return BUCKET_CONFIRMED;
    }

    /** 三态保守排序：确认最优先（代表条目取最严重结论），null 视为最后。 */
    private static int bucketRank(String conclusion) {
        String bucket = conclusionBucket(conclusion);
        if (BUCKET_CONFIRMED.equals(bucket)) {
            return 0;
        }
        if (BUCKET_REVIEW.equals(bucket)) {
            return 1;
        }
        if (BUCKET_FALSE_POSITIVE.equals(bucket)) {
            return 2;
        }
        return 3;
    }

    /** 严重度归一：库存英文（high/CRITICAL/…，大小写不一）与中文（高危/严重/…）→ critical/high/medium/low。 */
    public static String severityBucket(String severity) {
        if (!StringUtils.hasText(severity)) {
            return null;
        }
        String s = severity.trim();
        String u = s.toUpperCase(Locale.ROOT);
        if ("CRITICAL".equals(u) || s.contains("严重")) {
            return SEV_CRITICAL;
        }
        if ("HIGH".equals(u) || s.contains("高")) {
            return SEV_HIGH;
        }
        if ("MEDIUM".equals(u) || s.contains("中")) {
            return SEV_MEDIUM;
        }
        if ("LOW".equals(u) || s.contains("低")) {
            return SEV_LOW;
        }
        return null;
    }

    // ------------------------------------------------------------------
    // 同位置同类型聚合（重复上报去重）
    // ------------------------------------------------------------------

    /** 聚合组：代表条目（最严重结论）+ 全部成员 + 结论冲突标记。 */
    private static final class DefectGroup {
        private VulnerabilityDTO representative;
        private final List<VulnerabilityDTO> members = new ArrayList<VulnerabilityDTO>();
        private final Set<String> buckets = new HashSet<String>();
        private boolean conclusionConflict;

        DefectGroup(VulnerabilityDTO first) {
            this.representative = first;
            add(first);
        }

        void add(VulnerabilityDTO v) {
            members.add(v);
            String bucket = conclusionBucket(v.getAiAuditConclusion());
            if (bucket != null) {
                buckets.add(bucket);
            }
            if (buckets.size() > 1) {
                conclusionConflict = true;
            }
            if (bucketRank(v.getAiAuditConclusion()) < bucketRank(representative.getAiAuditConclusion())) {
                representative = v;
            }
        }
    }

    private static String defectKey(VulnerabilityDTO v) {
        return (v.getFile() == null ? "" : v.getFile())
                + "#" + (v.getMethodName() == null ? "" : v.getMethodName())
                + "|" + (v.getType() == null ? "" : v.getType());
    }

    /** 同位置（file#method）同类型聚合为一行；组内结论三态不一致 → 结论冲突（保守计入待复核）。 */
    static List<DefectGroup> groupDefects(List<VulnerabilityDTO> audited) {
        Map<String, DefectGroup> byKey = new LinkedHashMap<String, DefectGroup>();
        if (audited == null) {
            return new ArrayList<DefectGroup>();
        }
        for (VulnerabilityDTO v : audited) {
            if (v == null) {
                continue;
            }
            String key = defectKey(v);
            DefectGroup g = byKey.get(key);
            if (g == null) {
                byKey.put(key, new DefectGroup(v));
            } else {
                g.add(v);
            }
        }
        return new ArrayList<DefectGroup>(byKey.values());
    }

    /** 最近一次「跑完」的批次窗口（BATCH_START → BATCH_COMPLETE）与模型信息。 */
    private Map<String, Object> latestBatch(Long projectId) {
        Map<String, Object> batch = new LinkedHashMap<String, Object>();
        if (jdbcTemplate == null) {
            return batch;
        }
        try {
            List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                    "SELECT event_type, status, model_name, detail_json, created_at, session_id FROM ai_audit_logs "
                            + "WHERE project_id = ? AND event_type IN ('BATCH_START','BATCH_COMPLETE') "
                            + "ORDER BY id DESC LIMIT 40",
                    projectId);
            Collections.reverse(rows);
            // 行序为旧→新：取「最近一个完整跑完」的窗口。此前在第一个 START→COMPLETE 处 break，
            // 取到的是窗口里最早的那一批——报告头因此停在旧批次上（2026-12-17 H2）。
            // START 与 COMPLETE 按会话配对：并发的两次审计（批次在跑时点名审计单个缺陷）事件是交错落库的，
            // 只按先后就近配对会把两次的起步时间、模型与结束时间拼成一个窗口（2026-12-17 现网发现）。
            Map<String, Object> start = null;
            Map<String, Object> complete = null;
            Map<String, Map<String, Object>> startBySession = new LinkedHashMap<String, Map<String, Object>>();
            // 旧日志行没有 session_id：退回就近的 START
            Map<String, Object> pendingStart = null;
            for (Map<String, Object> row : rows) {
                String session = sessionKey(row);
                if ("BATCH_START".equals(row.get("event_type"))) {
                    pendingStart = row;
                    if (session != null) {
                        startBySession.put(session, row);
                    }
                } else if ("BATCH_COMPLETE".equals(row.get("event_type"))) {
                    // 整批被互斥跳过的收尾（status=skipped：一条都没审，全被别的审计占着）不是报告窗口
                    if (AiAuditLogEventType.STATUS_SKIPPED.equals(String.valueOf(row.get("status")))) {
                        continue;
                    }
                    Map<String, Object> matched = session != null ? startBySession.get(session) : pendingStart;
                    // 带会话却找不到同会话的 START（窗口截断）：这一对拼不出可信的窗口，跳过
                    if (matched != null) {
                        start = matched;
                        complete = row;
                    }
                }
            }
            if (start != null) {
                batch.put("startedAt", logTimeToLocal(start.get("created_at")));
                batch.put("model", start.get("model_name"));
            }
            if (complete != null) {
                batch.put("completedAt", logTimeToLocal(complete.get("created_at")));
                JSONObject detail = parseJson(complete.get("detail_json"));
                if (detail != null) {
                    copyIfPresent(batch, detail, "total");
                    copyIfPresent(batch, detail, "processed");
                    copyIfPresent(batch, detail, "skipped");
                    copyIfPresent(batch, detail, "failed");
                    // TODO-160：批末覆盖报告（含 CoverageLedger skipReasons）进 batch 供口径对齐
                    copyIfPresent(batch, detail, "coverageReport");
                }
            }
        } catch (Exception e) {
            log.warn("批次信息查询失败 projectId={}：{}", projectId, e.getMessage());
        }
        return batch;
    }

    /** 日志行的会话键；旧行没有 session_id（空串也算没有）时返回 null。 */
    private static String sessionKey(Map<String, Object> row) {
        Object session = row.get("session_id");
        return session == null || String.valueOf(session).trim().isEmpty() ? null : String.valueOf(session);
    }

    /**
     * 审计日志表的时间 → 本地时间文本。{@code ai_audit_logs.created_at} 经 JDBC 直读是 UTC 墙上时间
     * （连接时区 serverTimezone=UTC，JPA 写入时已按它换算），而报告里的 generatedAt、批次作业的时间都是本地时间。
     * 不换算的话报告头会比实际早 8 小时，前端「之后又跑了批次」的判断也会跟着错（2026-12-17 现网发现）。
     * 读不出时间时原样返回。毫秒精度：前端用 Date.parse 解析，只认三位小数。
     */
    static String logTimeToLocal(Object value) {
        try {
            if (value instanceof java.sql.Timestamp) {
                // 驱动若回的是 Timestamp，已经是按本地时区换算过的时刻，不能再从 UTC 换一次
                return ((java.sql.Timestamp) value).toLocalDateTime()
                        .truncatedTo(java.time.temporal.ChronoUnit.MILLIS).toString();
            }
            return java.time.LocalDateTime.parse(String.valueOf(value).replace(' ', 'T')).atZone(java.time.ZoneOffset.UTC)
                    .withZoneSameInstant(java.time.ZoneId.systemDefault()).toLocalDateTime()
                    .truncatedTo(java.time.temporal.ChronoUnit.MILLIS).toString();
        } catch (Exception e) {
            return String.valueOf(value);
        }
    }

    /** {@link #logTimeToLocal} 的逆向：本地时间文本还原成审计日志表里的 UTC 文本（yyyy-MM-dd HH:mm:ss.SSSSSS）。 */
    static String localTextToLogTimeText(String localText) {
        try {
            return java.time.LocalDateTime.parse(String.valueOf(localText).replace(' ', 'T'))
                    .atZone(java.time.ZoneId.systemDefault()).withZoneSameInstant(java.time.ZoneOffset.UTC).toLocalDateTime()
                    .format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSSSSS"));
        } catch (Exception e) {
            return null;
        }
    }

    // ------------------------------------------------------------------
    // 二、风险明细
    // ------------------------------------------------------------------

    /**
     * TODO-160/A2：两段式覆盖声明——运行级（analysis_runs 最新 AI_MEM auditSummary+bound）
     * + 批次级（BATCH_COMPLETE 携带的 CoverageLedger skipReasons 经映射表对齐）。
     * 查询失败不阻断报告（scope 段退化为 UNDECLARED）。
     */
    private Map<String, Object> buildCoverageScope(Long projectId, Map<String, Object> batch) {
        Map<String, Object> runSummary = null;
        if (jdbcTemplate != null) {
            try {
                List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                        "SELECT audit_summary_json FROM analysis_runs "
                                + "WHERE project_id = ? AND engine LIKE 'AI_MEM%' "
                                + "AND audit_summary_json IS NOT NULL ORDER BY id DESC LIMIT 1",
                        projectId);
                if (!rows.isEmpty()) {
                    JSONObject parsed = parseJson(rows.get(0).get("audit_summary_json"));
                    if (parsed != null) {
                        runSummary = new LinkedHashMap<String, Object>(parsed);
                    }
                }
            } catch (Exception e) {
                log.warn("覆盖声明运行级查询失败 projectId={}：{}", projectId, e.getMessage());
            }
        }
        Map<String, Object> batchSkipReasons = null;
        if (batch.get("coverageReport") instanceof Map) {
            Object skipReasons = ((Map<?, ?>) batch.get("coverageReport")).get("skipReasons");
            if (skipReasons instanceof Map) {
                batchSkipReasons = new LinkedHashMap<String, Object>();
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) skipReasons).entrySet()) {
                    if (entry.getKey() != null) {
                        batchSkipReasons.put(String.valueOf(entry.getKey()), entry.getValue());
                    }
                }
            }
        }
        return com.codeaudit.code_audit_backend.analysis.aimem.CoverageScopeAligner
                .buildScopeView(runSummary, batchSkipReasons);
    }

    private List<Map<String, Object>> buildDefectRows(List<DefectGroup> groups) {
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        int count = 0;
        for (DefectGroup g : groups) {
            if (count++ >= MAX_DEFECTS) {
                break;
            }
            VulnerabilityDTO v = g.representative;
            Map<String, Object> row = new LinkedHashMap<String, Object>();
            row.put("defectId", v.getId());
            row.put("type", clip(v.getType(), 40));
            row.put("severity", v.getSeverity());
            // 标准合规映射：CWE / OWASP Top 10（未收录类型不标注）
            String[] cweOwasp = VulnStandardMapping.of(v.getType());
            if (cweOwasp != null) {
                row.put("cwe", cweOwasp[0]);
                if (cweOwasp[1] != null) {
                    row.put("owasp", cweOwasp[1]);
                }
            }
            // 引擎置信度（0..1；无值不标注）
            if (v.getConfidenceScore() != null && v.getConfidenceScore().doubleValue() >= 0) {
                row.put("confidence", v.getConfidenceScore());
            }
            // 位置带行号（库中有值时），定位直达代码行
            String location = (StringUtils.hasText(v.getFile()) ? v.getFile() : "")
                    + (StringUtils.hasText(v.getMethodName()) ? "#" + v.getMethodName() : "")
                    + (StringUtils.hasText(v.getLine()) ? ":" + v.getLine() : "");
            row.put("location", clip(location, 100));
            // 结论用统一词表（存在漏洞 / 不是漏洞 / 需人工复核 / 还不确定），不再输出「存在漏洞！」之类的原始文案
            row.put("conclusion", clip(BatchAuditVerdictLabels.conclusionLabel(v.getAiAuditConclusion()), 40));
            // 聚合 JSON → 判定词表 + 路径文本
            String[] digestAndPath = aggregateDigest(v.getAiAuditResult(), v.getAiAuditConclusion());
            row.put("decision", digestAndPath[0]);
            row.put("path", digestAndPath[1]);
            // 逐路径证据摘录 + 入口类型/框架（污点源/汇点/净化判定依据，展开行与 Markdown 佐证）
            enrichEvidence(row, v.getAiAuditResult());
            if (StringUtils.hasText(v.getRecommendation())) {
                row.put("recommendation", clip(v.getRecommendation(), 240));
            }
            // PoC 请求模板：仅为确认（存在漏洞）且非冲突组的行生成
            if (BUCKET_CONFIRMED.equals(conclusionBucket(v.getAiAuditConclusion())) && !g.conclusionConflict) {
                @SuppressWarnings("unchecked")
                List<Map<String, Object>> evidencePaths =
                        (List<Map<String, Object>>) row.get("paths");
                Map<String, Object> poc = PocTemplateBuilder.build(v, evidencePaths,
                        (String) row.get("entryType"), (String) row.get("framework"));
                if (poc != null) {
                    row.put("poc", poc);
                }
            }
            // 同点重复上报：全部条目号 + 冲突标记
            if (g.members.size() > 1) {
                List<Long> ids = new ArrayList<Long>();
                for (VulnerabilityDTO m : g.members) {
                    if (m.getId() != null) {
                        ids.add(m.getId());
                    }
                }
                row.put("duplicateIds", ids);
                row.put("duplicateCount", Integer.valueOf(ids.size()));
            }
            row.put("conclusionConflict", Boolean.valueOf(g.conclusionConflict));
            // 链处置摘要
            if (chainStoreService != null && v.getId() != null) {
                try {
                    Map<String, Integer> chainSummary = chainStoreService.verdictSummary(v.getId());
                    if (chainSummary != null && chainSummary.get("total") != null
                            && chainSummary.get("total").intValue() > 0) {
                        row.put("chainSummary", chainSummary);
                    }
                } catch (Exception e) {
                    // 无链数据跳过
                }
            }
            rows.add(row);
        }
        return rows;
    }

    /** 聚合 JSON → [判定词表, 路径文本]。判定取聚合判定码，码未收录时按模型结论归类；解析失败回退空。 */
    private static String[] aggregateDigest(String aiAuditResult, String conclusion) {
        String[] out = {null, null};
        if (!StringUtils.hasText(aiAuditResult)) {
            // 没有聚合 JSON 也给出判定：按模型结论归类，列里不留空
            out[0] = BatchAuditVerdictLabels.decisionLabel(null, conclusion);
            return out;
        }
        try {
            JSONObject root = JSON.parseObject(aiAuditResult.trim());
            String decision = root.getString("decision");
            out[0] = BatchAuditVerdictLabels.decisionLabel(decision, conclusion);
            StringBuilder path = new StringBuilder();
            List<Object> pathResults = root.getJSONArray("pathResults");
            if (pathResults != null) {
                for (int i = 0; i < pathResults.size() && i < 3; i++) {
                    Object item = pathResults.get(i);
                    if (!(item instanceof JSONObject)) {
                        continue;
                    }
                    String real = realChainOf(((JSONObject) item).getString("callGraphJson"));
                    String shown = real != null ? real
                            : ((JSONObject) item).getString("relationship");
                    if (StringUtils.hasText(shown)) {
                        if (path.length() > 0) {
                            path.append(" ｜ ");
                        }
                        path.append(shown);
                    }
                }
                if (pathResults.size() > 3) {
                    path.append("（等 ").append(pathResults.size()).append(" 条路径）");
                }
            }
            out[1] = path.length() > 0 ? path.toString() : null;
        } catch (Exception ignored) {
            // 解析失败留空
        }
        return out;
    }

    /** 聚合 JSON → 逐路径证据摘录（引擎落库的污点源/到达汇点/净化判定依据）+ 首节点入口类型。 */
    private static void enrichEvidence(Map<String, Object> row, String aiAuditResult) {
        if (!StringUtils.hasText(aiAuditResult)) {
            return;
        }
        try {
            JSONObject root = JSON.parseObject(aiAuditResult.trim());
            List<Object> pathResults = root.getJSONArray("pathResults");
            if (pathResults == null || pathResults.isEmpty()) {
                return;
            }
            List<Map<String, Object>> paths = new ArrayList<Map<String, Object>>();
            String entryType = null;
            String framework = null;
            for (int i = 0; i < pathResults.size(); i++) {
                Object item = pathResults.get(i);
                if (!(item instanceof JSONObject)) {
                    continue;
                }
                JSONObject pr = (JSONObject) item;
                if (entryType == null || framework == null) {
                    JSONObject props = firstNodeProps(pr.getString("callGraphJson"));
                    if (props != null) {
                        if (entryType == null) {
                            entryType = props.getString("entryType");
                        }
                        if (framework == null) {
                            framework = props.getString("framework");
                        }
                    }
                }
                JSONObject inner = parseJson(pr.getString("aiAuditResult"));
                if (inner == null) {
                    continue;
                }
                Map<String, Object> p = new LinkedHashMap<String, Object>();
                Integer idx = pr.getInteger("pathIndex");
                p.put("pathIndex", idx != null ? idx : Integer.valueOf(i + 1));
                p.put("vulnerable", clip(inner.getString("is_vulnerable"), 24));
                p.put("sourceEvidence", clip(inner.getString("taint_source_evidence"), 400));
                p.put("sinkEvidence", clip(inner.getString("reaches_sink_evidence"), 400));
                p.put("sanitizerEvidence", clip(inner.getString("sanitizer_evidence"), 400));
                p.put("propagation", clip(inner.getString("propagation_path"), 400));
                p.put("coreRiskFile", clip(inner.getString("core_risk_file"), 120));
                // 利用方式（PoC）：仅确认路径有值（契约：存在漏洞！必带可复现步骤）；
                // 批次报告展开行与 PocTemplateBuilder 的推断模板互补——前者是模型产出的实证步骤
                p.put("exploitationSteps", clip(inner.getString("exploitation_steps"), 800));
                // 可利用数据包：可直接重放的原始 HTTP/1.1 请求报文（{{host}} 占位）；仅 HTTP 入口确认漏洞有值
                p.put("pocHttpRequest", clip(inner.getString("poc_http_request"), 900));
                paths.add(p);
            }
            // 一号多路径（P1 代表口径）：确认路径（存在漏洞！）排序置前——ANY_PATH_VULNERABLE
            // 下代表证据是确认路径的；首个确认路径标 representative=true；3 行截断在排序后，
            // 确认路径排在第 4 位及以后不再被上限挤出。稳定排序保持原相对顺序。
            paths.sort(java.util.Comparator.comparingInt(
                    p -> "存在漏洞！".equals(String.valueOf(p.get("vulnerable"))) ? 0 : 1));
            for (Map<String, Object> p : paths) {
                if ("存在漏洞！".equals(String.valueOf(p.get("vulnerable")))) {
                    p.put("representative", Boolean.TRUE);
                    break;
                }
            }
            if (paths.size() > 3) {
                paths = new ArrayList<Map<String, Object>>(paths.subList(0, 3));
            }
            if (entryType != null) {
                row.put("entryType", entryType);
            }
            if (framework != null) {
                row.put("framework", framework);
            }
            if (!paths.isEmpty()) {
                row.put("paths", paths);
            }
        } catch (Exception ignored) {
            // 证据解析失败不影响主行
        }
    }

    /** callGraphJson 首节点 properties（入口类型/框架等链路元数据）。 */
    private static JSONObject firstNodeProps(String callGraphJson) {
        if (!StringUtils.hasText(callGraphJson)) {
            return null;
        }
        try {
            JSONObject inner = JSON.parseObject(callGraphJson.trim());
            String rel = inner.getString("relationship");
            if (StringUtils.hasText(rel)) {
                String firstKey = rel.split("->")[0].trim();
                JSONObject node = inner.getJSONObject(firstKey);
                return node != null ? node.getJSONObject("properties") : null;
            }
        } catch (Exception ignored) {
            // 解析失败返回空
        }
        return null;
    }

    /**
     * callGraphJson → 真实调用链文本。
     * 结构：{"relationship":"a->b->c","a":{"properties":{"className":…,"name":…}},…}
     * 按 relationship 顺序取各节点 短类名.方法名，" → " 连接；解析失败返回 null（回退占位形态）。
     */
    private static String realChainOf(String callGraphJson) {
        if (!StringUtils.hasText(callGraphJson)) {
            return null;
        }
        try {
            JSONObject inner = JSON.parseObject(callGraphJson.trim());
            String rel = inner.getString("relationship");
            if (!StringUtils.hasText(rel)) {
                return null;
            }
            StringBuilder sb = new StringBuilder();
            for (String key : rel.split("->")) {
                JSONObject node = inner.getJSONObject(key.trim());
                if (node == null) {
                    continue;
                }
                JSONObject props = node.getJSONObject("properties");
                String className = props != null ? props.getString("className") : null;
                String method = props != null ? props.getString("name") : null;
                if (!StringUtils.hasText(method)) {
                    method = node.getString("name");
                }
                if (!StringUtils.hasText(method)) {
                    continue;
                }
                String label = StringUtils.hasText(className)
                        ? shortClass(className) + "." + method
                        : method;
                if (sb.length() > 0) {
                    sb.append(" → ");
                }
                sb.append(clip(label, 48));
            }
            return sb.length() > 0 ? clip(sb.toString(), 200) : null;
        } catch (Exception e) {
            return null;
        }
    }

    /** 全限定类名 → 短类名（末段；内部类保留 $ 段）。 */
    private static String shortClass(String className) {
        if (className == null) {
            return null;
        }
        String trimmed = className.trim();
        int dot = trimmed.lastIndexOf('.');
        return dot >= 0 && dot < trimmed.length() - 1 ? trimmed.substring(dot + 1) : trimmed;
    }

    // ------------------------------------------------------------------
    // 四、覆盖与质量
    // ------------------------------------------------------------------

    private Map<String, Object> buildCoverage(Long projectId, Map<String, Object> batch) {
        Map<String, Object> coverage = new LinkedHashMap<String, Object>();
        if (jdbcTemplate == null) {
            return coverage;
        }
        try {
            // 链契约与边守门计数
            List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                    "SELECT event_type, COUNT(*) AS cnt FROM ai_audit_logs "
                            + "WHERE project_id = ? AND event_type IN ("
                            + "'CHAIN_CONTRACT_PASSED','CHAIN_CONTRACT_REPAIRED','CHAIN_CONTRACT_VIOLATION',"
                            + "'EDGE_INTAKE','DEFECT_AUDIT_SKIPPED','DEFECT_AUDIT_FAILED') "
                            + "GROUP BY event_type",
                    projectId);
            Map<String, Long> counts = new LinkedHashMap<String, Long>();
            for (Map<String, Object> row : rows) {
                counts.put(String.valueOf(row.get("event_type")),
                        ((Number) row.get("cnt")).longValue());
            }
            coverage.put("events", counts);
            // 边守门明细合计
            Long edgeEvents = counts.get("EDGE_INTAKE");
            if (edgeEvents != null && edgeEvents.longValue() > 0) {
                long injected = 0;
                long corroborated = 0;
                long rejected = 0;
                List<Map<String, Object>> edgeRows = jdbcTemplate.queryForList(
                        "SELECT detail_json FROM ai_audit_logs "
                                + "WHERE project_id = ? AND event_type = 'EDGE_INTAKE' ORDER BY id DESC LIMIT 100",
                        projectId);
                for (Map<String, Object> row : edgeRows) {
                    JSONObject detail = parseJson(row.get("detail_json"));
                    if (detail == null) {
                        continue;
                    }
                    injected += detail.getLongValue("injected");
                    corroborated += detail.getLongValue("corroborated");
                    rejected += detail.getLongValue("rejected");
                }
                Map<String, Long> edgeTotals = new LinkedHashMap<String, Long>();
                edgeTotals.put("injected", Long.valueOf(injected));
                edgeTotals.put("corroborated", Long.valueOf(corroborated));
                edgeTotals.put("rejected", Long.valueOf(rejected));
                coverage.put("edgeIntake", edgeTotals);
            }
            // 跳过/失败明细（最近 5 条带原因与目标缺陷号）
            List<Map<String, Object>> skipped = jdbcTemplate.queryForList(
                    "SELECT event_type, error_message, created_at, defect_id FROM ai_audit_logs "
                            + "WHERE project_id = ? AND event_type IN ('DEFECT_AUDIT_SKIPPED','DEFECT_AUDIT_FAILED') "
                            + "ORDER BY id DESC LIMIT 5",
                    projectId);
            List<Map<String, Object>> skipList = new ArrayList<Map<String, Object>>();
            for (Map<String, Object> row : skipped) {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                m.put("type", row.get("event_type"));
                Object defectId = row.get("defect_id");
                if (defectId != null) {
                    m.put("defectId", defectId);
                }
                m.put("error", clip(row.get("error_message") != null
                        ? String.valueOf(row.get("error_message")) : null, 100));
                m.put("at", logTimeToLocal(row.get("created_at")));
                skipList.add(m);
            }
            coverage.put("skippedRecent", skipList);
            // 批次完成后新增的审计失败数——报告新鲜度信号（提示本报告未含其结果）
            Object completedAt = batch != null ? batch.get("completedAt") : null;
            if (completedAt != null) {
                try {
                    // 界限与 created_at 用同一时间基准：还原成审计日志表里的 UTC 文本，按字符串比较
                    //（MySQL 把字符串转成 DATETIME 时不做时区换算）。此前用 Timestamp.valueOf(本地文本)
                    // 再经驱动按连接时区换算，界限被提前了 8 小时，批次之前的失败也被算成「批次之后」
                    String bound = localTextToLogTimeText(String.valueOf(completedAt));
                    Integer after = bound == null ? null : jdbcTemplate.queryForObject(
                            "SELECT COUNT(*) FROM ai_audit_logs "
                                    + "WHERE project_id = ? AND event_type = 'DEFECT_AUDIT_FAILED' AND created_at > ?",
                            Integer.class, projectId, bound);
                    coverage.put("failuresAfterBatch", Integer.valueOf(after == null ? 0 : after.intValue()));
                } catch (Exception e) {
                    log.debug("批次后失败计数查询失败 projectId={}：{}", projectId, e.getMessage());
                }
            }
        } catch (Exception e) {
            log.warn("覆盖统计查询失败 projectId={}：{}", projectId, e.getMessage());
        }
        return coverage;
    }

    // ------------------------------------------------------------------
    // Markdown 渲染
    // ------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private String renderMarkdown(Map<String, Object> report) {
        StringBuilder md = new StringBuilder();
        Map<String, Object> header = (Map<String, Object>) report.get("header");
        if (header != null) {
            md.append("# 批次审计报告\n\n");
            md.append("> 项目 ").append(header.get("projectId"));
            Map<String, Object> batch = (Map<String, Object>) header.get("batch");
            if (batch != null) {
                if (batch.get("model") != null) {
                    md.append(" · 模型 ").append(batch.get("model"));
                }
                if (batch.get("completedAt") != null) {
                    md.append(" · 批次完成 ").append(batch.get("completedAt"));
                }
            }
            md.append("\n>\n> 已审 ").append(safe(header.get("auditedCount")))
                    .append(" / 项目发现 ").append(safe(header.get("projectTotal")))
                    .append(" · 报告生成 ").append(safe(header.get("generatedAt")))
                    .append("\n>\n> **").append(header.get("verdictLine")).append("**\n\n");
        }
        List<Map<String, Object>> defects = (List<Map<String, Object>>) report.get("defects");
        if (defects != null && !defects.isEmpty()) {
            md.append("## 风险明细（去重后 ").append(defects.size()).append(" 项）\n\n");
            md.append("| # | 类型 | 严重度 | 位置 | 结论 | 判定 | 调用链 | 链处置 |\n");
            md.append("|---|---|---|---|---|---|---|---|\n");
            for (Map<String, Object> d : defects) {
                String conclusion = safe(d.get("conclusion"));
                Integer dupCount = (Integer) d.get("duplicateCount");
                if (dupCount != null && dupCount.intValue() > 1) {
                    conclusion += "（同点重复 " + dupCount + " 条"
                            + (Boolean.TRUE.equals(d.get("conclusionConflict")) ? "，结论冲突" : "") + "）";
                }
                String typeCell = safe(d.get("type"));
                String standard = VulnStandardMapping.label(d.get("type") != null
                        ? String.valueOf(d.get("type")) : null);
                if (standard != null) {
                    typeCell += "（" + standard + "）";
                }
                md.append("| #").append(d.get("defectId"))
                        .append(" | ").append(typeCell)
                        .append(" | ").append(safe(d.get("severity")))
                        .append(" | `").append(safe(d.get("location"))).append("`")
                        .append(" | ").append(conclusion)
                        .append(" | ").append(safe(d.get("decision")))
                        .append(" | ").append(safe(d.get("path")))
                        .append(" | ").append(chainSummaryText(d.get("chainSummary")))
                        .append(" |\n");
            }
            md.append('\n');
            // 证据摘录：每条缺陷的逐路径判定依据（污点源/汇点/净化/传播路径）与修复建议
            boolean hasEvidence = false;
            StringBuilder evidence = new StringBuilder();
            for (Map<String, Object> d : defects) {
                List<Map<String, Object>> paths = (List<Map<String, Object>>) d.get("paths");
                boolean rowHasEvidence = (paths != null && !paths.isEmpty())
                        || d.get("recommendation") != null
                        || d.get("poc") != null;
                if (!rowHasEvidence) {
                    continue;
                }
                if (!hasEvidence) {
                    evidence.append("### 证据摘录\n\n");
                    hasEvidence = true;
                }
                evidence.append("#### #").append(d.get("defectId")).append(" `")
                        .append(safe(d.get("location"))).append("`（")
                        .append(safe(d.get("conclusion"))).append("）\n");
                String standard = VulnStandardMapping.label(d.get("type") != null
                        ? String.valueOf(d.get("type")) : null);
                if (standard != null) {
                    evidence.append("- 标准映射：").append(standard).append('\n');
                }
                if (d.get("confidence") instanceof Number) {
                    evidence.append("- 引擎置信度：")
                            .append(Math.round(((Number) d.get("confidence")).doubleValue() * 100))
                            .append("%\n");
                }
                if (d.get("entryType") != null) {
                    evidence.append("- 入口类型：").append(d.get("entryType")).append('\n');
                }
                appendPocMarkdown(evidence, d.get("poc"));
                if (paths != null) {
                    for (Map<String, Object> p : paths) {
                        evidence.append("- 路径 ").append(p.get("pathIndex"));
                        if (p.get("vulnerable") != null) {
                            evidence.append("（").append(p.get("vulnerable")).append("）");
                        }
                        // 一号多路径（P1 代表口径）：确认路径为漏洞级代表证据（编号即代表 PoC 来源）
                        if (Boolean.TRUE.equals(p.get("representative"))) {
                            evidence.append("【代表】");
                        }
                        evidence.append("：\n");
                        appendEvidenceLine(evidence, "污点源", p.get("sourceEvidence"));
                        appendEvidenceLine(evidence, "到达汇点", p.get("sinkEvidence"));
                        appendEvidenceLine(evidence, "净化缺失", p.get("sanitizerEvidence"));
                        appendEvidenceLine(evidence, "传播路径", p.get("propagation"));
                        // 利用方式与可利用数据包（此前仅入结构化行未渲染，报告看不到 PoC）
                        appendEvidenceLine(evidence, "利用方式", p.get("exploitationSteps"));
                        appendPocPacketMarkdown(evidence, p.get("pocHttpRequest"));
                    }
                }
                appendEvidenceLine(evidence, "修复建议", d.get("recommendation"));
                evidence.append('\n');
            }
            md.append(evidence);
        }
        Map<String, Object> debrief = (Map<String, Object>) report.get("debrief");
        if (debrief != null) {
            md.append(renderDebriefMarkdown(debrief));
        }
        Map<String, Object> coverage = (Map<String, Object>) report.get("coverage");
        if (coverage != null && !coverage.isEmpty()) {
            md.append("## 覆盖与质量\n\n");
            Map<String, Long> events = (Map<String, Long>) coverage.get("events");
            if (events != null && !events.isEmpty()) {
                long contractTotal = events.getOrDefault("CHAIN_CONTRACT_PASSED", 0L)
                        + events.getOrDefault("CHAIN_CONTRACT_REPAIRED", 0L)
                        + events.getOrDefault("CHAIN_CONTRACT_VIOLATION", 0L);
                if (contractTotal > 0) {
                    md.append("- 链契约：通过 ").append(events.getOrDefault("CHAIN_CONTRACT_PASSED", 0L))
                            .append(" · 修复 ").append(events.getOrDefault("CHAIN_CONTRACT_REPAIRED", 0L))
                            .append(" · 违规 ").append(events.getOrDefault("CHAIN_CONTRACT_VIOLATION", 0L)).append('\n');
                }
            }
            Map<String, Long> edge = (Map<String, Long>) coverage.get("edgeIntake");
            if (edge != null) {
                md.append("- 边守门：入图 ").append(edge.get("injected"))
                        .append(" · 已证 ").append(edge.get("corroborated"))
                        .append(" · 拒绝 ").append(edge.get("rejected")).append('\n');
            }
            List<Map<String, Object>> skipped = (List<Map<String, Object>>) coverage.get("skippedRecent");
            if (skipped != null && !skipped.isEmpty()) {
                md.append("- 跳过/失败 ").append(skipped.size()).append(" 条（最近）：\n");
                for (Map<String, Object> s : skipped) {
                    md.append("  - ").append(s.get("type"));
                    if (s.get("defectId") != null) {
                        md.append(" #").append(s.get("defectId"));
                    }
                    md.append(" @").append(s.get("at"))
                            .append(" ").append(s.get("error") != null ? s.get("error") : "").append('\n');
                }
            }
            Integer failuresAfter = (Integer) coverage.get("failuresAfterBatch");
            if (failuresAfter != null && failuresAfter.intValue() > 0) {
                md.append("- ⚠ 批次完成后又有 ").append(failuresAfter)
                        .append(" 次审计失败，本报告未包含其结果\n");
            }
        }
        return md.toString();
    }

    private static void appendEvidenceLine(StringBuilder sb, String label, Object value) {
        if (value == null || !StringUtils.hasText(String.valueOf(value))) {
            return;
        }
        sb.append("  - ").append(label).append("：").append(String.valueOf(value).replace("\n", " ")).append('\n');
    }

    /** 可利用数据包 → Markdown 缩进 http 围栏（保留换行，可直接复制重放；不用 appendEvidenceLine 压成单行）。 */
    private static void appendPocPacketMarkdown(StringBuilder sb, Object value) {
        if (value == null || !StringUtils.hasText(String.valueOf(value))) {
            return;
        }
        sb.append("  - 可利用数据包：\n\n    ```http\n");
        for (String line : String.valueOf(value).split("\n", -1)) {
            sb.append("    ").append(line.trim()).append('\n');
        }
        sb.append("    ```\n");
    }

    /** PoC 请求模板 → Markdown（推断路由 + 参数载荷 + 预期 + 可复制 curl）。 */
    @SuppressWarnings("unchecked")
    private static void appendPocMarkdown(StringBuilder sb, Object poc) {
        if (!(poc instanceof Map)) {
            return;
        }
        Map<String, Object> pocMap = (Map<String, Object>) poc;
        List<Map<String, Object>> requests = (List<Map<String, Object>>) pocMap.get("requests");
        if (requests == null || requests.isEmpty()) {
            return;
        }
        sb.append("  - PoC 请求模板（路由为框架约定推断，仅用于已授权测试）：\n");
        for (Map<String, Object> r : requests) {
            sb.append("    - `").append(r.get("method")).append(' ')
                    .append(r.get("path") != null ? r.get("path") : "(入口路由待确认)").append('`');
            Map<String, String> params = (Map<String, String>) r.get("params");
            if (params != null && !params.isEmpty()) {
                StringBuilder ps = new StringBuilder();
                for (Map.Entry<String, String> e : params.entrySet()) {
                    if (ps.length() > 0) {
                        ps.append("、");
                    }
                    ps.append(e.getKey()).append('=').append(e.getValue());
                }
                sb.append(" 参数：").append(ps);
            }
            sb.append('\n');
            sb.append("      预期：").append(safeNoNewline(r.get("expected"))).append('\n');
            if (r.get("curl") != null) {
                sb.append("      `").append(r.get("curl")).append("`\n");
            }
        }
    }

    private static String safeNoNewline(Object value) {
        return value != null ? String.valueOf(value).replace("\n", " ") : "—";
    }

    private static String chainSummaryText(Object chainSummary) {
        if (!(chainSummary instanceof Map)) {
            return "—";
        }
        Map<?, ?> m = (Map<?, ?>) chainSummary;
        return "确认 " + m.get("CONFIRMED") + " / 否决 " + m.get("REFUTED")
                + " / 存疑 " + m.get("INCONCLUSIVE");
    }

    private static String safe(Object value) {
        return value != null ? String.valueOf(value).replace("|", "\\|").replace("\n", " ") : "—";
    }

    private static void copyIfPresent(Map<String, Object> target, JSONObject detail, String key) {
        if (detail.containsKey(key)) {
            target.put(key, detail.get(key));
        }
    }

    private static JSONObject parseJson(Object value) {
        if (value == null) {
            return null;
        }
        try {
            String text = String.valueOf(value).trim();
            if (text.isEmpty() || text.charAt(0) != '{') {
                return null;
            }
            return JSON.parseObject(text);
        } catch (Exception e) {
            return null;
        }
    }

    private static String clip(String text, int max) {
        if (text == null || text.length() <= max) {
            return text;
        }
        return text.substring(0, max) + "…";
    }
}
