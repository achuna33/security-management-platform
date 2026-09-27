package com.codeaudit.code_audit_backend.audit.ai.report;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 12-批次审计报告——把每次 LLM 扫描沉淀的审计记忆装订成交付物。
 * 四章：报告头（一句话定调）/ 风险明细（结论+链路+链处置）/ 系统性发现（复盘，可选）/
 * 覆盖与质量（契约/守门/跳过——诚实面）。
 * 事实段纯模板拼装（不进 LLM）；叙述段复用复盘 Agent 并标注模型生成。
 */
@Service
@Slf4j
public class BatchAuditReportService {

    private static final int MAX_DEFECTS = 50;

    private final VulnerabilityService vulnerabilityService;
    private final com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService chainStoreService;
    private final AuditDebriefService debriefService;
    private final JdbcTemplate jdbcTemplate;

    public BatchAuditReportService(
            @Autowired(required = false) VulnerabilityService vulnerabilityService,
            @Autowired(required = false) com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService chainStoreService,
            @Autowired(required = false) AuditDebriefService debriefService,
            @Autowired(required = false) JdbcTemplate jdbcTemplate) {
        this.vulnerabilityService = vulnerabilityService;
        this.chainStoreService = chainStoreService;
        this.debriefService = debriefService;
        this.jdbcTemplate = jdbcTemplate;
    }

    /** 组装报告。withDebrief=false 跳过复盘叙述段（零 LLM 成本路径）。 */
    public Map<String, Object> buildReport(Long projectId, boolean withDebrief) {
        Map<String, Object> report = new LinkedHashMap<String, Object>();
        report.put("projectId", projectId);
        try {
            List<VulnerabilityDTO> audited = collectAudited(projectId);
            Map<String, Object> header = buildHeader(projectId, audited);
            report.put("header", header);
            List<Map<String, Object>> defects = buildDefectRows(audited);
            report.put("defects", defects);
            report.put("coverage", buildCoverage(projectId));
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
        List<VulnerabilityDTO> all = vulnerabilityService.getVulnerabilitiesByProjectId(projectId);
        List<VulnerabilityDTO> audited = new ArrayList<VulnerabilityDTO>();
        if (all == null) {
            return audited;
        }
        for (int i = all.size() - 1; i >= 0 && audited.size() < MAX_DEFECTS; i--) {
            VulnerabilityDTO v = all.get(i);
            if (v != null && StringUtils.hasText(v.getAiAuditConclusion())) {
                audited.add(v);
            }
        }
        return audited;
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

    private Map<String, Object> buildHeader(Long projectId, List<VulnerabilityDTO> audited) {
        Map<String, Object> header = new LinkedHashMap<String, Object>();
        header.put("projectId", projectId);
        Map<String, Object> batch = latestBatch(projectId);
        header.put("batch", batch);
        header.put("generatedAt", java.time.LocalDateTime.now().toString());
        // 一句话总结论：确认 X（高/中/低）· 误报 Y · 待人工复核 Z
        int confirmed = 0;
        int falsePositive = 0;
        int needsReview = 0;
        int high = 0;
        int medium = 0;
        int low = 0;
        for (VulnerabilityDTO v : audited) {
            String conclusion = v.getAiAuditConclusion() == null ? "" : v.getAiAuditConclusion().trim();
            if (conclusion.contains("不是漏洞") || conclusion.contains("误报")) {
                falsePositive++;
            } else if (conclusion.contains("人工复核") || conclusion.contains("需要复核")) {
                needsReview++;
            } else if (StringUtils.hasText(conclusion)) {
                confirmed++;
                String severity = v.getSeverity() == null ? "" : v.getSeverity().trim();
                if (severity.contains("高")) {
                    high++;
                } else if (severity.contains("中")) {
                    medium++;
                } else {
                    low++;
                }
            }
        }
        header.put("confirmed", Integer.valueOf(confirmed));
        header.put("falsePositive", Integer.valueOf(falsePositive));
        header.put("needsReview", Integer.valueOf(needsReview));
        header.put("confirmedHigh", Integer.valueOf(high));
        header.put("confirmedMedium", Integer.valueOf(medium));
        header.put("confirmedLow", Integer.valueOf(low));
        header.put("verdictLine", "确认 " + confirmed + "（高 " + high + " / 中 " + medium + " / 低 " + low
                + "）· 误报 " + falsePositive + " · 待人工复核 " + needsReview);
        return header;
    }

    /** 最近一次批次窗口（BATCH_START → BATCH_COMPLETE）与模型信息。 */
    private Map<String, Object> latestBatch(Long projectId) {
        Map<String, Object> batch = new LinkedHashMap<String, Object>();
        if (jdbcTemplate == null) {
            return batch;
        }
        try {
            List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                    "SELECT event_type, status, model_name, detail_json, created_at FROM ai_audit_logs "
                            + "WHERE project_id = ? AND event_type IN ('BATCH_START','BATCH_COMPLETE') "
                            + "ORDER BY id DESC LIMIT 10",
                    projectId);
            Collections.reverse(rows);
            Map<String, Object> start = null;
            Map<String, Object> complete = null;
            for (Map<String, Object> row : rows) {
                if (start == null && "BATCH_START".equals(row.get("event_type"))) {
                    start = row;
                } else if (start != null && "BATCH_COMPLETE".equals(row.get("event_type"))) {
                    complete = row;
                    break;
                }
            }
            if (start != null) {
                batch.put("startedAt", String.valueOf(start.get("created_at")));
                batch.put("model", start.get("model_name"));
            }
            if (complete != null) {
                batch.put("completedAt", String.valueOf(complete.get("created_at")));
                JSONObject detail = parseJson(complete.get("detail_json"));
                if (detail != null) {
                    copyIfPresent(batch, detail, "total");
                    copyIfPresent(batch, detail, "processed");
                    copyIfPresent(batch, detail, "skipped");
                    copyIfPresent(batch, detail, "failed");
                }
            }
        } catch (Exception e) {
            log.warn("批次信息查询失败 projectId={}：{}", projectId, e.getMessage());
        }
        return batch;
    }

    // ------------------------------------------------------------------
    // 二、风险明细
    // ------------------------------------------------------------------

    private List<Map<String, Object>> buildDefectRows(List<VulnerabilityDTO> audited) {
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        for (VulnerabilityDTO v : audited) {
            Map<String, Object> row = new LinkedHashMap<String, Object>();
            row.put("defectId", v.getId());
            row.put("type", clip(v.getType(), 40));
            row.put("severity", v.getSeverity());
            String location = (StringUtils.hasText(v.getFile()) ? v.getFile() : "")
                    + (StringUtils.hasText(v.getMethodName()) ? "#" + v.getMethodName() : "");
            row.put("location", clip(location, 90));
            row.put("conclusion", clip(v.getAiAuditConclusion(), 40));
            // 聚合 JSON → 判定码中文 + 路径文本
            String[] digestAndPath = aggregateDigest(v.getAiAuditResult());
            row.put("decision", digestAndPath[0]);
            row.put("path", digestAndPath[1]);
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

    /** 聚合 JSON → [判定中文, 路径文本]。解析失败回退空。 */
    private static String[] aggregateDigest(String aiAuditResult) {
        String[] out = {null, null};
        if (!StringUtils.hasText(aiAuditResult)) {
            return out;
        }
        try {
            JSONObject root = JSON.parseObject(aiAuditResult.trim());
            String decision = root.getString("decision");
            out[0] = decision != null
                    ? com.codeaudit.code_audit_backend.audit.ai.crossdefect.CrossDefectContextPrompts
                            .decisionZhPublic(decision)
                    : null;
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

    private Map<String, Object> buildCoverage(Long projectId) {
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
            // 跳过/失败明细（最近 5 条带原因）
            List<Map<String, Object>> skipped = jdbcTemplate.queryForList(
                    "SELECT event_type, error_message, created_at FROM ai_audit_logs "
                            + "WHERE project_id = ? AND event_type IN ('DEFECT_AUDIT_SKIPPED','DEFECT_AUDIT_FAILED') "
                            + "ORDER BY id DESC LIMIT 5",
                    projectId);
            List<Map<String, Object>> skipList = new ArrayList<Map<String, Object>>();
            for (Map<String, Object> row : skipped) {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                m.put("type", row.get("event_type"));
                m.put("error", clip(row.get("error_message") != null
                        ? String.valueOf(row.get("error_message")) : null, 100));
                m.put("at", String.valueOf(row.get("created_at")));
                skipList.add(m);
            }
            coverage.put("skippedRecent", skipList);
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
            md.append("\n>\n> **").append(header.get("verdictLine")).append("**\n\n");
        }
        List<Map<String, Object>> defects = (List<Map<String, Object>>) report.get("defects");
        if (defects != null && !defects.isEmpty()) {
            md.append("## 风险明细\n\n");
            md.append("| # | 类型 | 严重度 | 位置 | 结论 | 判定 | 调用链 | 链处置 |\n");
            md.append("|---|---|---|---|---|---|---|---|\n");
            for (Map<String, Object> d : defects) {
                md.append("| #").append(d.get("defectId"))
                        .append(" | ").append(safe(d.get("type")))
                        .append(" | ").append(safe(d.get("severity")))
                        .append(" | `").append(safe(d.get("location"))).append("`")
                        .append(" | ").append(safe(d.get("conclusion")))
                        .append(" | ").append(safe(d.get("decision")))
                        .append(" | ").append(safe(d.get("path")))
                        .append(" | ").append(chainSummaryText(d.get("chainSummary")))
                        .append(" |\n");
            }
            md.append('\n');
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
                md.append("- 链契约：通过 ").append(events.getOrDefault("CHAIN_CONTRACT_PASSED", 0L))
                        .append(" · 修复 ").append(events.getOrDefault("CHAIN_CONTRACT_REPAIRED", 0L))
                        .append(" · 违规 ").append(events.getOrDefault("CHAIN_CONTRACT_VIOLATION", 0L)).append('\n');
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
                    md.append("  - ").append(s.get("type")).append(" @").append(s.get("at"))
                            .append(" ").append(s.get("error") != null ? s.get("error") : "").append('\n');
                }
            }
        }
        return md.toString();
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
