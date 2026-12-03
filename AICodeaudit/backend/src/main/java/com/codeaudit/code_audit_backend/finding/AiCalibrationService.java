package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityAuditPathRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * AI 结论与人工结论的一致比例（结果体验 v2 TODO-240，设计稿 §6.3「AI 校准」）。
 * 人工结论本身可能有误，所以只叫「一致率」，不叫准确率；样本不足 30 条不给比例。
 *
 * <p>口径（类的每个数字都与之一一对应）：</p>
 * <ul>
 *   <li>只统计「AI 结论早于人工处置」的样本——AI 在人工之后才下结论的（比如人工处置后重审）不算；</li>
 *   <li>AI 结论用 {@link NextStepResolver#aiVerdictOf} 归一（白名单值是带全角感叹号的
 *       「存在漏洞！」「不是漏洞！」，不自写子串匹配），只取 vulnerable / not_vulnerable 两类
 *       终局结论：uncertain / unaudited / failed / exempt 都不是真伪判断，不计入样本；</li>
 *   <li>AI 审计时间 = {@code vulnerability_audit_paths} 里该台账全部路径行的最后更新时间
 *       （AI 结论写回时刷新；未刷新过的行退回创建时间），经快照行 finding_id 关联聚合取得——
 *       不在 SQL 里读 {@code ai_audit_result} MEDIUMTEXT；</li>
 *   <li>人工结论时间 = 处置流水里<b>第一条</b>构成人工结论的记录（{@code status_change} 且
 *       after.status ∈ {confirmed, false_positive, ignored, risk_accepted, fixed}，或
 *       {@code auto_close_confirm}——自动关闭的人工确认也算人工；{@code ai_auto_apply} 不是人工）；
 *       样本的窗口按这条时间过滤；</li>
 *   <li>人工方向按台账<b>当前</b>状态判：是漏洞 = confirmed / fixed；不是漏洞 = false_positive；
 *       ignored / risk_accepted 不是真伪判断，不计入样本；</li>
 *   <li>agree = AI 与人工同向。解析失败 / 脏数据跳过单条，不让整页 500。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AiCalibrationService {

    /** 样本不足阈值：低于它不显示比例（固定句「样本不足（n=12），暂无一致率」）。 */
    public static final int MIN_SAMPLES = 30;
    /** 缺省统计窗口（天）。 */
    public static final int DEFAULT_WINDOW_DAYS = 30;

    private static final String TYPE_UNKNOWN = "UNKNOWN";

    private final ProjectFindingRepository projectFindingRepository;
    private final VulnerabilityAuditPathRepository auditPathRepository;
    private final FindingRowEnhancer rowEnhancer;
    private final FindingFollowUpFacts followUpFacts;
    private final ObjectMapper objectMapper;

    /**
     * 一个项目的一致率聚合。windowDays 非正时按缺省 30。
     * 响应字段严格按前端 {@code AiCalibration}；取不到的 rate 为 null，不伪造默认值。
     */
    public Map<String, Object> calibration(Long projectId, Integer windowDays) {
        int days = windowDays != null && windowDays > 0 ? windowDays : DEFAULT_WINDOW_DAYS;
        List<Long> projects = new ArrayList<Long>();
        projects.add(projectId);
        return toResponse(projectId, days, compute(projectId, projects, days));
    }

    /** 跨项目的总体样本（治理面板用）：各项目的 samples / agree 逐项相加后再判阈值。 */
    public Overall overall(Collection<Long> projectIds, Integer windowDays) {
        int days = windowDays != null && windowDays > 0 ? windowDays : DEFAULT_WINDOW_DAYS;
        List<Long> projects = new ArrayList<Long>(projectIds);
        Aggregates aggregates = compute(null, projects, days);
        Overall overall = new Overall();
        overall.samples = aggregates.overallSamples;
        overall.agree = aggregates.overallAgree;
        return overall;
    }

    /* ═══════════════════ 计算 ═══════════════════ */

    private Aggregates compute(Long projectId, Collection<Long> projectIds, int windowDays) {
        Aggregates aggregates = new Aggregates();
        LocalDateTime windowStart = LocalDateTime.now().minusDays(windowDays);
        LocalDateTime now = LocalDateTime.now();

        // 1. 台账的轻量事实（AI 结论、复核码、人工状态、标题；一条投影查询）
        Map<Long, FindingLightRow> rows = loadLightRows(projectId, projectIds);
        if (rows.isEmpty()) {
            return aggregates;
        }

        // 2. AI 审计时间（审计路径窄列聚合；一条查询）与类型（代表快照行；批量回查）
        Map<Long, LocalDateTime> aiTimes = loadAiTimes(projectId, projectIds);
        Map<Long, FindingSnapshotFacts> facts = rowEnhancer.snapshotFacts(rows.keySet());

        // 3. 第一条人工结论时间（流水投影 + 解析；一条查询）
        Map<Long, Map<Long, LocalDateTime>> humanTimesByProject =
                followUpFacts.firstManualConclusionTimes(projectIds);

        for (Map.Entry<Long, FindingLightRow> entry : rows.entrySet()) {
            FindingLightRow row = entry.getValue();
            String verdict = verdictOf(row);
            if (verdict == null) {
                continue;
            }
            LocalDateTime humanTime = humanTimeOf(humanTimesByProject, row);
            if (humanTime == null || humanTime.isBefore(windowStart) || humanTime.isAfter(now)) {
                continue;
            }
            LocalDateTime aiTime = aiTimes.get(row.getId());
            if (aiTime == null || !aiTime.isBefore(humanTime)) {
                continue;
            }
            String humanVerdict = humanVerdictOf(row.getStatus());
            if (humanVerdict == null) {
                continue;
            }
            aggregates.add(verdict, typeOf(row, facts.get(row.getId())), humanVerdict.equals(verdict));
        }
        return aggregates;
    }

    private Map<Long, FindingLightRow> loadLightRows(Long projectId, Collection<Long> projectIds) {
        Map<Long, FindingLightRow> rows = new LinkedHashMap<Long, FindingLightRow>();
        try {
            List<Object[]> columns = projectIds.size() == 1 && projectId != null
                    ? projectFindingRepository.findLightRowsByProjectId(projectId)
                    : projectFindingRepository.findLightRowsByProjectIdIn(projectIds);
            if (columns != null) {
                for (Object[] column : columns) {
                    FindingLightRow row = FindingLedgerQueryService.toLightRow(column, objectMapper);
                    if (row != null && row.getId() != null) {
                        rows.put(row.getId(), row);
                    }
                }
            }
        } catch (Exception ex) {
            log.warn("AI 校准读取台账轻量投影失败: {}", ex.getMessage());
        }
        return rows;
    }

    private Map<Long, LocalDateTime> loadAiTimes(Long projectId, Collection<Long> projectIds) {
        Map<Long, LocalDateTime> times = new HashMap<Long, LocalDateTime>();
        try {
            List<Object[]> rows = projectIds.size() == 1 && projectId != null
                    ? auditPathRepository.findLatestAuditPathTimesByFindingId(projectId)
                    : auditPathRepository.findLatestAuditPathTimesByFindingIds(projectIds);
            if (rows != null) {
                for (Object[] row : rows) {
                    if (row == null || row.length < 2) {
                        continue;
                    }
                    Long findingId = row[0] instanceof Number ? ((Number) row[0]).longValue() : null;
                    LocalDateTime time = FindingFollowUpFacts.toLocalDateTime(row[row.length - 1]);
                    if (findingId != null && time != null) {
                        times.put(findingId, time);
                    }
                }
            }
        } catch (Exception ex) {
            log.warn("AI 校准读取审计路径时间失败: {}", ex.getMessage());
        }
        return times;
    }

    /** 一条台账的第一条人工结论时间（跨项目结果扁平化后按 findingId 查）。 */
    private static LocalDateTime humanTimeOf(Map<Long, Map<Long, LocalDateTime>> humanTimesByProject,
                                             FindingLightRow row) {
        for (Map<Long, LocalDateTime> times : humanTimesByProject.values()) {
            LocalDateTime time = times.get(row.getId());
            if (time != null) {
                return time;
            }
        }
        return null;
    }

    /** AI 终局结论：只取 vulnerable / not_vulnerable；豁免、审计失败、未审计、不确定都不是终局。 */
    static String verdictOf(FindingLightRow row) {
        NextStepResolver.Input input = new NextStepResolver.Input()
                .aiAuditConclusion(row.getAiAuditConclusion())
                .reviewReasonCode(row.getReviewReasonCode());
        String verdict = NextStepResolver.aiVerdictOf(input);
        return NextStepResolver.AI_VULNERABLE.equals(verdict) || NextStepResolver.AI_NOT_VULNERABLE.equals(verdict)
                ? verdict : null;
    }

    /** 人工方向（按台账当前状态）：是漏洞 = confirmed / fixed；不是漏洞 = false_positive；其余 null。 */
    static String humanVerdictOf(String status) {
        String normalized = status == null ? null : status.trim().toLowerCase(Locale.ROOT);
        if (FindingStatus.CONFIRMED.getValue().equals(normalized)
                || FindingStatus.FIXED.getValue().equals(normalized)) {
            return NextStepResolver.AI_VULNERABLE;
        }
        if (FindingStatus.FALSE_POSITIVE.getValue().equals(normalized)) {
            return NextStepResolver.AI_NOT_VULNERABLE;
        }
        return null;
    }

    /** 类型：代表快照行的漏洞类型码优先，退回标题解析（与修复点聚合同款），取不到 UNKNOWN。 */
    static String typeOf(FindingLightRow row, FindingSnapshotFacts facts) {
        String base = facts != null && facts.getVulnType() != null && !facts.getVulnType().isEmpty()
                ? facts.getVulnType() : FindingLedgerQueryService.ruleOfTitle(row.getTitle());
        return base != null && !base.isEmpty() ? base : TYPE_UNKNOWN;
    }

    /* ═══════════════════ 响应 ═══════════════════ */

    private Map<String, Object> toResponse(Long projectId, int windowDays, Aggregates aggregates) {
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("projectId", projectId);
        response.put("windowDays", windowDays);
        response.put("minSamples", MIN_SAMPLES);
        response.put("overall", bucket(aggregates.overallSamples, aggregates.overallAgree));
        Map<String, Object> byVerdict = new LinkedHashMap<String, Object>();
        byVerdict.put("vulnerable", bucket(aggregates.vulnerableSamples, aggregates.vulnerableAgree));
        byVerdict.put("not_vulnerable", bucket(aggregates.notVulnerableSamples, aggregates.notVulnerableAgree));
        response.put("byVerdict", byVerdict);
        List<Map<String, Object>> byType = new ArrayList<Map<String, Object>>();
        for (Map.Entry<String, int[]> entry : new TreeMap<String, int[]>(aggregates.byType).entrySet()) {
            Map<String, Object> row = new LinkedHashMap<String, Object>();
            row.put("type", entry.getKey());
            row.put("label", entry.getKey());
            row.put("samples", entry.getValue()[0]);
            row.put("agree", entry.getValue()[1]);
            row.put("rate", rate(entry.getValue()[0], entry.getValue()[1]));
            byType.add(row);
        }
        response.put("byType", byType);
        return response;
    }

    private static Map<String, Object> bucket(int samples, int agree) {
        Map<String, Object> bucket = new LinkedHashMap<String, Object>();
        bucket.put("samples", samples);
        bucket.put("agree", agree);
        bucket.put("rate", rate(samples, agree));
        return bucket;
    }

    /** 与人工一致的比例（0–1，保留两位小数）；样本不足 30 为 null——只给样本数，不冒充比例。 */
    static Double rate(int samples, int agree) {
        if (samples < MIN_SAMPLES) {
            return null;
        }
        return Math.round(agree * 100.0 / samples) / 100.0;
    }

    /* ═══════════════════ 结构 ═══════════════════ */

    /** 跨项目的总体样本数与一致数（治理面板把各项目相加后再判阈值）。 */
    public static final class Overall {
        private int samples;
        private int agree;

        public Overall() {
        }

        public Overall(int samples, int agree) {
            this.samples = samples;
            this.agree = agree;
        }

        public int getSamples() {
            return samples;
        }

        public int getAgree() {
            return agree;
        }
    }

    /** 样本计数器：总桶 + 按 AI 结论分桶 + 按类型分桶。 */
    private static final class Aggregates {
        private int overallSamples;
        private int overallAgree;
        private int vulnerableSamples;
        private int vulnerableAgree;
        private int notVulnerableSamples;
        private int notVulnerableAgree;
        private final Map<String, int[]> byType = new HashMap<String, int[]>();

        private void add(String verdict, String type, boolean agree) {
            overallSamples++;
            if (agree) {
                overallAgree++;
            }
            if (NextStepResolver.AI_VULNERABLE.equals(verdict)) {
                vulnerableSamples++;
                if (agree) {
                    vulnerableAgree++;
                }
            } else {
                notVulnerableSamples++;
                if (agree) {
                    notVulnerableAgree++;
                }
            }
            int[] bucket = byType.get(type);
            if (bucket == null) {
                bucket = new int[2];
                byType.put(type, bucket);
            }
            bucket[0]++;
            if (agree) {
                bucket[1]++;
            }
        }
    }
}
