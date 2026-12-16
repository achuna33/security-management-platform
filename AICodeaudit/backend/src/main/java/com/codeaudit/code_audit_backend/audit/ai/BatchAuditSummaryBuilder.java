package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.report.BatchAuditReportService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 批量审计收尾总结（纯函数，不进 LLM）：批次结束时把记录器累计的逐缺陷终态装订成
 * 「可读正文 + 结构化摘要」，由 {@link BatchAuditSessionRecorder} 作为会话最后一条消息落库
 * （category=batch_summary），前端渲染为总结卡片。回答「这批审计到底查出了什么」——
 * 此前收尾只留一行完成/跳过/失败计数，结论分桶与发现清单要离开会话才能看到。
 *
 * <p>口径：
 * <ul>
 *   <li>按缺陷计数（按 defectId 去重，以缺陷级聚合事件为准），与批次报告同口径；任务摘要
 *       resultSummary 里的三态计数按审计目标计，多路径批次两者可能不同；</li>
 *   <li>分桶沿用 {@link BatchAuditReportService#conclusionBucket}（「需要复核」「人工复核」均归复核）；
 *       已审计但结论为空的缺陷保守归入需复核；</li>
 *   <li>优先级：缺陷级结论 &gt; 失败 &gt; 跳过 &gt; 未处理（候选清单里没有任何终态事件，取消批次时出现）；</li>
 *   <li>清单条数设上限（回放按页拉取，单条消息不宜过重），超出部分只计数并记入 truncated。</li>
 * </ul>
 */
final class BatchAuditSummaryBuilder {

    static final String SCHEMA = "batch_summary/1";
    /** 确认 / 需复核 / 误报清单条数上限。 */
    static final int MAX_FINDINGS_LISTED = 100;
    /** 失败 / 跳过清单条数上限。 */
    static final int MAX_ISSUES_LISTED = 50;
    /** 清单条目里的结论 / 原因摘要长度上限。 */
    static final int SNIPPET_CHARS = 200;
    /** 可读正文里每个清单最多列出的条数。 */
    private static final int TEXT_LIST_LINES = 20;

    // 与 BatchAuditReportService 的 BUCKET_* / SEV_* 常量同值（那边为私有常量）
    private static final String BUCKET_CONFIRMED = "CONFIRMED";
    private static final String BUCKET_FALSE_POSITIVE = "FALSE_POSITIVE";
    private static final String SEV_CRITICAL = "critical";
    private static final String SEV_HIGH = "high";
    private static final String SEV_MEDIUM = "medium";
    private static final String SEV_LOW = "low";
    private static final String[] SEVERITY_KEYS = {"critical", "high", "medium", "low", "other"};
    private static final String[] SEVERITY_LABELS = {"严重", "高", "中", "低", "其他"};

    private BatchAuditSummaryBuilder() {
    }

    /** 装订结果：text 进消息正文（任何纯文本消费者可读），summary 进 contextMetadataJson.summary。 */
    static final class Built {
        final String text;
        final Map<String, Object> summary;

        Built(String text, Map<String, Object> summary) {
            this.text = text;
            this.summary = summary;
        }
    }

    /** 逐缺陷终态累计（线程安全：审计并发线程各自回调；同缺陷的更新在 compute 内串行）。 */
    static final class OutcomeTally {

        private final ConcurrentHashMap<Long, DefectOutcome> outcomes = new ConcurrentHashMap<>();

        /** 缺陷级（带 DTO）事件覆盖写结论；路径级事件只登记缺陷与模型快照，不给结论。 */
        void saved(HitDefectAuditSavedPayload payload) {
            if (payload == null || payload.getDefectId() == null) {
                return;
            }
            boolean defectLevel = payload.getDefect() != null;
            outcomes.compute(payload.getDefectId(), (k, existing) -> {
                DefectOutcome outcome = existing == null ? new DefectOutcome() : existing;
                if (outcome.modelSnapshot == null) {
                    outcome.modelSnapshot = payload.getModelSnapshot();
                }
                if (defectLevel) {
                    outcome.defect = payload.getDefect();
                    outcome.conclusion = payload.getAiAuditConclusion();
                    outcome.verdictSeen = true;
                }
                return outcome;
            });
        }

        /** 跳过 / 失败：记次数与首条 code / message（多路径的逐路径问题都落在这里）。 */
        void issue(HitDefectAuditIssuePayload payload, boolean failed) {
            if (payload == null || payload.getDefectId() == null) {
                return;
            }
            outcomes.compute(payload.getDefectId(), (k, existing) -> {
                DefectOutcome outcome = existing == null ? new DefectOutcome() : existing;
                if (outcome.modelSnapshot == null) {
                    outcome.modelSnapshot = payload.getModelSnapshot();
                }
                if (failed) {
                    outcome.failed++;
                    if (outcome.failedCode == null) {
                        outcome.failedCode = payload.getCode();
                        outcome.failedMessage = payload.getMessage();
                    }
                } else {
                    outcome.skipped++;
                    if (outcome.skippedCode == null) {
                        outcome.skippedCode = payload.getCode();
                        outcome.skippedMessage = payload.getMessage();
                    }
                }
                return outcome;
            });
        }

        DefectOutcome get(Long defectId) {
            return outcomes.get(defectId);
        }

        Set<Long> ids() {
            return outcomes.keySet();
        }

        /** 首个带审计模型的快照（按 defectId 升序取，结果确定）。 */
        HitDefectAuditModelSnapshot firstModel() {
            return outcomes.keySet().stream().sorted()
                    .map(outcomes::get)
                    .map(o -> o.modelSnapshot)
                    .filter(m -> m != null && m.getLlmModelAudit() != null && !m.getLlmModelAudit().trim().isEmpty())
                    .findFirst().orElse(null);
        }
    }

    private static final class DefectOutcome {
        VulnerabilityDTO defect;
        String conclusion;
        boolean verdictSeen;
        HitDefectAuditModelSnapshot modelSnapshot;
        int failed;
        String failedCode;
        String failedMessage;
        int skipped;
        String skippedCode;
        String skippedMessage;
    }

    /** 收尾首行（与改造前的批次结束事件行同文；总结生成失败时记录器退化为只写这一行）。 */
    static String finishLine(HitDefectAuditBatchResult result) {
        // 2026-12 暂停续跑：预算熔断挂起不是「结束」——首行明示暂停与挂起数，续跑入口在批次进度卡
        if ("paused".equals(result.getStatus())) {
            return "⏸ 批次暂停（token 预算熔断）：完成 " + result.getProcessed()
                    + " / 跳过 " + result.getSkippedCount()
                    + " / 失败 " + result.getFailedCount()
                    + " / 挂起待续跑 " + result.getPausedCount()
                    + " / 总数 " + result.getTotal();
        }
        String status = "cancelled".equals(result.getStatus()) ? "（已取消）"
                : "failed".equals(result.getStatus()) ? "（未完成）" : "";
        return "🏁 批次结束" + status + "：完成 " + result.getProcessed()
                + " / 跳过 " + result.getSkippedCount()
                + " / 失败 " + result.getFailedCount()
                + " / 总数 " + result.getTotal();
    }

    static Built build(HitDefectAuditBatchResult result, OutcomeTally tally, Long projectId,
                       Long startedAtMillis, long finishedAtMillis) {
        // 候选快照：批次开始时的全部候选（含互斥跳过的），用于给无 DTO 的缺陷补名称/位置
        Map<Long, Map<String, Object>> candidates = new LinkedHashMap<>();
        if (result.getDefects() != null) {
            for (Map<String, Object> defect : result.getDefects()) {
                Long id = asLong(defect.get("id"));
                if (id != null) {
                    candidates.put(id, defect);
                }
            }
        }
        // 候选 ∪ 出现过终态事件的缺陷（候选快照缺席时仍有终态）
        Set<Long> ids = new LinkedHashSet<>(candidates.keySet());
        ids.addAll(tally.ids());

        List<Map<String, Object>> confirmed = new ArrayList<>();
        List<Map<String, Object>> review = new ArrayList<>();
        List<Map<String, Object>> falsePositive = new ArrayList<>();
        List<Map<String, Object>> failed = new ArrayList<>();
        List<Map<String, Object>> skipped = new ArrayList<>();
        int unprocessed = 0;
        for (Long id : ids) {
            DefectOutcome outcome = tally.get(id);
            Map<String, Object> candidate = candidates.get(id);
            if (outcome != null && outcome.verdictSeen) {
                String bucket = BatchAuditReportService.conclusionBucket(outcome.conclusion);
                if (BUCKET_FALSE_POSITIVE.equals(bucket)) {
                    Map<String, Object> entry = new LinkedHashMap<>();
                    entry.put("defectId", id);
                    entry.put("name", displayName(id, outcome.defect, candidate));
                    entry.put("severity", rawSeverity(outcome.defect, candidate));
                    falsePositive.add(entry);
                } else if (BUCKET_CONFIRMED.equals(bucket)) {
                    confirmed.add(findingEntry(id, outcome, candidate));
                } else {
                    // NEEDS_REVIEW，或已审计但结论为空（保守交人工）
                    review.add(findingEntry(id, outcome, candidate));
                }
            } else if (outcome != null && outcome.failed > 0) {
                failed.add(issueEntry(id, outcome, candidate, true));
            } else if (outcome != null && outcome.skipped > 0) {
                skipped.add(issueEntry(id, outcome, candidate, false));
            } else {
                unprocessed++;
            }
        }
        Comparator<Map<String, Object>> bySeverityThenId = Comparator
                .comparingInt((Map<String, Object> e) -> severityRank(String.valueOf(e.get("severity"))))
                .thenComparingLong(e -> ((Number) e.get("defectId")).longValue());
        confirmed.sort(bySeverityThenId);
        review.sort(bySeverityThenId);

        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("defectTotal", ids.size());
        counts.put("confirmed", confirmed.size());
        counts.put("review", review.size());
        counts.put("falsePositive", falsePositive.size());
        counts.put("skipped", skipped.size());
        counts.put("failed", failed.size());
        counts.put("unprocessed", unprocessed);

        Map<String, Object> severity = new LinkedHashMap<>();
        severity.put("confirmed", severitySplit(confirmed));
        severity.put("review", severitySplit(review));

        Map<String, Object> targets = new LinkedHashMap<>();
        targets.put("total", result.getTotal());
        targets.put("processed", result.getProcessed());
        targets.put("skipped", result.getSkippedCount());
        targets.put("failed", result.getFailedCount());
        // 2026-12 暂停续跑：挂起数与预算用量（status=paused 时前端据此给续跑提示）
        targets.put("paused", result.getPausedCount());
        if ("paused".equals(result.getStatus())) {
            targets.put("budgetMaxTokens", result.getBudgetMaxTokens());
            targets.put("budgetUsedTokens", result.getBudgetUsedTokens());
        }

        Map<String, Object> truncated = new LinkedHashMap<>();
        truncated.put("confirmed", Math.max(0, confirmed.size() - MAX_FINDINGS_LISTED));
        truncated.put("review", Math.max(0, review.size() - MAX_FINDINGS_LISTED));
        truncated.put("falsePositive", Math.max(0, falsePositive.size() - MAX_FINDINGS_LISTED));
        truncated.put("failed", Math.max(0, failed.size() - MAX_ISSUES_LISTED));
        truncated.put("skipped", Math.max(0, skipped.size() - MAX_ISSUES_LISTED));

        Long durationMs = startedAtMillis == null ? null : Math.max(0L, finishedAtMillis - startedAtMillis);
        HitDefectAuditModelSnapshot modelSnapshot = tally.firstModel();
        Map<String, Object> model = null;
        if (modelSnapshot != null) {
            model = new LinkedHashMap<>();
            model.put("llmModelAudit", modelSnapshot.getLlmModelAudit());
            model.put("llmModelAuditProvider", modelSnapshot.getLlmModelAuditProvider());
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("schema", SCHEMA);
        summary.put("projectId", projectId);
        summary.put("status", "cancelled".equals(result.getStatus()) ? "cancelled"
                : "failed".equals(result.getStatus()) ? "failed"
                : "paused".equals(result.getStatus()) ? "paused" : "done");
        summary.put("finishedAt", finishedAtMillis);
        summary.put("durationMs", durationMs);
        summary.put("model", model);
        summary.put("counts", counts);
        summary.put("targets", targets);
        summary.put("severity", severity);
        summary.put("confirmed", cap(confirmed, MAX_FINDINGS_LISTED));
        summary.put("review", cap(review, MAX_FINDINGS_LISTED));
        summary.put("falsePositive", cap(falsePositive, MAX_FINDINGS_LISTED));
        summary.put("failed", cap(failed, MAX_ISSUES_LISTED));
        summary.put("skipped", cap(skipped, MAX_ISSUES_LISTED));
        summary.put("truncated", truncated);

        String text = buildText(result, counts, severity, confirmed, review, failed, durationMs, model);
        return new Built(text, summary);
    }

    // ── 正文 ─────────────────────────────────────────────────────────────

    private static String buildText(HitDefectAuditBatchResult result, Map<String, Object> counts,
                                    Map<String, Object> severity, List<Map<String, Object>> confirmed,
                                    List<Map<String, Object>> review, List<Map<String, Object>> failed,
                                    Long durationMs, Map<String, Object> model) {
        StringBuilder sb = new StringBuilder(finishLine(result));
        int defectTotal = intOf(counts.get("defectTotal"));
        if (defectTotal == 0) {
            sb.append("\n本批次没有可审计的缺陷（无候选，或候选均已处理）。");
        } else {
            sb.append("\n结论分布（按缺陷 ").append(defectTotal).append(" 个）：")
                    .append("确认 ").append(intOf(counts.get("confirmed")))
                    .append(" · 需复核 ").append(intOf(counts.get("review")))
                    .append(" · 误报 ").append(intOf(counts.get("falsePositive")))
                    .append(" · 跳过 ").append(intOf(counts.get("skipped")))
                    .append(" · 失败 ").append(intOf(counts.get("failed")));
            int unprocessed = intOf(counts.get("unprocessed"));
            if (unprocessed > 0) {
                sb.append(" · 未处理 ").append(unprocessed);
            }
        }
        if (!confirmed.isEmpty()) {
            sb.append("\n确认漏洞严重级：").append(severityLine(severity.get("confirmed")));
            sb.append("\n确认漏洞：");
            appendListLines(sb, confirmed, e -> "- [" + severityLabel(e) + "] " + findingLabel(e));
        }
        if (!review.isEmpty()) {
            sb.append("\n需复核：");
            appendInline(sb, review);
        }
        if (!failed.isEmpty()) {
            sb.append("\n审计失败：");
            appendInline(sb, failed);
        }
        // 2026-12 暂停续跑：挂起清单提示（未审计目标不进复核台账，续跑批次只重派挂起项）
        if ("paused".equals(result.getStatus()) && result.getPausedCount() > 0) {
            sb.append("\n预算熔断挂起 ").append(result.getPausedCount())
                    .append(" 项待续跑（批次进度卡可一键续跑，预算窗口重新起算）。");
        }
        if (durationMs != null) {
            sb.append("\n耗时 ").append(formatDuration(durationMs));
        }
        if (model != null && model.get("llmModelAudit") != null) {
            sb.append(durationMs != null ? " · 模型 " : "\n模型 ").append(model.get("llmModelAudit"));
        }
        return sb.toString();
    }

    /** 正文只列前 TEXT_LIST_LINES 条（结构化清单另有 MAX 上限），其余计入「另有」。 */
    private static void appendListLines(StringBuilder sb, List<Map<String, Object>> entries,
                                         java.util.function.Function<Map<String, Object>, String> line) {
        int shown = Math.min(entries.size(), TEXT_LIST_LINES);
        for (int i = 0; i < shown; i++) {
            sb.append('\n').append(line.apply(entries.get(i)));
        }
        if (entries.size() > shown) {
            sb.append("\n…另有 ").append(entries.size() - shown).append(" 条，见漏洞审计页");
        }
    }

    private static void appendInline(StringBuilder sb, List<Map<String, Object>> entries) {
        int shown = Math.min(entries.size(), TEXT_LIST_LINES);
        for (int i = 0; i < shown; i++) {
            Map<String, Object> e = entries.get(i);
            if (i > 0) {
                sb.append("、");
            }
            sb.append("#").append(e.get("defectId")).append(' ').append(e.get("name"));
            Object code = e.get("code");
            if (code != null) {
                sb.append("（").append(code).append("）");
            }
        }
        if (entries.size() > shown) {
            sb.append("…另有 ").append(entries.size() - shown).append(" 条");
        }
    }

    private static String findingLabel(Map<String, Object> e) {
        StringBuilder sb = new StringBuilder("#").append(e.get("defectId")).append(' ').append(e.get("name"));
        Object file = e.get("file");
        Object line = e.get("line");
        if (file != null) {
            sb.append("（").append(file);
            if (line != null) {
                sb.append(':').append(line);
            }
            sb.append('）');
        }
        return sb.toString();
    }

    static String formatDuration(long ms) {
        long totalSeconds = Math.max(0, ms / 1000);
        long hours = totalSeconds / 3600;
        long minutes = (totalSeconds % 3600) / 60;
        long seconds = totalSeconds % 60;
        if (hours > 0) {
            return hours + " 小时 " + minutes + " 分";
        }
        if (minutes > 0) {
            return minutes + " 分 " + seconds + " 秒";
        }
        return seconds + " 秒";
    }

    // ── 条目与分档 ───────────────────────────────────────────────────────

    private static Map<String, Object> findingEntry(Long id, DefectOutcome outcome, Map<String, Object> candidate) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("defectId", id);
        entry.put("name", displayName(id, outcome.defect, candidate));
        entry.put("type", outcome.defect != null ? outcome.defect.getType() : candidate == null ? null : candidate.get("ruleType"));
        entry.put("severity", rawSeverity(outcome.defect, candidate));
        entry.put("file", outcome.defect != null ? outcome.defect.getFile() : candidate == null ? null : candidate.get("file"));
        entry.put("methodName", outcome.defect != null ? outcome.defect.getMethodName() : candidate == null ? null : candidate.get("methodName"));
        entry.put("line", outcome.defect != null && outcome.defect.getLine() != null ? outcome.defect.getLine()
                : candidate == null ? null : candidate.get("lineNumber"));
        entry.put("conclusion", snippet(outcome.conclusion));
        return entry;
    }

    private static Map<String, Object> issueEntry(Long id, DefectOutcome outcome, Map<String, Object> candidate,
                                                  boolean failed) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("defectId", id);
        entry.put("name", displayName(id, outcome.defect, candidate));
        entry.put("severity", rawSeverity(outcome.defect, candidate));
        entry.put("code", failed ? outcome.failedCode : outcome.skippedCode);
        entry.put("message", snippet(failed ? outcome.failedMessage : outcome.skippedMessage));
        return entry;
    }

    private static String displayName(Long id, VulnerabilityDTO defect, Map<String, Object> candidate) {
        String name = BatchAuditSessionRecorder.defectName(id, defect);
        if (!name.isEmpty()) {
            return name;
        }
        if (candidate != null && candidate.get("name") != null && !String.valueOf(candidate.get("name")).trim().isEmpty()) {
            return String.valueOf(candidate.get("name")).trim();
        }
        if (candidate != null && candidate.get("ruleType") != null) {
            return String.valueOf(candidate.get("ruleType")).trim();
        }
        return "";
    }

    private static String rawSeverity(VulnerabilityDTO defect, Map<String, Object> candidate) {
        if (defect != null && defect.getSeverity() != null && !defect.getSeverity().trim().isEmpty()) {
            return defect.getSeverity().trim();
        }
        if (candidate != null && candidate.get("severity") != null
                && !String.valueOf(candidate.get("severity")).trim().isEmpty()) {
            return String.valueOf(candidate.get("severity")).trim();
        }
        return null;
    }

    private static Map<String, Object> severitySplit(List<Map<String, Object>> entries) {
        int[] sev = new int[SEVERITY_KEYS.length];
        for (Map<String, Object> e : entries) {
            sev[severityRank(String.valueOf(e.get("severity")))]++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < SEVERITY_KEYS.length; i++) {
            out.put(SEVERITY_KEYS[i], sev[i]);
        }
        return out;
    }

    /** 分档下标：0=严重 1=高 2=中 3=低 4=其他/未识别（与批次报告报告头一致）。 */
    private static int severityRank(String severity) {
        String bucket = BatchAuditReportService.severityBucket(severity);
        if (SEV_CRITICAL.equals(bucket)) {
            return 0;
        }
        if (SEV_HIGH.equals(bucket)) {
            return 1;
        }
        if (SEV_MEDIUM.equals(bucket)) {
            return 2;
        }
        if (SEV_LOW.equals(bucket)) {
            return 3;
        }
        return 4;
    }

    private static String severityLabel(Map<String, Object> entry) {
        return SEVERITY_LABELS[severityRank(String.valueOf(entry.get("severity")))];
    }

    /** 严重度分档文本：严重 a / 高 b / 中 c / 低 d（「其他」为 0 时不追加），与批次报告报告头同形。 */
    private static String severityLine(Object split) {
        if (!(split instanceof Map)) {
            return "";
        }
        Map<?, ?> s = (Map<?, ?>) split;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < SEVERITY_KEYS.length; i++) {
            int n = s.get(SEVERITY_KEYS[i]) instanceof Number ? ((Number) s.get(SEVERITY_KEYS[i])).intValue() : 0;
            if (i == SEVERITY_KEYS.length - 1 && n == 0) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(" / ");
            }
            sb.append(SEVERITY_LABELS[i]).append(' ').append(n);
        }
        return sb.toString();
    }

    // ── 通用 ─────────────────────────────────────────────────────────────

    private static <T> List<T> cap(List<T> list, int max) {
        return list.size() > max ? new ArrayList<>(list.subList(0, max)) : list;
    }

    /** 结论 / 原因摘要：压成单行并截断（完整结论在漏洞台账）。 */
    private static String snippet(String value) {
        if (value == null) {
            return null;
        }
        String squeezed = value.replaceAll("\\s+", " ").trim();
        if (squeezed.isEmpty()) {
            return null;
        }
        return squeezed.length() > SNIPPET_CHARS ? squeezed.substring(0, SNIPPET_CHARS) + "…" : squeezed;
    }

    private static Long asLong(Object value) {
        if (value instanceof Number) {
            return ((Number) value).longValue();
        }
        if (value instanceof String) {
            try {
                return Long.parseLong(((String) value).trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private static int intOf(Object value) {
        return value instanceof Number ? ((Number) value).intValue() : 0;
    }
}
