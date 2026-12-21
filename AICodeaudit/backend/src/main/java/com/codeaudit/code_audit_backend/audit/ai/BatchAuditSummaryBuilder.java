package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.report.BatchAuditReportService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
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
                    outcome.result = payload.getAiAuditResult() != null
                            ? payload.getAiAuditResult() : payload.getDefect().getAiAuditResult();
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
        /** 缺陷级回答原文（聚合 JSON），误报理由从这里取 */
        String result;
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
                    // 误报也要给理由：只列名字的「误报 5 条」让人无法判断能不能信。
                    // conclusion 是归一化后的结论标签（恒为「不是漏洞！」），真正的理由在 reason：
                    // 模型回答里第一处答「否」的问句的证据首句；旧消息没有 reason，前端退回显示标签
                    entry.put("conclusion", snippet(outcome.conclusion));
                    String reason = notVulnerableReason(outcome.result);
                    if (reason != null) {
                        entry.put("reason", reason);
                    }
                    falsePositive.add(entry);
                } else if (BUCKET_CONFIRMED.equals(bucket)) {
                    // 确认与复核同样给理由：只列名字的清单让人无法判断这条结论凭什么
                    confirmed.add(findingEntry(id, outcome, candidate, confirmedReason(outcome.result)));
                } else {
                    // NEEDS_REVIEW，或已审计但结论为空（保守交人工）
                    review.add(findingEntry(id, outcome, candidate, reviewReason(outcome.result)));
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
        if (result.getReason() != null) {
            // 未完成原因（门禁未过等）：总结卡标题按 failed 显示，原因写在这里
            summary.put("reason", snippet(result.getReason()));
        }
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
        return findingEntry(id, outcome, candidate, null);
    }

    /** reason：这条结论的依据（后端从模型回答里截成一句；旧消息没有该字段，前端不显示）。 */
    private static Map<String, Object> findingEntry(Long id, DefectOutcome outcome, Map<String, Object> candidate,
                                                    String reason) {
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
        if (reason != null) {
            entry.put("reason", reason);
        }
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

    // ── 结论理由（误报 / 确认 / 需复核）───────────────────────────────────

    /** 三段论三问及各自的证据字段：按「污点源 → Sink 可达 → 无有效净化」的顺序，第一处答「否」的即不成立的那一环。 */
    private static final String[][] TRIAD_GATES = {
            {"taint_source_ok", "taint_source_evidence"},
            {"reaches_sink_ok", "reaches_sink_evidence"},
            {"no_effective_sanitizer_ok", "sanitizer_evidence"}};
    /** 确认漏洞的成立依据：依次取「到达 Sink」「污点源」「无净化」的证据首句。 */
    private static final String[] CONFIRMED_EVIDENCE_FIELDS = {
            "reaches_sink_evidence", "taint_source_evidence", "sanitizer_evidence"};
    /** 首句太短（如「类型—语义错配。」）时续取下一句的长度门槛。 */
    private static final int REASON_MIN_LEAD_CHARS = 16;
    /** 单条理由的长度上限（模型的否决原因常在 200 字上下，上限要容得下一整句）。 */
    private static final int REASON_CHARS = 240;
    /** 多条理由合并后的长度上限。 */
    private static final int REASON_MAX_CHARS = REASON_CHARS * 2;
    /**
     * 两条理由的字符二元组 Jaccard 相似度达到该值视为同义重复、只留先出现的。实测（项目 64 批次 #250）：
     * 同一缺陷两条不同链的理由相似度 0.2–0.36，只是措辞相近的同义改写 0.6 以上——阈值取在两者之间偏保守的一侧。
     */
    static final double NEAR_DUPLICATE_SIMILARITY = 0.65;
    /** 分句开头的编号：「(2)」「（3）」「1)」「①」「4.」「5、」（「4.」后面不能紧跟数字，避免误伤版本号）。 */
    private static final java.util.regex.Pattern LEADING_ENUMERATOR = java.util.regex.Pattern.compile(
            "^\\s*(?:\\(\\d{1,2}\\)|（\\d{1,2}）|\\d{1,2}\\)|[①-⑳]|\\d{1,2}[.、](?![0-9]))\\s*");
    /** 秘密存在型等非污点类型的证据开头的问句标签：「第2问 credential_usage（…）：」。 */
    private static final java.util.regex.Pattern LEADING_QUESTION_LABEL = java.util.regex.Pattern.compile(
            "^第[一二三四五六七八九十\\d]+问\\s*[A-Za-z_]+\\s*(?:（[^）]*）)?\\s*[:：]\\s*");
    private static final ObjectMapper JSON_MAPPER = new ObjectMapper();

    /**
     * 误报理由。优先取模型对每条注入链写下的否决原因（路径回答里的 chains[].refuteReason，verdict=REFUTED，
     * 按链去重、同一条链取先出现的）；回答里没有逐链原因时，退回取第一处答「否」的问句的证据首句。
     * 多条理由用「；」连接，相同或近义重复的只留一条。回答有两种形态——聚合形态（pathResults[] 里各带一份路径回答）
     * 与单路径形态（问句字段就在根上）。读不出 JSON、或两种来源都取不到时返回 null，调用方不写该字段。
     */
    static String notVulnerableReason(String aiAuditResult) {
        JsonNode root = parseAnswer(aiAuditResult);
        if (root == null) {
            return null;
        }
        Map<String, String> refuted = new LinkedHashMap<>();
        Set<String> gateReasons = new LinkedHashSet<>();
        for (JsonNode answer : pathAnswers(root)) {
            int before = refuted.size();
            for (JsonNode chain : answer.path("chains")) {
                String reason = chain == null ? null : leadSentences(chain.path("refuteReason").asText(null));
                if (reason == null || !"REFUTED".equalsIgnoreCase(chain.path("verdict").asText(null))) {
                    continue;
                }
                String chainId = chain.path("chainId").asText("");
                refuted.putIfAbsent(chainId.isEmpty() ? reason : chainId, reason);
            }
            if (refuted.size() == before) {
                String reason = gateReason(answer);
                if (reason != null) {
                    gateReasons.add(reason);
                }
            }
        }
        return joinReasons(refuted.isEmpty() ? gateReasons : refuted.values());
    }

    /**
     * 确认漏洞的成立依据：代表路径（聚合回答的 representativePathId；没有就取第一条判「存在漏洞」的）的回答里
     * 「污点到达 Sink」那一问的证据首句，没有时依次退回污点源、净化的证据，再没有才看其他路径。
     */
    static String confirmedReason(String aiAuditResult) {
        JsonNode root = parseAnswer(aiAuditResult);
        if (root == null) {
            return null;
        }
        JsonNode representative = representativeAnswer(root);
        if (representative != null) {
            String reason = evidenceLead(representative);
            if (reason != null) {
                return reason;
            }
        }
        for (JsonNode answer : pathAnswers(root)) {
            if (answer == representative) {
                continue;
            }
            String reason = evidenceLead(answer);
            if (reason != null) {
                return reason;
            }
        }
        return null;
    }

    private static String evidenceLead(JsonNode answer) {
        for (String field : CONFIRMED_EVIDENCE_FIELDS) {
            String reason = leadSentences(answer.path(field).asText(null));
            if (reason != null) {
                return reason;
            }
        }
        return null;
    }

    private static JsonNode representativeAnswer(JsonNode root) {
        JsonNode pathResults = root.get("pathResults");
        if (pathResults == null || !pathResults.isArray()) {
            return root;
        }
        String representativeId = root.path("representativePathId").asText(null);
        JsonNode fallback = null;
        for (JsonNode row : pathResults) {
            JsonNode answer = pathAnswer(row);
            if (answer == null) {
                continue;
            }
            if (representativeId != null && representativeId.equals(row.path("id").asText(""))) {
                return answer;
            }
            if (fallback == null && answer.path("is_vulnerable").asText("").contains("存在漏洞")) {
                fallback = answer;
            }
        }
        return fallback;
    }

    /**
     * 需人工复核的原因：路径回答里的复核原因码译成中文（码表与前端 reviewReason.ts 同文案；码表没收录的码原样给出，
     * 不吞掉）。模型原判「存在漏洞」、被守门降级复核的回答里留有 original_model_answer——把它的依据首句接在后面，
     * 复核的人才知道模型当初看到了什么。没有原因码时退回第一处答「未知」的问句的证据首句。
     */
    static String reviewReason(String aiAuditResult) {
        JsonNode root = parseAnswer(aiAuditResult);
        if (root == null) {
            return null;
        }
        List<String> parts = new ArrayList<>();
        for (JsonNode answer : pathAnswers(root)) {
            String code = firstNonEmpty(answer.path("review_reason").asText(null),
                    answer.path("review_reason_code").asText(null));
            String label = code == null ? null : reviewReasonLabel(code);
            String evidence = originalModelEvidence(answer);
            if (label == null && evidence == null) {
                evidence = unknownGateReason(answer);
            }
            if (label == null && evidence == null) {
                continue;
            }
            parts.add(label == null ? evidence : evidence == null ? label : label + "；模型原判「存在漏洞」：" + evidence);
        }
        if (parts.isEmpty()) {
            // 结论为空、只有聚合层写了复核原因码的回答
            String rootCode = firstNonEmpty(root.path("review_reason").asText(null),
                    root.path("review_reason_code").asText(null));
            if (rootCode != null) {
                parts.add(reviewReasonLabel(rootCode));
            }
        }
        return joinReasons(parts);
    }

    /** 复核原因码 → 中文。码形如「主码」「主码[错误码]」「主码;后缀归因」：只译主码，方括号里的错误码附在后面。 */
    static String reviewReasonLabel(String code) {
        String trimmed = code.trim();
        String main = trimmed;
        int semicolon = main.indexOf(';');
        if (semicolon >= 0) {
            main = main.substring(0, semicolon).trim();
        }
        String detail = null;
        int bracket = main.indexOf('[');
        if (bracket >= 0 && main.endsWith("]")) {
            detail = main.substring(bracket + 1, main.length() - 1);
            main = main.substring(0, bracket).trim();
        }
        String label = REVIEW_REASON_LABELS.get(main);
        if (label == null) {
            return trimmed;
        }
        return detail == null || detail.isEmpty() ? label : label + "（" + detail + "）";
    }

    /** 模型原判的依据首句（原判不是「存在漏洞」时不取——那不是「看到了什么」而是没看出来）。 */
    private static String originalModelEvidence(JsonNode answer) {
        JsonNode original = answer.path("original_model_answer").isTextual()
                ? parseAnswer(answer.path("original_model_answer").asText()) : null;
        if (original == null || !original.path("is_vulnerable").asText("").contains("存在漏洞")) {
            return null;
        }
        return evidenceLead(original);
    }

    private static String firstNonEmpty(String first, String second) {
        if (first != null && !first.trim().isEmpty()) {
            return first;
        }
        return second != null && !second.trim().isEmpty() ? second : null;
    }

    /** 第一处答「未知」的问句的证据首句。 */
    private static String unknownGateReason(JsonNode answer) {
        for (String[] gate : TRIAD_GATES) {
            String verdict = answer.path(gate[0]).asText(null);
            if (verdict != null && "未知".equals(verdict.trim())) {
                String reason = leadSentences(answer.path(gate[1]).asText(null));
                if (reason != null) {
                    return reason;
                }
            }
        }
        return null;
    }

    /** 复核原因码的中文说明。与前端 utils/reviewReason.ts 的码表同文案（总结是后端生成的纯文本，不查前端）；后端新增码须两处同步。 */
    private static final Map<String, String> REVIEW_REASON_LABELS;
    static {
        Map<String, String> labels = new HashMap<String, String>();
        labels.put("SUPPLEMENT_UNRESOLVED", "送码未解析");
        labels.put("SUPPLEMENT_EXHAUSTED", "补码用尽");
        labels.put("EVIDENCE_GAP", "证据缺口");
        labels.put("MODEL_UNCERTAIN", "模型未决");
        labels.put("MODEL_UNCERTAIN_NOT_TERMINAL", "模型未给出终局结论");
        labels.put("CONCLUSION_UNPARSEABLE", "模型结论无法解析");
        labels.put("EVIDENCE_INCOMPLETE", "证据不完整");
        labels.put("CONTEXT_TRUNCATED", "上下文被截断");
        labels.put("FINDING_EVIDENCE_MISSING", "漏洞证据缺失");
        labels.put("PLAN_MANDATORY_INCOMPLETE", "必检计划未完成");
        labels.put("RELATED_METHOD_UNRESOLVED", "关联方法体缺失");
        labels.put("REQUIRED_PROJECT_CODE_MISSING", "项目源码缺失");
        labels.put("PATH_AUDIT_FAILED", "路径审计失败（基础设施故障，重审可解）");
        labels.put("PATH_AUDIT_SKIPPED", "路径审计被跳过（非豁免，重审可解）");
        labels.put("EXEMPT_CODE_ZONE", "代码豁免区（第三方/依赖代码，不适用 AI 审计）");
        labels.put("AI_BUDGET_EXCEEDED", "批次 token 预算熔断（未审计，可续跑）");
        labels.put("BUDGET_EXCEEDED", "批次 token 预算熔断（未审计，可续跑）");
        labels.put("CONFIRMED_WITHOUT_POC", "确认漏洞缺少可复现利用步骤（PoC），已降级复核");
        labels.put("POC_MISSING", "确认漏洞缺少可复现利用步骤（PoC），已降级复核");
        labels.put("CONFIRMED_WITH_POC_ROUTE_MISMATCH", "PoC 请求行与入口权威路由不一致（打不存在接口），已降级复核");
        labels.put("POC_ROUTE_MISMATCH", "PoC 请求行与入口权威路由不一致（打不存在接口），已降级复核");
        labels.put("CONFIRMED_WITH_POC_PARAM_MISMATCH", "PoC 参数名与入口形参不一致（无法绑定生效），已降级复核");
        labels.put("POC_PARAM_MISMATCH", "PoC 参数名与入口形参不一致（无法绑定生效），已降级复核");
        labels.put("CHAIN_CLOSURE_FRAME_BUDGET", "链证据补齐受限（帧注入预算）");
        labels.put("CHAIN_CLOSURE_ROUND_BUDGET", "链证据补齐受限（补码轮预算）");
        labels.put("GLOBAL_EVIDENCE_VERIFY_FAILED", "全局证据服务端复验未通过（未继承）");
        REVIEW_REASON_LABELS = Collections.unmodifiableMap(labels);
    }

    /** 模型回答里的路径回答（聚合形态逐路径二次解码；单路径形态就是根节点本身）。 */
    private static List<JsonNode> pathAnswers(JsonNode root) {
        List<JsonNode> answers = new ArrayList<>();
        JsonNode pathResults = root.get("pathResults");
        if (pathResults != null && pathResults.isArray()) {
            for (JsonNode path : pathResults) {
                JsonNode answer = pathAnswer(path);
                if (answer != null) {
                    answers.add(answer);
                }
            }
        } else {
            answers.add(root);
        }
        return answers;
    }

    /** 聚合里的路径行把路径回答原样放在 aiAuditResult 字符串里（二次编码）；单路径形态的节点本身就是回答。 */
    private static JsonNode pathAnswer(JsonNode node) {
        if (node == null || !node.isObject()) {
            return null;
        }
        if (node.has(TRIAD_GATES[0][0]) || node.has("chains")) {
            return node;
        }
        return node.path("aiAuditResult").isTextual() ? parseAnswer(node.path("aiAuditResult").asText()) : null;
    }

    /** 第一处答「否」的问句的证据首句。 */
    private static String gateReason(JsonNode answer) {
        for (String[] gate : TRIAD_GATES) {
            if (isNo(answer.path(gate[0]).asText(null))) {
                String reason = leadSentences(answer.path(gate[1]).asText(null));
                if (reason != null) {
                    return reason;
                }
            }
        }
        return null;
    }

    /**
     * 多条理由各自以句号收尾，连接时去掉前面几条末尾的句号。与已保留的某条近义重复的理由不再加入
     * （同一缺陷的两条链常把同一个否决点各写一遍）。
     */
    private static String joinReasons(Iterable<String> reasons) {
        List<String> kept = new ArrayList<String>();
        for (String reason : reasons) {
            boolean duplicate = false;
            for (String existing : kept) {
                if (bigramSimilarity(existing, reason) >= NEAR_DUPLICATE_SIMILARITY) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                kept.add(reason);
            }
        }
        Iterator<String> it = kept.iterator();
        if (!it.hasNext()) {
            return null;
        }
        StringBuilder joined = new StringBuilder();
        boolean more;
        do {
            joined.append(it.next());
            more = it.hasNext();
            if (more) {
                int last = joined.length() - 1;
                if (joined.charAt(last) == '。') {
                    joined.setLength(last);
                }
                joined.append('；');
            }
        } while (more);
        return joined.length() > REASON_MAX_CHARS ? joined.substring(0, REASON_MAX_CHARS) + "…" : joined.toString();
    }

    /** 字符二元组的 Jaccard 相似度（不计空白与标点）：衡量两段中文说的是不是同一件事。 */
    static double bigramSimilarity(String left, String right) {
        Set<String> leftGrams = bigrams(left);
        Set<String> rightGrams = bigrams(right);
        if (leftGrams.isEmpty() || rightGrams.isEmpty()) {
            return 0;
        }
        int common = 0;
        for (String gram : leftGrams) {
            if (rightGrams.contains(gram)) {
                common++;
            }
        }
        return (double) common / (leftGrams.size() + rightGrams.size() - common);
    }

    private static Set<String> bigrams(String text) {
        String cleaned = text.replaceAll("[\\s，。；：、（）()「」'\"…·]", "");
        Set<String> grams = new HashSet<String>();
        for (int i = 0; i + 1 < cleaned.length(); i++) {
            grams.add(cleaned.substring(i, i + 2));
        }
        return grams;
    }

    private static boolean isNo(String value) {
        if (value == null) {
            return false;
        }
        String v = value.trim();
        return "否".equals(v) || "no".equalsIgnoreCase(v) || "false".equalsIgnoreCase(v);
    }

    /**
     * 一段文字的首句（去掉行内代码反引号、去掉开头的编号）；首句过短时续到第二句。
     * 超过 {@link #REASON_CHARS} 时不按长度硬截——模型的否决原因常是一长句，结论在句尾，
     * 截前半句会读成相反的意思。按全角分号切成分句后分两种写法：
     * 末分句以转折词开头（「…确为可控污点；但 Sink 的路径参数为常量…不成立」）——结论在末分句，保留末分句，
     * 首分句放得下才带上；其余（「命令注入不成立：(1)…；(2)…；(3)…。」）——总述在首分句，保留首分句，
     * 再接模型自己的收尾句（首句之后的那一句），末分句放得下才带。都没有可切的边界才硬截。
     */
    private static String leadSentences(String text0) {
        if (text0 == null || text0.trim().isEmpty()) {
            return null;
        }
        String text = text0.replace("`", "").replaceAll("\\s+", " ").trim();
        int first = text.indexOf('。');
        int end = first < 0 ? text.length() : first + 1;
        if (first >= 0 && end < REASON_MIN_LEAD_CHARS) {
            int second = text.indexOf('。', end);
            end = second < 0 ? text.length() : second + 1;
        }
        String lead = text.substring(0, end);
        if (lead.length() <= REASON_CHARS) {
            return stripLeadingLabel(lead);
        }
        boolean closed = lead.charAt(lead.length() - 1) == '。';
        String body = closed ? lead.substring(0, lead.length() - 1) : lead;
        // 只认全角分号 / 逗号：代码片段里的半角逗号不是句子边界
        List<String> parts = clauses(body);
        if (parts.size() < 2) {
            return cutAtClauseEnd(lead, closed);
        }
        String head = stripLeadingLabel(parts.get(0));
        String rawTail = parts.get(parts.size() - 1);
        String tail = stripLeadingAdversative(rawTail);
        String headTail = head + "…" + tail + "。";
        if (headTail.length() <= REASON_CHARS) {
            return headTail;
        }
        if (tail.length() != rawTail.length()) {
            // 结论在末分句：只留末分句
            if (tail.length() + 1 > REASON_CHARS) {
                tail = cutAtClauseEnd(tail, false);
                return tail.endsWith("…") ? tail : tail + "。";
            }
            return tail + "。";
        }
        // 总述在首分句：首分句…收尾句（首分句之后、首句之外的那一句是模型自己的结论）
        String closing = closingSentence(text, end);
        if (closing != null && head.length() + 1 + closing.length() <= REASON_CHARS) {
            return head + "…" + closing;
        }
        if (tail.length() + 1 > REASON_CHARS) {
            tail = cutAtClauseEnd(tail, false);
            return tail.endsWith("…") ? tail : tail + "。";
        }
        return tail + "。";
    }

    /** 首句之后的一句（到下一个句号为止；没有句号就到末尾）；首句已是全文时返回 null。 */
    private static String closingSentence(String text, int leadEnd) {
        if (leadEnd >= text.length()) {
            return null;
        }
        String rest = text.substring(leadEnd).trim();
        int next = rest.indexOf('。');
        String closing = stripLeadingLabel(next < 0 ? rest : rest.substring(0, next + 1)).trim();
        return closing.isEmpty() ? null : closing;
    }

    /**
     * 按全角分号切分句；分句开头的编号去掉（「(2) 唯一进入命令串的…」→「唯一进入命令串的…」），
     * 总述冒号后面紧跟的编号也去掉（「命令注入不成立：(1) proc_open 执行的…」）。
     */
    private static List<String> clauses(String body) {
        List<String> parts = new ArrayList<String>();
        for (String clause : body.split("；")) {
            String part = stripLeadingEnumerator(clause.trim())
                    .replaceFirst("(?<=[：:])\\s*\\(\\d{1,2}\\)\\s*", "");
            if (!part.isEmpty()) {
                parts.add(part);
            }
        }
        return parts;
    }

    static String stripLeadingEnumerator(String text) {
        return LEADING_ENUMERATOR.matcher(text).replaceFirst("");
    }

    /** 理由开头的装饰：编号、问句标签（「第2问 credential_usage：」）。 */
    private static String stripLeadingLabel(String text) {
        return LEADING_QUESTION_LABEL.matcher(stripLeadingEnumerator(text)).replaceFirst("");
    }

    /** 末分句单独成句时去掉开头的转折词（「但 Sink 的路径参数…」→「Sink 的路径参数…」）。 */
    private static String stripLeadingAdversative(String clause) {
        return stripLeadingLabel(clause).replaceFirst("^(但是|但|然而|不过)是?", "").trim();
    }

    /** 退到上限内最后一个全角逗号处截断并加省略号；退无可退才按长度硬截。 */
    private static String cutAtClauseEnd(String text, boolean dropTrailingPeriod) {
        String body = dropTrailingPeriod && text.endsWith("。") ? text.substring(0, text.length() - 1) : text;
        for (int i = Math.min(REASON_CHARS, body.length()) - 1; i >= REASON_MIN_LEAD_CHARS; i--) {
            char c = body.charAt(i);
            if (c == '，' || c == '；') {
                return body.substring(0, i) + "…";
            }
        }
        return body.substring(0, Math.min(REASON_CHARS, body.length())) + "…";
    }

    /** 模型回答按 JSON 读：去掉思考段与代码围栏，取最外层花括号；读不了或不是对象返回 null。 */
    private static JsonNode parseAnswer(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        String body = raw.replaceAll("(?is)<think(?:ing)?\\b[^>]*>.*?</think(?:ing)?>", "")
                .replaceAll("(?is)^```[a-zA-Z]*\\s*", "")
                .replaceAll("(?is)```$", "")
                .trim();
        int start = body.indexOf('{');
        int end = body.lastIndexOf('}');
        if (start < 0 || end <= start) {
            return null;
        }
        try {
            JsonNode node = JSON_MAPPER.readTree(body.substring(start, end + 1));
            return node != null && node.isObject() ? node : null;
        } catch (Exception e) {
            return null;
        }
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
