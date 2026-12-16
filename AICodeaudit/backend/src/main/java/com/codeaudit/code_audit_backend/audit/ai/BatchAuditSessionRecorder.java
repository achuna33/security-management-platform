package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 批量审计动态会话记录器：把批次过程事件聚合写入 batch_audit:{jobId} 会话，作为会话回放数据源。
 * 以 delegate 挂在 {@link JobHitDefectAuditProgressReporter} 上；所有落库 try-catch 吞异常——
 * 会话留痕是旁路，不允许影响审计主流程（同 AuditExecutionEventRecorder 哲学）。
 *
 * <p>消息模型（前端按 category 渲染）：
 * <ul>
 *   <li>{@code batch_event}：批次级系统事件（开始/统计/失败）</li>
 *   <li>{@code batch_defect}：缺陷/路径终态消息；thinking 列存该缺陷思考流缓冲，
 *       contextMetadataJson 携带 {defectId, defectName, conclusion, toolTrace}——
 *       toolTrace 条目形状与 chat Agent 循环一致（seq/turn/tool/status/durationMs），
 *       经 /chat/history 的 toolTrace 字段透出，前端按既有工具卡片渲染。</li>
 *   <li>{@code batch_summary}：批次收尾总结（会话最后一条消息；批次失败无 onDone 时不写）。
 *       正文是可读多行文本（首行为批次结束计数行），contextMetadataJson.summary 为结构化摘要
 *       （结论分桶 / 严重级分布 / 确认与复核清单等，由 {@link BatchAuditSummaryBuilder} 生成，
 *       不进 LLM），经 /chat/history 的 summary 字段透出，前端渲染为总结卡片。</li>
 * </ul>
 */
@Slf4j
public class BatchAuditSessionRecorder implements HitDefectAuditProgressReporter {

    /** 批次收尾总结消息类别（/chat/history 对该类别行附带 summary 对象）。 */
    public static final String CATEGORY_BATCH_SUMMARY = "batch_summary";

    /** 单缺陷思考流缓冲上限（防长审计把 thinking 撑爆；正文另有 60k 截断约定）。 */
    private static final int MAX_THINKING_BUFFER_CHARS = 20_000;
    /** 单缺陷工具轨迹条数上限（超出丢最旧并保留 droppedToolEvents 计数）。 */
    private static final int MAX_TOOL_TRACE_ENTRIES = 50;
    private static final int CONCLUSION_SNIPPET_CHARS = 160;

    private final AiChatSessionService sessionService;
    private final AiChatSession session;

    private final Map<Long, DefectBuffer> buffers = new ConcurrentHashMap<>();
    /** 逐缺陷终态累计：批次结束时装订成收尾总结（结论 / 跳过 / 失败），平时只累计不落库。 */
    private final BatchAuditSummaryBuilder.OutcomeTally outcomeTally = new BatchAuditSummaryBuilder.OutcomeTally();
    /** 批次开始时刻（onStart），收尾总结的耗时口径；未经 onStart 直接结束时为 null。 */
    private volatile Long startedAtMillis;

    private static final class DefectBuffer {
        final StringBuilder thinking = new StringBuilder();
        final List<Map<String, Object>> toolTrace = new ArrayList<>();
        final AtomicInteger toolSeq = new AtomicInteger();
        int droppedToolEvents;
    }

    public BatchAuditSessionRecorder(AiChatSessionService sessionService, AiChatSession session) {
        this.sessionService = sessionService;
        this.session = session;
    }

    @Override
    public void onStart(String sessionId, String scene) {
        startedAtMillis = System.currentTimeMillis();
        persistEvent("🚀 批量审计已开始");
    }

    @Override
    public void onStats(int total, Map<String, Long> byType) {
        persistEvent("共 " + total + " 条待审计" + typeSummary(byType));
    }

    @Override
    public void onStats(int total, Map<String, Long> byType, int defectTotal, int pathTotal) {
        persistEvent("共 " + pathTotal + " 条待审计（缺陷 " + defectTotal + " · 路径 " + pathTotal + "）"
                + typeSummary(byType));
    }

    @Override
    public void onProcessing(int defectCurrent, int defectTotal, Long defectId, String phase) {
        // 缺陷条目由终态消息聚合呈现；processing 仅驱动前端实时视图，无需落库
    }

    @Override
    public void onPathProcessing(int defectCurrent, int defectTotal, Long defectId, String phase,
                                 Long pathId, Integer pathIndex, Integer pathCount, String pathKeyHash) {
    }

    @Override
    public void onStreamEvent(Long activeDefectId, String event, String thinking, String answer) {
        if (activeDefectId == null || thinking == null || thinking.isEmpty()) {
            return;
        }
        DefectBuffer buffer = buffer(activeDefectId);
        synchronized (buffer) {
            if (buffer.thinking.length() < MAX_THINKING_BUFFER_CHARS) {
                buffer.thinking.append(thinking, 0, Math.min(thinking.length(),
                        MAX_THINKING_BUFFER_CHARS - buffer.thinking.length()));
            }
        }
    }

    @Override
    public void onStreamThinkingStart(Long activeDefectId) {
        buffer(activeDefectId);
    }

    @Override
    public void onStreamMessageComplete(Long activeDefectId) {
    }

    @Override
    public void onPromptSent(Long activeDefectId, String prompt) {
        // 完整 prompt 过大，不落会话（悬停查看走实时 SSE）
    }

    @Override
    public void onToolEvent(Long defectId, int turn, String toolName, long durationMs,
                            boolean success, Map<String, Object> extras) {
        DefectBuffer buffer = buffer(defectId);
        if (buffer == null) {
            return;
        }
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("seq", buffer.toolSeq.incrementAndGet());
        entry.put("turn", turn);
        entry.put("tool", toolName);
        entry.put("status", success ? "done" : "error");
        entry.put("durationMs", durationMs);
        synchronized (buffer) {
            buffer.toolTrace.add(entry);
            if (buffer.toolTrace.size() > MAX_TOOL_TRACE_ENTRIES) {
                buffer.toolTrace.remove(0);
                buffer.droppedToolEvents++;
            }
        }
    }

    @Override
    public void onSaved(HitDefectAuditSavedPayload payload) {
        if (payload == null || payload.getDefectId() == null) {
            return;
        }
        outcomeTally.saved(payload);
        boolean pathLevel = payload.getPathId() != null && payload.getDefect() == null;
        if (pathLevel) {
            persistDefect(payload.getDefectId(), null,
                    "✅ 缺陷 #" + payload.getDefectId() + " 路径 "
                            + payload.getPathIndex() + "/" + payload.getPathCount() + " 审计完成",
                    payload.getAiAuditConclusion(), null, false, payload);
            return;
        }
        persistDefect(payload.getDefectId(), payload.getDefect(),
                "✅ " + defectLabel(payload.getDefectId(), payload.getDefect())
                        + "：" + conclusionText(payload.getAiAuditConclusion()),
                payload.getAiAuditConclusion(), null, true, payload);
    }

    @Override
    public void onAggregateSaved(HitDefectAuditSavedPayload payload) {
        onSaved(payload);
    }

    @Override
    public void onSkipped(HitDefectAuditIssuePayload payload) {
        if (payload == null || payload.getDefectId() == null) {
            return;
        }
        // 2026-12 暂停续跑：熔断挂起行（status=paused）经本通道透传——留痕用挂起图标/文案，
        // 不计入跳过统计（未审计非跳过，收尾总结归「未处理」口径）
        if ("paused".equals(payload.getStatus())) {
            persistDefect(payload.getDefectId(), null,
                    "⏸ 缺陷 #" + payload.getDefectId() + " 挂起待续跑：" + safeText(payload.getMessage()),
                    null, payload.getCode(), isDefectTerminal(payload), null);
            return;
        }
        outcomeTally.issue(payload, false);
        persistDefect(payload.getDefectId(), null,
                "⏭️ 缺陷 #" + payload.getDefectId() + " 跳过：" + safeText(payload.getMessage()),
                null, payload.getCode(), isDefectTerminal(payload), null);
    }

    @Override
    public void onFailed(HitDefectAuditIssuePayload payload) {
        if (payload == null || payload.getDefectId() == null) {
            return;
        }
        outcomeTally.issue(payload, true);
        persistDefect(payload.getDefectId(), null,
                "❌ 缺陷 #" + payload.getDefectId() + " 审计失败：" + safeText(payload.getMessage())
                        + (payload.getCode() != null ? "（" + payload.getCode() + "）" : ""),
                null, payload.getCode(), isDefectTerminal(payload), null);
    }

    /**
     * 批次收尾：把逐缺陷终态装订成总结，作为会话最后一条消息（category=batch_summary）落库。
     * 总结生成失败时退化为只写批次结束计数行——收尾留痕不得影响审计主流程。
     */
    @Override
    public void onDone(HitDefectAuditBatchResult result) {
        if (result == null) {
            return;
        }
        long finishedAtMillis = System.currentTimeMillis();
        BatchAuditSummaryBuilder.Built built;
        try {
            built = BatchAuditSummaryBuilder.build(result, outcomeTally, session.getProjectId(),
                    startedAtMillis, finishedAtMillis);
        } catch (Exception e) {
            log.warn("批量审计总结生成失败，退化为批次结束计数行: {}", e.getMessage());
            persistEvent(BatchAuditSummaryBuilder.finishLine(result));
            return;
        }
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("summary", built.summary);
        try {
            sessionService.persistMessage(session, "assistant", CATEGORY_BATCH_SUMMARY,
                    built.text, null, null, JSON.toJSONString(metadata));
        } catch (Exception e) {
            log.warn("批量审计会话总结消息落库失败: {}", e.getMessage());
        }
    }

    @Override
    public void onError(String message) {
        persistEvent("❌ 批次执行失败：" + safeText(message));
    }

    @Override
    public boolean isCancelled() {
        // 取消判定由 JobHitDefectAuditProgressReporter 统一负责，delegate 不参与
        return false;
    }

    // ── 内部 ─────────────────────────────────────────────────────────────

    private DefectBuffer buffer(Long defectId) {
        if (defectId == null) {
            return null;
        }
        return buffers.computeIfAbsent(defectId, k -> new DefectBuffer());
    }

    private static boolean isDefectTerminal(HitDefectAuditIssuePayload payload) {
        // 多路径场景：仅最后一条路径（index=count）或无路径信息时视为缺陷级终态，消费思考缓冲
        return payload.getPathIndex() == null
                || payload.getPathCount() == null
                || payload.getPathIndex() >= payload.getPathCount();
    }

    private void persistDefect(Long defectId, VulnerabilityDTO defect, String content,
                               String conclusion, String errorCode, boolean consumeBuffer,
                               HitDefectAuditSavedPayload savedPayload) {
        // 思考流/工具轨迹仅在缺陷级终态消费（多路径中间消息不重复携带，缓冲留给缺陷级收口）
        DefectBuffer buffer = consumeBuffer ? buffers.remove(defectId) : null;
        String thinking = null;
        List<Map<String, Object>> toolTrace = null;
        int dropped = 0;
        if (buffer != null) {
            synchronized (buffer) {
                thinking = buffer.thinking.length() > 0 ? buffer.thinking.toString() : null;
                toolTrace = buffer.toolTrace.isEmpty() ? null : new ArrayList<>(buffer.toolTrace);
                dropped = buffer.droppedToolEvents;
            }
        }
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("defectId", defectId);
        if (defect != null || savedPayload != null) {
            metadata.put("defectName", defectName(defectId, defect));
        }
        metadata.put("conclusion", conclusion);
        if (errorCode != null) {
            metadata.put("errorCode", errorCode);
        }
        if (savedPayload != null && savedPayload.getPathId() != null) {
            metadata.put("pathId", savedPayload.getPathId());
            metadata.put("pathIndex", savedPayload.getPathIndex());
            metadata.put("pathCount", savedPayload.getPathCount());
        }
        if (toolTrace != null) {
            metadata.put("toolTrace", toolTrace);
            if (dropped > 0) {
                metadata.put("droppedToolEvents", dropped);
            }
        }
        try {
            sessionService.persistMessage(session, "assistant", "batch_defect",
                    content, thinking, null, JSON.toJSONString(metadata));
        } catch (Exception e) {
            log.warn("批量审计会话缺陷消息落库失败 defectId={}: {}", defectId, e.getMessage());
        }
    }

    private void persistEvent(String content) {
        try {
            sessionService.persistMessage(session, "assistant", "batch_event", content, null, null, null);
        } catch (Exception e) {
            log.warn("批量审计会话事件消息落库失败: {}", e.getMessage());
        }
    }

    private static String typeSummary(Map<String, Long> byType) {
        if (byType == null || byType.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder("（");
        boolean first = true;
        for (Map.Entry<String, Long> e : byType.entrySet()) {
            if (!first) {
                sb.append("、");
            }
            sb.append(e.getKey()).append(" ").append(e.getValue());
            first = false;
        }
        return sb.append("）").toString();
    }

    private static String defectLabel(Long defectId, VulnerabilityDTO defect) {
        return "缺陷 #" + defectId + " " + defectName(defectId, defect);
    }

    /** 缺陷显示名：名称 &gt; 类型 &gt; 方法名（收尾总结的清单条目共用）。 */
    static String defectName(Long defectId, VulnerabilityDTO defect) {
        if (defect == null) {
            return "";
        }
        if (defect.getName() != null && !defect.getName().trim().isEmpty()) {
            return defect.getName().trim();
        }
        if (defect.getType() != null && !defect.getType().trim().isEmpty()) {
            return defect.getType().trim();
        }
        if (defect.getMethodName() != null && !defect.getMethodName().trim().isEmpty()) {
            return defect.getMethodName().trim();
        }
        return "";
    }

    private static String conclusionText(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "结论已回写漏洞台账";
        }
        String v = raw.trim();
        if (v.length() <= CONCLUSION_SNIPPET_CHARS) {
            return v;
        }
        return v.substring(0, CONCLUSION_SNIPPET_CHARS) + "…";
    }

    private static String safeText(String value) {
        return value == null ? "" : value;
    }
}
