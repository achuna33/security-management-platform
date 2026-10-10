package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 对话项目上下文聚合器：按声明的数据域 keys 依序构建 → 双级配额（单域/总量）截断 →
 * 渲染统一「项目数据上下文」段；同时产出结构化 context（下放 chat 钩子脚本）。
 * <p>
 * 公共服务定位：本类不感知技能与对话链路细节，缺陷审计/报告等链路未来可直接复用
 * {@link #aggregate(Long, Long, Collection)}。失败开放：任一域异常降级跳过，不影响其余域。
 */
@Component
@Slf4j
public class ChatContextAggregator {

    /** 单数据域注入上限（字符）。字段默认值供非 Spring 构造（测试）兜底，@Value 覆盖。 */
    @Value("${ai.chat.ctx.per-piece-max-chars:6000}")
    private int perPieceMaxChars = 6000;

    /** 全部数据域总预算（字符，防止多域叠加撑爆 prompt）。 */
    @Value("${ai.chat.ctx.total-max-chars:12000}")
    private int totalMaxChars = 12000;

    private final ProjectContextProviderRegistry registry;
    private final AiAuditLogService aiAuditLogService;

    public ChatContextAggregator(ProjectContextProviderRegistry registry,
                                 AiAuditLogService aiAuditLogService) {
        this.registry = registry;
        this.aiAuditLogService = aiAuditLogService;
    }

    /** 聚合结果：markdown 注入段 + 实际产出域 + 结构化 context（脚本通道）。 */
    public static class ChatContextBundle {
        private final String markdown;
        private final List<String> dataContexts = new ArrayList<>();
        private final Map<String, Object> contextData = new LinkedHashMap<>();
        private final List<Map<String, Object>> pieceViews = new ArrayList<>();

        /** public 供 chat Agent 工具（get_project_context）与测试构造。 */
        public ChatContextBundle(String markdown) {
            this.markdown = markdown;
        }

        public String getMarkdown() { return markdown; }
        public List<String> getDataContexts() { return dataContexts; }
        public Map<String, Object> getContextData() { return contextData; }
        public List<Map<String, Object>> getPieceViews() { return pieceViews; }
    }

    /**
     * 聚合声明的数据域。
     *
     * @param projectId 项目（非空）
     * @param sessionId 会话 id（仅日志上下文，可空）
     * @param keys      技能声明的数据域并集（未知 key 告警跳过）
     * @return bundle；markdown 为 null 表示无任何域产出（调用方按无数据段处理）
     */
    public ChatContextBundle aggregate(Long projectId, Long sessionId, Collection<String> keys) {
        if (projectId == null || keys == null || keys.isEmpty()) {
            return new ChatContextBundle(null);
        }
        Set<String> orderedKeys = new LinkedHashSet<>();
        for (String key : keys) {
            if (key == null || key.trim().isEmpty()) {
                continue;
            }
            String normalized = key.trim();
            if (!registry.hasKey(normalized)) {
                log.warn("chatContext 引用了未注册的数据域，跳过 projectId={} key={}", projectId, normalized);
                continue;
            }
            orderedKeys.add(normalized);
        }
        if (orderedKeys.isEmpty()) {
            return new ChatContextBundle(null);
        }
        long startedAt = System.currentTimeMillis();
        List<ProjectContextPiece> pieces = new ArrayList<>();
        for (String key : orderedKeys) {
            ProjectContextProvider provider = registry.byKey(key);
            try {
                ProjectContextPiece piece = provider.build(ProjectContextRequest.builder()
                        .projectId(projectId).sessionId(sessionId).build());
                if (piece != null && !piece.isEmpty()) {
                    pieces.add(piece);
                }
            } catch (Exception e) {
                log.warn("项目数据域构建失败，跳过 projectId={} key={}: {}", projectId, key, e.getMessage());
            }
        }
        if (pieces.isEmpty()) {
            record(projectId, sessionId, orderedKeys, pieces, 0, System.currentTimeMillis() - startedAt);
            return new ChatContextBundle(null);
        }
        int budget = Math.max(1, totalMaxChars);
        StringBuilder section = new StringBuilder();
        section.append("## 项目数据上下文（确定性，服务端注入）\n")
                .append("以下为按命中技能声明的数据域注入的项目真实数据，作为分析依据；缺失处已在各段标注。\n");
        int used = section.length();
        int appended = 0;
        for (ProjectContextPiece piece : pieces) {
            String body = cap(piece.getMarkdown(), perPieceMaxChars,
                    "（" + piece.getKey() + " 数据被截断，完整数据请以扫描/查询接口为准）");
            String block = "\n\n### " + piece.getKey() + "（来源：" + piece.getSourceLabel() + "）\n" + body + "\n";
            if (used + block.length() > budget) {
                block = cap(block, Math.max(0, budget - used),
                        "（总预算截断：" + piece.getKey() + " 部分注入）");
                if (block.trim().isEmpty()) {
                    log.info("项目数据域因总预算未注入 projectId={} key={}", projectId, piece.getKey());
                    continue;
                }
            }
            section.append(block);
            used += block.length();
            appended++;
        }
        if (appended == 0) {
            record(projectId, sessionId, orderedKeys, pieces, 0, System.currentTimeMillis() - startedAt);
            return new ChatContextBundle(null);
        }
        ChatContextBundle bundle = new ChatContextBundle(section.toString());
        for (ProjectContextPiece piece : pieces) {
            bundle.getDataContexts().add(piece.getKey());
            bundle.getContextData().put(piece.getKey(), piece.dataMapOrEmpty());
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("key", piece.getKey());
            view.put("source", piece.getSourceLabel());
            view.put("chars", piece.getMarkdown() != null ? piece.getMarkdown().length() : 0);
            view.put("truncated", piece.isTruncated());
            bundle.getPieceViews().add(view);
        }
        record(projectId, sessionId, orderedKeys, pieces, section.length(), System.currentTimeMillis() - startedAt);
        return bundle;
    }

    private static String cap(String text, int maxChars, String tailNote) {
        if (text == null || text.length() <= maxChars) {
            return text != null ? text : "";
        }
        return text.substring(0, Math.max(0, maxChars)) + "\n" + tailNote;
    }

    private void record(Long projectId, Long sessionId, Set<String> requestedKeys,
                        List<ProjectContextPiece> pieces, int chars, long durationMs) {
        if (aiAuditLogService == null) {
            return;
        }
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.CHAT_PROJECT_CONTEXT, AiAuditLogEventType.STATUS_RUNNING)
                .projectId(projectId)
                .sessionId(sessionId != null ? String.valueOf(sessionId) : null)
                .durationMs(durationMs)
                .detail("requestedKeys", new ArrayList<>(requestedKeys))
                .detail("builtKeys", keysOf(pieces))
                .detail("chars", chars));
    }

    private static List<String> keysOf(List<ProjectContextPiece> pieces) {
        List<String> out = new ArrayList<>();
        for (ProjectContextPiece piece : pieces) {
            out.add(piece.getKey());
        }
        return out;
    }
}
