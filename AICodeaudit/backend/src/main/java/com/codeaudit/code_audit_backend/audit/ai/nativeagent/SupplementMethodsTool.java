package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodRequest;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodResult;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 进程内补码：禁止 HTTP 打 {@code /api/ai-audit/supplement-methods}。
 * <p>
 * 方法列表三源解析（优先级从高到低，AVUL-SAST-00015174 契约整改）：
 * ① 模型 function-call 显式传参 {@code methods}（PI 路径主通道）；
 * ② 运行时注入的 {@code parsed}（会话最近严格 JSON 的 requested_methods / method，NATIVE 主通道）；
 * ③ 引擎侧缺口清单（unresolvedRelatedMethods）裸调兜底——返回候选清单引导，不直接补码。
 * 任何分支禁止返回空串：缺上下文返回 TOOL_ERROR，缺方法点名返回引导文案。
 */
public final class SupplementMethodsTool implements AgentTool {

    public static final String NAME = "supplement_methods";
    /** 模型直传方法列表的参数名（function-call 声明面）。 */
    public static final String ARG_METHODS = "methods";
    /** 每轮方法上限（与 SupplementMethodService.MAX_METHODS_PER_ROUND 对齐）。 */
    static final int MAX_METHODS_PER_CALL = 8;

    /** 运行时未注入审计上下文（装配缺陷或裸 HTTP 调用），禁止静默空串。 */
    static final String TOOL_ERROR_NO_CONTEXT =
            "TOOL_ERROR: 审计上下文未注入（supplement_methods 需由运行时注入 context，禁止直接 HTTP 裸调）";
    /** 补码服务缺席（容器装配缺陷）。 */
    static final String TOOL_ERROR_NO_SERVICE = "TOOL_ERROR: 补码服务未装配";

    /**
     * methods 每项可接受的形态（工具描述 / 参数说明 / 引导文案共用一份措辞）。
     * 只描述取码方法，不涉及任何判断倾向。按名字查定义对 PHP / Python / Go 生效：被点名的定义不在调用链上时，
     * 按名字在归档源码里定位（带文件 / 类限定可收窄；多处同名返回候选；检索不完整时不给「不存在」结论）。
     */
    static final String METHOD_FORMS =
            "每项可以是：调用栈「签名:」行的完整签名（优先）；类 FQN（回传整类源码）；源码文件路径（回传文件全文）；"
                    + "或某个定义的名字——PHP 的函数名 / Class::method，Python 的函数名 / Class.method，"
                    + "Go 的 函数名 / Recv.Method（被点名的定义不在调用链上时，按名字在项目源码里定位；"
                    + "可带文件路径或类名 / 接收者收窄；多处同名会返回候选，检索不完整时只说明未定位到）";

    /** 裸调且会话无可解析 requested_methods、引擎侧亦无缺口清单时的引导（function-call 语境）。 */
    static final String TOOL_EMPTY_METHODS_GUIDANCE =
            "【supplement_methods 本轮未收到方法点名：methods 参数为空，会话中亦未解析到 requested_methods。"
                    + "下一轮请以 methods 参数传入 1–" + MAX_METHODS_PER_CALL + " 项（" + METHOD_FORMS + "），"
                    + "或先输出含 requested_methods 的严格 JSON 后再调用。"
                    + "不得推测结论；仍无法定位时保留未解析项并说明缺失事实】";

    private final SupplementMethodService supplementMethodService;

    /** TODO-121 S5a：工具侧补码统计入审计日志（setter 注入，存量构造/测试零改动；null 容忍）。 */
    private com.codeaudit.code_audit_backend.service.AiAuditLogService aiAuditLogService;

    public SupplementMethodsTool(SupplementMethodService supplementMethodService) {
        this.supplementMethodService = supplementMethodService;
    }

    public void setAiAuditLogService(com.codeaudit.code_audit_backend.service.AiAuditLogService aiAuditLogService) {
        this.aiAuditLogService = aiAuditLogService;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public String description() {
        return "按 methods 参数（或缺席时取会话最近 requested_methods）从调用链/项目源码取码，进程内执行；"
                + "每轮最多 " + MAX_METHODS_PER_CALL + " 项。" + METHOD_FORMS
                + "；结构化 sources 的范围和回执说明实际取得的内容";
    }

    @Override
    public JSONObject parametersSchema() {
        JSONObject schema = new JSONObject();
        schema.put("type", "object");
        JSONObject properties = new JSONObject();
        JSONObject methods = new JSONObject();
        methods.put("type", "array");
        JSONObject items = new JSONObject();
        items.put("type", "string");
        methods.put("items", items);
        methods.put("maxItems", MAX_METHODS_PER_CALL);
        methods.put("description", "需要取码的方法列表。" + METHOD_FORMS);
        properties.put(ARG_METHODS, methods);
        schema.put("properties", properties);
        return schema;
    }

    @Override
    public String execute(Map<String, Object> args) {
        if (supplementMethodService == null) {
            return TOOL_ERROR_NO_SERVICE;
        }
        Map<String, Object> safeArgs = args != null ? args : new JSONObject();
        Object ctxArg = safeArgs.get("context");
        if (!(ctxArg instanceof NativeAgentAuditContext)) {
            return TOOL_ERROR_NO_CONTEXT;
        }
        NativeAgentAuditContext ctx = (NativeAgentAuditContext) ctxArg;
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                safeArgs.get("parsed") instanceof AiAuditAnswerParser.ParsedAiAnswer
                        ? (AiAuditAnswerParser.ParsedAiAnswer) safeArgs.get("parsed") : null;

        List<String> methods = extractArgMethods(safeArgs.get(ARG_METHODS));
        boolean fromParsedOnly = methods.isEmpty();
        if (fromParsedOnly && parsed != null) {
            methods.addAll(parsed.requestedMethods);
        }
        if (methods.isEmpty()) {
            List<String> gapCandidates = engineGapCandidates(ctx);
            if (!gapCandidates.isEmpty()) {
                return gapCandidatesGuidance(gapCandidates);
            }
            return TOOL_EMPTY_METHODS_GUIDANCE;
        }
        if (methods.size() > MAX_METHODS_PER_CALL) {
            methods = new ArrayList<>(methods.subList(0, MAX_METHODS_PER_CALL));
        }

        // 会话解析出的方法点名 + 编排器 chunkResolver 在场 → 维持 NATIVE 原语义（零行为变化）；
        // 模型显式传参（PI 主通道）走统一补码服务，与其归档回退链同序。
        if (fromParsedOnly && parsed != null && ctx.getChunkResolver() != null) {
            String chunk = ctx.getChunkResolver().resolve(parsed, ctx.getSupplementedSignatures());
            com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch batch =
                    new com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch();
            java.util.Set<String> included = new java.util.LinkedHashSet<String>();
            for (com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle source : ctx.sourceEvidence()) {
                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle metadata =
                        com.alibaba.fastjson2.JSON.parseObject(com.alibaba.fastjson2.JSON.toJSONString(source),
                                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.class);
                metadata.setContent(null);
                if (source.getDeliveryReceiptId() != null && source.getContent() != null && chunk != null
                        && (chunk.contains(com.alibaba.fastjson2.JSON.toJSONString(source))
                        || (chunk.contains(com.alibaba.fastjson2.JSON.toJSONString(metadata)) && chunk.contains(source.getContent())))
                        && included.add(source.getDeliveryReceiptId())) batch.getSources().add(source);
            }
            if (batch.getSources().isEmpty()) return neverBlank(chunk, methods);
            String remaining = chunk;
            for (com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle source : batch.getSources()) {
                String marker = "[source_receipt=" + source.getDeliveryReceiptId() + "]";
                remaining = remaining.replace(com.alibaba.fastjson2.JSON.toJSONString(source), marker);
                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle metadata =
                        com.alibaba.fastjson2.JSON.parseObject(com.alibaba.fastjson2.JSON.toJSONString(source),
                                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.class);
                metadata.setContent(null);
                remaining = remaining.replace(com.alibaba.fastjson2.JSON.toJSONString(metadata), marker);
                if (!source.getContent().isEmpty()) remaining = remaining.replace(source.getContent(), marker);
            }
            batch.setUnverifiedText(remaining);
            return batch.encodeWithin(Integer.MAX_VALUE);
        }
        SupplementMethodRequest request = SupplementMethodRequest.builder()
                .projectId(ctx.getProjectId())
                .defectId(ctx.getDefectId())
                .requestedMethods(methods)
                .legacyMethod(parsed != null ? parsed.method : null)
                .alreadySupplemented(ctx.getSupplementedSignatures())
                .build();
        SupplementMethodResult result = supplementMethodService.resolve(
                ctx.getCallChain(), ctx.getArchiveSession(), request);
        if (result == null) {
            return neverBlank(null, methods);
        }
        recordSupplementStats(ctx, result);
        String text = StringUtils.hasText(result.getSupplementText())
                ? result.getSupplementText() : result.getGuidance();
        com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch batch =
                new com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch();
        StringBuilder unverified = new StringBuilder();
        java.util.Set<String> included = new java.util.LinkedHashSet<String>();
        if (result.getItems() != null) for (com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodItem item : result.getItems()) {
            if (item == null) continue;
            com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle source = item.getSourceEvidence();
            if (source != null && source.getContent() == null && source.getDeliveryReceiptId() != null) {
                for (com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle candidate : ctx.sourceEvidence()) {
                    if (source.getDeliveryReceiptId().equals(candidate.getDeliveryReceiptId()) && candidate.getContent() != null) {
                        source = candidate; break;
                    }
                }
            }
            if (source != null && source.getDeliveryReceiptId() != null && source.getContent() != null) {
                if (included.add(source.getDeliveryReceiptId())) batch.getSources().add(source);
                ctx.registerSourceEvidence(source);
            } else if (StringUtils.hasText(item.getChunk())) unverified.append(item.getChunk()).append('\n');
        }
        if (batch.getSources().isEmpty()) return neverBlank(text, methods);
        if (unverified.length() > 0) batch.setUnverifiedText(unverified.toString());
        return batch.encodeWithin(Integer.MAX_VALUE);
    }

    /**
     * TODO-121 S5a：Agent 路径补码命中分类统计入审计日志（PI 主通道的观测面；
     * 日志服务缺席或记录失败均不影响补码结果）。
     */
    private void recordSupplementStats(NativeAgentAuditContext ctx, SupplementMethodResult result) {
        if (aiAuditLogService == null || result == null
                || result.getStats() == null || result.getStats().isEmpty()) {
            return;
        }
        try {
            aiAuditLogService.record(com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord.of(
                            com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType.SUPPLEMENT_STATS,
                            com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType.STATUS_SUCCESS)
                    .projectId(ctx.getProjectId())
                    .defectId(ctx.getDefectId())
                    .detail("supplementStats", result.getStats())
                    .detail("sentThisRound", result.getSentThisRound())
                    .detail("totalSent", result.getTotalSent()));
        } catch (Exception ignored) {
            // 观测失败不阻断补码
        }
    }

    /** 参数形态宽松归一：List/JSONArray/逗号或换行分隔字符串 → 去空去重保序。 */
    static List<String> extractArgMethods(Object raw) {
        List<String> out = new ArrayList<>();
        if (raw == null) {
            return out;
        }
        Collection<?> items;
        if (raw instanceof Collection) {
            items = (Collection<?>) raw;
        } else if (raw instanceof JSONArray) {
            items = (JSONArray) raw;
        } else if (raw instanceof String) {
            List<String> split = new ArrayList<>();
            for (String part : ((String) raw).split("[,\\n]")) {
                split.add(part);
            }
            items = split;
        } else {
            items = java.util.Collections.singletonList(String.valueOf(raw));
        }
        Set<String> seen = new LinkedHashSet<>();
        for (Object item : items) {
            if (item == null) {
                continue;
            }
            String text = String.valueOf(item).trim();
            if (!text.isEmpty()) {
                seen.add(text);
            }
        }
        out.addAll(seen);
        return out;
    }

    /** 裸调兜底：引擎侧证据缺口清单（非空时给候选引导，不直接补码——保持模型对方法点名的所有权）。 */
    static List<String> engineGapCandidates(NativeAgentAuditContext ctx) {
        List<String> out = new ArrayList<>();
        CallChainAuditContext callChain = ctx != null ? ctx.getCallChain() : null;
        List<String> unresolved = callChain != null ? callChain.getUnresolvedRelatedMethods() : null;
        if (unresolved == null) {
            return out;
        }
        Set<String> seen = new LinkedHashSet<>();
        for (String item : unresolved) {
            if (StringUtils.hasText(item) && seen.add(item.trim()) && seen.size() <= MAX_METHODS_PER_CALL) {
                out.add(item.trim());
            }
        }
        return out;
    }

    static String gapCandidatesGuidance(List<String> candidates) {
        return "【supplement_methods 本轮未收到方法点名。引擎侧证据缺口清单（可作为 methods 候选，按影响排序）："
                + String.join("；", candidates)
                + "。请下一轮以 methods 参数传入其中 1–" + MAX_METHODS_PER_CALL
                + " 个完整签名；不要猜测最终结论，不要填「需要人工复核」】";
    }

    /** 空响应契约：任何分支不得返回空白。 */
    private static String neverBlank(String chunk, List<String> methods) {
        if (StringUtils.hasText(chunk)) {
            return chunk;
        }
        return "TOOL_ERROR: 补码未返回内容（requested=" + methods + "）；"
                + "请换更精确的完整签名（优先从调用栈「签名:」行原样复制），或改传类 FQN / 源码文件路径 / 定义的名字";
    }
}
