package com.codeaudit.code_audit_backend.audit.ai.engine;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 模型供应商错误分类与人读化。从 {@code DifyStreamClient} 静态方法抽出，
 * 行为对齐（含 GLM 429+1113 余额不足不按限流重试）。
 */
public final class LlmErrorClassifier {

    private static final java.util.Set<String> WORKFLOW_CONTROL_EVENTS =
            java.util.Collections.unmodifiableSet(new java.util.HashSet<String>(java.util.Arrays.asList(
                    "workflow_started",
                    "workflow_finished",
                    "node_started",
                    "node_finished",
                    "iteration_started",
                    "iteration_completed",
                    "parallel_branch_started",
                    "parallel_branch_finished",
                    "message_end",
                    "message_replace",
                    "ping"
            )));

    private static final Pattern NO_PROVIDER = Pattern.compile(
            "(?i)Model\\s*id\\s*:\\s*([^,\\n\\r'\"]+)\\s*,?\\s*has no provider supported");

    private LlmErrorClassifier() {
    }

    /**
     * 将模型供应商原始错误转为用户可读说明。
     * 对无法识别的原文原样返回（空串保持为空）。
     */
    public static String humanize(String raw) {
        if (raw == null) {
            return null;
        }
        String text = raw.trim();
        if (text.isEmpty()) {
            return "";
        }
        String lower = text.toLowerCase(Locale.ROOT);

        Matcher noProvider = NO_PROVIDER.matcher(text);
        if (noProvider.find()) {
            String modelId = noProvider.group(1).trim();
            return "当前选用的模型「" + modelId + "」没有可用的模型供应商。"
                    + "请到「设置 → AI 模型配置」更换已接入的模型，或核对供应商 API Key。";
        }
        if (lower.contains("has no provider supported")) {
            return "当前选用的模型没有可用的模型供应商。"
                    + "请到「设置 → AI 模型配置」更换已接入的模型，并核对供应商与 API Key。";
        }
        if (lower.contains("invalid_api_key") || lower.contains("incorrect api key")
                || (lower.contains("authentication") && lower.contains("api"))) {
            return "模型供应商 API Key 无效或未配置，请在「设置 → AI 模型配置」检查对应供应商凭证。";
        }
        // 中转站账户（成员）余额不足：与供应商资源包余额不足区分开，不要误导为 GLM 1113。
        if (raw.contains("成员余额不足") || raw.contains("成员额度不足")
                || lower.contains("member balance") || lower.contains("permission_error")) {
            return "中转站账户余额不足，请到中转站平台充值或更换 API Key 后重试。";
        }
        if (isQuotaExhausted(text)) {
            return "模型供应商余额不足或无可用资源包（GLM 错误码 1113），请充值或更换模型后重试。";
        }
        if (lower.contains("model_not_found")
                || (lower.contains("the model") && lower.contains("does not exist"))
                || ((lower.contains("does not exist") && lower.contains("model")))) {
            return "指定的模型不存在或未开通，请在「设置 → AI 模型配置」中更换可用模型。";
        }
        if (isContextTooLong(text)) {
            return "模型上下文长度超限（输入 token 超过所选模型窗口）。请压缩上下文或减少输入后重试，"
                    + "或在「设置 → AI 模型配置」更换更大窗口的模型。";
        }
        if (isRateLimit(text)) {
            return "模型调用触发限流，请稍后重试或降低并发。";
        }
        if (text.startsWith("工作流执行失败") || text.startsWith("Dify 工作流执行失败")) {
            String prefix = text.startsWith("Dify 工作流执行失败") ? "Dify 工作流执行失败" : "工作流执行失败";
            String detail = text.substring(prefix.length()).replaceFirst("^[：:\\s]+", "").trim();
            if (!detail.isEmpty()) {
                String nested = humanize(detail);
                if (nested != null && !nested.isEmpty() && !nested.equals(detail)) {
                    return nested;
                }
                return "模型调用失败：" + detail;
            }
            return "模型调用失败，请查看运行日志。";
        }
        return text;
    }

    /** 是否为余额不足/配额用尽类错误（充值才能解决，退避重试无效）。 */
    public static boolean isQuotaExhausted(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        return lower.contains("insufficient_quota")
                || lower.contains("exceeded your current quota")
                || lower.contains("billing")
                || raw.contains("无可用资源包")
                || raw.contains("模型供应商余额不足")
                || raw.contains("资源包余额不足")
                || lower.contains("\"code\":\"1113\"")
                || lower.contains("code: 1113")
                || (raw.contains("余额不足")
                        && !raw.contains("成员余额不足")
                        && !raw.contains("成员额度不足")
                        && !lower.contains("member balance"))
                // TODO-228 / W4-2：供应商"使用上限"类配额（按周期总量限用，退避重试无效——
                // 实测作业 153：76 个入口因「已达到 5 小时的使用上限」被逐个记 failed）
                || raw.contains("使用上限")
                || raw.contains("用量上限")
                || raw.contains("限额将在")
                || lower.contains("usage limit")
                || lower.contains("usage_limit")
                || lower.contains("exceeded your usage");
    }

    /** 相对时长（"try again in 90 seconds" / "请在 5 分钟后重试"）→ 毫秒；不识别返回 null。 */
    private static final java.util.regex.Pattern RELATIVE_RESET = java.util.regex.Pattern.compile(
            "(?i)(?:try again in|retry after|reset after|请在|请于|将在)\\s*(\\d+)\\s*(milliseconds?|ms|seconds?|sec|s|minutes?|min|m|hours?|h|小时|分钟|秒)");
    /** 绝对时刻（"限额将在 2026-11-23 20:00:00 后重置" / "resets at 2026-11-23T20:00"）。 */
    private static final java.util.regex.Pattern ABSOLUTE_RESET = java.util.regex.Pattern.compile(
            "(\\d{4})-(\\d{2})-(\\d{2})[T ](\\d{2}):(\\d{2})(?::(\\d{2}))?");

    /**
     * 配额重置时刻（TODO-228 / W4-2）：供应商给出绝对时刻或相对时长时解析为 epoch 毫秒（系统默认时区）；
     * 只给窗口长度（"5 小时的使用上限"）或无时间信息时返回 null——不猜测。
     */
    public static Long quotaResetAtMillis(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        java.util.regex.Matcher relative = RELATIVE_RESET.matcher(raw);
        if (relative.find()) {
            long amount = Long.parseLong(relative.group(1));
            String unit = relative.group(2).toLowerCase(Locale.ROOT);
            long millis;
            if (unit.startsWith("ms") || unit.startsWith("milli")) {
                millis = amount;
            } else if (unit.equals("s") || unit.startsWith("sec") || unit.equals("秒")) {
                millis = amount * 1000L;
            } else if (unit.equals("h") || unit.startsWith("hour") || unit.equals("小时")) {
                millis = amount * 3600_000L;
            } else {
                millis = amount * 60_000L;
            }
            return Long.valueOf(System.currentTimeMillis() + millis);
        }
        java.util.regex.Matcher absolute = ABSOLUTE_RESET.matcher(raw);
        if (absolute.find()) {
            try {
                int second = absolute.group(6) != null ? Integer.parseInt(absolute.group(6)) : 0;
                java.time.LocalDateTime time = java.time.LocalDateTime.of(Integer.parseInt(absolute.group(1)),
                        Integer.parseInt(absolute.group(2)), Integer.parseInt(absolute.group(3)),
                        Integer.parseInt(absolute.group(4)), Integer.parseInt(absolute.group(5)), second);
                return Long.valueOf(time.atZone(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli());
            } catch (Exception ignored) {
                return null;
            }
        }
        return null;
    }

    /**
     * 是否为瞬态网络/流中断类错误（上游断流、连接重置、不完整读取）。
     */
    public static boolean isTransientStream(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        return lower.contains("chunkedencodingerror")
                || lower.contains("connection broken")
                || lower.contains("incompleteread")
                || lower.contains("connection reset")
                || lower.contains("connection aborted")
                || lower.contains("remotedisconnected")
                || lower.contains("connection broken: incompletedread");
    }

    /**
     * 是否为「上下文超长」类错误（Provider 权威判定输入 token 超过模型窗口）。
     * 覆盖 OpenAI（context_length_exceeded / maximum context length / reduce the length of the messages）、
     * Anthropic（prompt is too long: N tokens &gt; M maximum）、DashScope/Qwen
     * （Input length must be less than or equal to…）、GLM（输入超出模型上下文长度限制）等中英文文案。
     * 命中后按 {@code LLM_CONTEXT_TOO_LONG} 语义处理：Agent 循环压缩后重试，单发路径快失败。
     */
    public static boolean isContextTooLong(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        // OpenAI
        if (lower.contains("context_length_exceeded")
                || lower.contains("maximum context length")
                || lower.contains("reduce the length of the messages")
                || lower.contains("this model's maximum context length")) {
            return true;
        }
        // Anthropic
        if (lower.contains("prompt is too long")
                || (lower.contains("tokens") && lower.contains("maximum")
                        && lower.contains(">") && lower.contains("prompt"))) {
            return true;
        }
        // DashScope / Qwen / 通用兼容站
        if (lower.contains("exceeds the model's context")
                || lower.contains("exceeds the context")
                || lower.contains("exceed context length")
                || (lower.contains("input length") && lower.contains("tokens"))
                || (lower.contains("input tokens") && lower.contains("limit"))
                || (lower.contains("length of input or output tokens"))) {
            return true;
        }
        // 中文供应商文案
        return raw.contains("上下文长度超")
                || raw.contains("超出模型上下文")
                || raw.contains("超过模型上下文")
                || raw.contains("输入长度超过")
                || raw.contains("输入token数量超过")
                || raw.contains("输入 token 数量超过");
    }

    /**
     * 是否为模型供应商限流类错误（429 / rate limit / RPM 超限）。
     * 余额不足/配额用尽不是瞬时限流：GLM 以 429 返回 1113，重试无意义。
     * 中文供应商文案（如「您的账户已达到速率限制，请您控制请求频率」）同样按限流处理。
     */
    public static boolean isRateLimit(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        if (isQuotaExhausted(raw)) {
            return false;
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        return lower.contains("rate limit")
                || lower.contains("too many requests")
                || lower.contains("429")
                || lower.contains("requests per minute")
                || lower.contains("requests per second")
                || lower.contains("model rate limit exceeded")
                || raw.contains("模型调用触发限流")
                || raw.contains("速率限制")
                || raw.contains("请求频率过高")
                || raw.contains("请求过于频繁");
    }

    /** Dify/通用工作流控制 SSE 事件名：无用户可见文本。 */
    public static boolean isWorkflowControlEvent(String eventType) {
        if (eventType == null || eventType.isEmpty()) {
            return false;
        }
        return WORKFLOW_CONTROL_EVENTS.contains(eventType.trim().toLowerCase(Locale.ROOT));
    }

    /** 判断是否为模型侧失败类可读消息（用于落库与前端展示，避免当成正常回答）。 */
    public static boolean isProviderFailure(String message) {
        if (message == null || message.trim().isEmpty()) {
            return false;
        }
        String m = message.trim();
        return m.contains("工作流执行失败")
                || m.contains("没有可用的模型供应商")
                || m.contains("模型供应商 API Key")
                || m.contains("模型供应商额度不足")
                || m.contains("模型供应商余额不足")
                || m.contains("指定的模型不存在")
                || m.contains("模型上下文长度超限")
                || m.contains("模型调用触发限流")
                || m.contains("模型调用失败")
                || m.contains("Dify 工作流执行失败")
                || m.toLowerCase(Locale.ROOT).contains("has no provider supported")
                || m.toLowerCase(Locale.ROOT).contains("plugininvokeerror");
    }
}
