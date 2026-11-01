package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import org.springframework.util.StringUtils;

/**
 * 按模型对齐上下文窗口——内置保守表 + 配置覆盖表 + 全局兜底（131072）三级解析。
 * <p>
 * 优先级：① 显式覆盖表（context-window-model-overrides，逗号分隔「模型名片段:窗口token」，
 * 如 {@code qwen-turbo:98304,gpt-4o-mini:128000}）无条件最优先；② 内置保守表——
 * 常见模型的高置信<b>下界</b>，仅当小于全局兜底时收紧（防止空覆盖表部署把
 * qwen-turbo/gpt-4 等小窗模型按 131072 高估到 Provider 报超长），绝不放大
 * （管理员为大窗模型调大兜底时不受内置表反向钳制）；③ 未命中回退全局兜底。
 * <p>
 * 匹配规则（覆盖表与内置表一致）：对生效模型名做大小写不敏感的子串匹配，
 * <b>最长片段命中优先</b>（gpt-4o 先于 gpt）。空模型/坏条目一律容错跳过，
 * 不抛异常——窗口只是预算估算，配置错不阻断审计。
 */
public final class ContextWindowResolver {

    /**
     * 内置保守窗口表（仅收紧不放大；条目为常见模型的高置信下界，模型升级后
     * 可用显式覆盖表覆盖）。显式覆盖表始终优先于本表。
     */
    private static final String BUILTIN_FLOOR_CSV =
            "qwen-turbo:98304"
                    + ",gpt-3.5-turbo:16385"
                    + ",gpt-4:8192,gpt-4-32k:32768,gpt-4-turbo:128000,gpt-4o:128000"
                    + ",glm-4:128000"
                    + ",claude-3:200000,claude-2:100000";

    private ContextWindowResolver() {
    }

    /**
     * @param model         生效模型名（可空——空则直接回退兜底）
     * @param overridesCsv  「片段:token」逗号覆盖表（可空/可含坏条目——逐条容错跳过；命中无条件最优先）
     * @param defaultTokens 未命中兜底窗口（≤0 时按 131072）
     * @return 该模型的上下文窗口预算（token）
     */
    public static long resolve(String model, String overridesCsv, long defaultTokens) {
        long fallback = defaultTokens > 0 ? defaultTokens : 131072L;
        if (!StringUtils.hasText(model)) {
            return fallback;
        }
        Long explicit = match(model, overridesCsv);
        if (explicit != null) {
            return explicit.longValue();
        }
        Long builtin = match(model, BUILTIN_FLOOR_CSV);
        if (builtin != null && builtin.longValue() < fallback) {
            return builtin.longValue();
        }
        return fallback;
    }

    /** 覆盖表匹配（最长片段优先；坏条目容错跳过）——未命中返回 null。 */
    private static Long match(String model, String csv) {
        if (!StringUtils.hasText(csv)) {
            return null;
        }
        String lowerModel = model.toLowerCase(java.util.Locale.ROOT);
        String bestPattern = null;
        Long bestTokens = null;
        for (String entry : csv.split(",")) {
            if (entry == null || entry.trim().isEmpty()) {
                continue;
            }
            int sep = entry.lastIndexOf(':');
            if (sep <= 0 || sep == entry.length() - 1) {
                continue; // 坏条目（无冒号/无 token）：跳过，不炸解析
            }
            String pattern = entry.substring(0, sep).trim().toLowerCase(java.util.Locale.ROOT);
            long tokens;
            try {
                tokens = Long.parseLong(entry.substring(sep + 1).trim());
            } catch (NumberFormatException ignored) {
                continue;
            }
            if (pattern.isEmpty() || tokens <= 0 || !lowerModel.contains(pattern)) {
                continue;
            }
            if (bestPattern == null || pattern.length() > bestPattern.length()) {
                bestPattern = pattern;
                bestTokens = Long.valueOf(tokens);
            }
        }
        return bestTokens;
    }
}
