package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import org.springframework.util.StringUtils;

/**
 * 按模型对齐上下文窗口——所配模型窗口 ≠ 全局兜底（131072）时按模型覆盖。
 * <p>
 * 覆盖表为逗号分隔的「模型名片段:窗口token」（如
 * {@code qwen-turbo:98304,gpt-4o-mini:128000}）；对生效模型名做大小写不敏感的
 * 子串匹配，<b>最长片段命中优先</b>（gpt-4o 先于 gpt），未命中回退全局兜底。
 * 空模型/空表/坏条目一律回退兜底，不抛异常——窗口只是预算估算，配置错不阻断审计。
 */
public final class ContextWindowResolver {

    private ContextWindowResolver() {
    }

    /**
     * @param model         生效模型名（可空——空则直接回退兜底）
     * @param overridesCsv  「片段:token」逗号覆盖表（可空/可含坏条目——逐条容错跳过）
     * @param defaultTokens 未命中兜底窗口（≤0 时按 131072）
     * @return 该模型的上下文窗口预算（token）
     */
    public static long resolve(String model, String overridesCsv, long defaultTokens) {
        long fallback = defaultTokens > 0 ? defaultTokens : 131072L;
        if (!StringUtils.hasText(model) || !StringUtils.hasText(overridesCsv)) {
            return fallback;
        }
        String lowerModel = model.toLowerCase(java.util.Locale.ROOT);
        String bestPattern = null;
        long bestTokens = fallback;
        for (String entry : overridesCsv.split(",")) {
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
                bestTokens = tokens;
            }
        }
        return bestTokens;
    }
}
