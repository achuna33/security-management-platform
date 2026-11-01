package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 按模型对齐上下文窗口（显式覆盖表 > 内置保守表 > 全局兜底）：
 * 覆盖表最长片段命中优先、大小写不敏感、坏条目容错；内置表仅收紧不放大。
 */
class ContextWindowResolverTest {

    @Test
    void 未命中或空输入回退兜底() {
        assertEquals(131072L, ContextWindowResolver.resolve(null, "qwen-turbo:98304", 131072L));
        assertEquals(131072L, ContextWindowResolver.resolve("deepseek-chat", null, 131072L));
        assertEquals(131072L, ContextWindowResolver.resolve("deepseek-chat", "  ", 131072L));
        assertEquals(131072L, ContextWindowResolver.resolve("deepseek-chat", "qwen-turbo:98304", 131072L));
        // 兜底本身非法（≤0）时按默认 131072
        assertEquals(131072L, ContextWindowResolver.resolve("any", "", 0L));
    }

    @Test
    void 子串命中且大小写不敏感() {
        String csv = "qwen-turbo:98304,gpt-4o-mini:128000";
        assertEquals(98304L, ContextWindowResolver.resolve("QWEN-Turbo-Latest", csv, 131072L));
        assertEquals(128000L, ContextWindowResolver.resolve("gpt-4o-mini-2024", csv, 131072L));
    }

    @Test
    void 最长片段命中优先() {
        // gpt-4o 与 gpt-4o-mini 都命中 gpt-4o-mini-2024：长片段赢
        String csv = "gpt:8192,gpt-4o:128000,gpt-4o-mini:128000";
        assertEquals(128000L, ContextWindowResolver.resolve("gpt-4o-mini-2024", csv, 131072L));
        // 只命中 gpt-4o 时用 gpt-4o 档
        assertEquals(128000L, ContextWindowResolver.resolve("gpt-4o-2024", csv, 131072L));
        // 只命中 gpt 时用最小档
        assertEquals(8192L, ContextWindowResolver.resolve("gpt-3.5", csv, 131072L));
    }

    @Test
    void 坏条目逐个容错跳过() {
        // 空片段 / 无冒号 / 非数字 token / 非正 token：全部跳过，不影响后续条目
        String csv = " :8192,bad,glm-4:x,deepseek-chat:notanumber,glm-4-flash:128000";
        assertEquals(128000L, ContextWindowResolver.resolve("GLM-4-Flash", csv, 131072L));
        assertEquals(131072L, ContextWindowResolver.resolve("qwen-max", csv, 131072L));
    }

    @Test
    void 内置保守表_空覆盖表时收紧小窗模型() {
        assertEquals(98304L, ContextWindowResolver.resolve("qwen-turbo", "", 131072L));
        assertEquals(98304L, ContextWindowResolver.resolve("Qwen-Turbo-Latest", null, 131072L));
        assertEquals(16385L, ContextWindowResolver.resolve("gpt-3.5-turbo-0125", "", 131072L));
        assertEquals(8192L, ContextWindowResolver.resolve("gpt-4-0613", "", 131072L));
        assertEquals(32768L, ContextWindowResolver.resolve("gpt-4-32k", "", 131072L));
        // 内置表同样最长片段优先：gpt-4o 先于 gpt-4
        assertEquals(128000L, ContextWindowResolver.resolve("gpt-4o-2024", "", 131072L));
        // 未收录模型仍回退兜底
        assertEquals(131072L, ContextWindowResolver.resolve("deepseek-chat", "", 131072L));
    }

    @Test
    void 内置表仅收紧不放大_显式覆盖最优先() {
        // claude-3 内置 200000 > 兜底 131072：不放大，仍用兜底
        assertEquals(131072L, ContextWindowResolver.resolve("claude-3-5-sonnet", "", 131072L));
        // 管理员调大兜底（大窗模型）时内置下界收紧生效
        assertEquals(200000L, ContextWindowResolver.resolve("claude-3-5-sonnet", "", 300000L));
        // 管理员调小兜底（成本帽）时兜底优先于内置
        assertEquals(65536L, ContextWindowResolver.resolve("gpt-4o", "", 65536L));
        // 显式覆盖表无条件最优先（可覆盖内置收紧值）
        assertEquals(200000L, ContextWindowResolver.resolve("qwen-turbo", "qwen-turbo:200000", 131072L));
        assertEquals(131072L, ContextWindowResolver.resolve("qwen-turbo", "qwen-turbo:131072", 131072L));
    }
}
