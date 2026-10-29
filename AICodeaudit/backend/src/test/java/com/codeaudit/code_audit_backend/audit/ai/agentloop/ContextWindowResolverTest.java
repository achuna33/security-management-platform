package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 按模型对齐上下文窗口（context-window-model-overrides 覆盖表）：
 * 最长片段命中优先、大小写不敏感、坏条目容错、未命中/空输入回退兜底。
 */
class ContextWindowResolverTest {

    @Test
    void 未命中或空输入回退兜底() {
        assertEquals(131072L, ContextWindowResolver.resolve(null, "qwen-turbo:98304", 131072L));
        assertEquals(131072L, ContextWindowResolver.resolve("glm-4.5", null, 131072L));
        assertEquals(131072L, ContextWindowResolver.resolve("glm-4.5", "  ", 131072L));
        assertEquals(131072L, ContextWindowResolver.resolve("glm-4.5", "qwen-turbo:98304", 131072L));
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
}
