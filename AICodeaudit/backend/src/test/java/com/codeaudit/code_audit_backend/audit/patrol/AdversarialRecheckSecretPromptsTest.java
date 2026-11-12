package com.codeaudit.code_audit_backend.audit.patrol;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-222：秘密范式反驳者提示词回归——反驳路径对齐秘密存在性三问，
 * 工具指令面为 grep_source/read_source_file（非 authz 的 search_security_config），
 * 裁决 JSON 合约与既有 SYSTEM_PROMPT 一致（sustain|overturn|uncertain）。
 */
class AdversarialRecheckSecretPromptsTest {

    @Test
    void 系统提示_三问反驳路径齐全() {
        String prompt = AdversarialRecheckPrompts.SECRET_SYSTEM_PROMPT;
        assertTrue(prompt.contains("硬编码凭证审计结论的反驳者"));
        assertTrue(prompt.contains("值不真实"), "反驳路径 1：占位/测试形态");
        assertTrue(prompt.contains("非秘密标识"), "反驳路径 2：公开标识");
        assertTrue(prompt.contains("用途不成立"), "反驳路径 3：未被用作凭证");
        assertTrue(prompt.contains("部署可覆盖"), "反驳路径 4：外部配置覆盖");
        assertTrue(prompt.contains("误读证据"), "反驳路径 5：证据引用核对");
        assertTrue(prompt.contains("grep_source"));
        assertTrue(prompt.contains("read_source_file"));
        assertTrue(prompt.contains("CWE-259"), "开源默认口令不是反驳理由");
        assertTrue(prompt.contains("\"verdict\":\"sustain|overturn|uncertain\""), "裁决合约一致");
        assertTrue(prompt.contains("不得凭直觉翻案"), "裁决纪律");
    }

    @Test
    void 系统提示_不引导鉴权反驳路径() {
        // 防串轴：秘密范式反驳者不应拿到 authz 话术（search_security_config/拦截器/属主）
        String prompt = AdversarialRecheckPrompts.SECRET_SYSTEM_PROMPT;
        assertFalse(prompt.contains("search_security_config"));
        assertFalse(prompt.contains("属主"));
        assertFalse(prompt.contains("authz_present"));
    }

    @Test
    void 用户提示_透传秘密事实与任务口径() {
        String user = AdversarialRecheckPrompts.buildMainTrackSecretUserPrompt(
                "src/main/resources/application.properties",
                "loadConfig",
                "HARDCODED_CREDENTIALS",
                "{\"is_vulnerable\":\"存在漏洞！\"}",
                "{\"taint_source_evidence\":\"...\"}",
                "【服务端确定性事实：秘密真实度】\n- 综合形态: REAL_LOOKING\n");
        assertTrue(user.contains("src/main/resources/application.properties"));
        assertTrue(user.contains("loadConfig"));
        assertTrue(user.contains("硬编码凭证"));
        assertTrue(user.contains("存在漏洞"));
        assertTrue(user.contains("【服务端确定性事实：秘密真实度"));
        assertTrue(user.contains("秘密存在性三问"));
        assertTrue(user.contains("仅输出 JSON 裁决"));
    }

    @Test
    void 用户提示_无事实段时不出现占位标题() {
        String user = AdversarialRecheckPrompts.buildMainTrackSecretUserPrompt(
                "a.properties", null, "HARDCODED_SECRET", "{}", "", null);
        assertFalse(user.contains("【服务端确定性事实：秘密真实度"));
    }
}
