package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * 环境变量读取端脱敏（开发设计方案-AI模型配置收敛 §4 残留清理）：
 * 系统密钥（密文/明文遗留）不在响应中回显；普通变量原样返回且返回副本（OSIV 防脏写）。
 */
class EnvVariableControllerSanitizeTest {

    private static EnvVariable var(String name, String value) {
        EnvVariable ev = new EnvVariable();
        ev.setVarName(name);
        ev.setVarValue(value);
        ev.setEnabled(true);
        return ev;
    }

    @Test
    void ciphertextKeyIsMasked() {
        EnvVariable masked = EnvVariableController.sanitize(
                var("LLM_PROVIDER_API_KEY_ENC", "v1:aes-gcm-payload"));
        assertEquals("【系统密钥，不予显示】", masked.getVarValue());
        assertFalse(masked.getVarValue().contains("aes-gcm-payload"));
    }

    @Test
    void legacyPlaintextKeyIsMasked() {
        EnvVariable masked = EnvVariableController.sanitize(
                var("DIFY_MODEL_API_KEY", "sk-plain-legacy"));
        assertEquals("【系统密钥，不予显示】", masked.getVarValue());
    }

    @Test
    void difyApiKeyPasswordAndTokenAreMasked() {
        assertEquals(EnvVariable.MASKED_VALUE, EnvVariableController.sanitize(
                var("DIFY_API_KEY", "app-xyz")).getVarValue());
        assertEquals(EnvVariable.MASKED_VALUE, EnvVariableController.sanitize(
                var("Dify_Password", "p@ss")).getVarValue());
        assertEquals(EnvVariable.MASKED_VALUE, EnvVariableController.sanitize(
                var("INTEGRATION_SYNC_TOKEN", "tok-1")).getVarValue());
    }

    @Test
    void normalVariableKeepsValueAndReturnsCopy() {
        EnvVariable source = var("DIFY_LLM_MODEL_AUDIT", "deepseek-v4-flash");
        EnvVariable copy = EnvVariableController.sanitize(source);
        assertEquals("deepseek-v4-flash", copy.getVarValue());
        assertFalse(copy == source, "必须返回副本，避免 OSIV 会话内改写受管实体");
    }
}
