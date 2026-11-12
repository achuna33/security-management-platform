package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * TODO-222：范式切换段回归——控制存在性（TODO-212）与秘密存在性（TODO-222）互斥注入，
 * 事实段（authzCoverageFacts / secretRealnessFacts）只在对应范式命中时进入 prompt。
 */
class AuditPromptBuilderParadigmTest {

    private static AuditPromptBuilder builder() {
        EnvVariableRepository repository = mock(EnvVariableRepository.class);
        when(repository.findByVarName("Audit_prompt")).thenReturn(Optional.empty());
        return new AuditPromptBuilder(repository);
    }

    private static CallChainAuditContext context(String type) {
        return CallChainAuditContext.builder()
                .type(type)
                .slink("config-hardcoded-credential")
                .stack("single node")
                .primaryCode("")
                .codeBlocks("")
                .auditEvidence(AuditEvidenceContext.unavailable("CANDIDATE", "TEST"))
                .build();
    }

    @Test
    void 秘密范式命中_注入三问切换段与真实度事实() {
        CallChainAuditContext ctx = context("HARDCODED_CREDENTIALS — 检测密码、密钥、Token 等凭据硬编码风险");
        ctx.setSecretRealnessFacts("【服务端确定性事实：秘密真实度（事实不裁决，三问仍须逐项完成）】\n"
                + "- 综合形态: PLACEHOLDER_OR_TEST\n");
        String prompt = builder().buildPrompt(ctx);

        assertTrue(prompt.contains("审计范式切换：秘密存在性与用途"), "秘密范式切换段标题");
        assertTrue(prompt.contains("secret_realness"), "三问之一：值真实性");
        assertTrue(prompt.contains("credential_usage"), "三问之二：凭证用途");
        assertTrue(prompt.contains("exposure_context"), "三问之三：生产暴露");
        assertTrue(prompt.contains("三问全过才「存在漏洞！」"));
        assertTrue(prompt.contains("任一问有代码证据否定即「不是漏洞！」"));
        assertTrue(prompt.contains("CWE-259"), "开源默认口令子类提示");
        assertTrue(prompt.contains("【服务端确定性事实：秘密真实度"), "真实度事实段应注入");
        assertTrue(prompt.contains("PLACEHOLDER_OR_TEST"));
        assertFalse(prompt.contains("审计范式切换：控制存在性"), "控制范式段不应出现（互斥）");
        assertFalse(prompt.contains("authz_present"), "控制三问不应出现");
    }

    @Test
    void 秘密范式命中_无事实段时不注入占位() {
        String prompt = builder().buildPrompt(context("HARDCODED_SECRET"));
        assertTrue(prompt.contains("审计范式切换：秘密存在性与用途"));
        assertFalse(prompt.contains("【服务端确定性事实：秘密真实度"), "无事实（null）不注入");
    }

    @Test
    void 控制范式命中_秘密段不出现_回归() {
        CallChainAuditContext ctx = context("WEAK_PASSWORD");
        ctx.setAuthzCoverageFacts("【服务端确定性覆盖事实】COVERED：存在拦截器覆盖\n");
        String prompt = builder().buildPrompt(ctx);

        assertTrue(prompt.contains("审计范式切换：控制存在性"), "控制范式切换段（TODO-212 回归）");
        assertTrue(prompt.contains("authz_present"));
        assertTrue(prompt.contains("【服务端确定性覆盖事实】"));
        assertFalse(prompt.contains("审计范式切换：秘密存在性"), "秘密范式段不应出现（互斥）");
        // 注：决策树（对所有类型追加）合法提及 secret_realness 字样，此处只锁范式切换段不出现
    }

    @Test
    void 污点型_两个范式段都不出现_回归() {
        String prompt = builder().buildPrompt(context("SQL_INJECTION"));
        assertFalse(prompt.contains("审计范式切换：控制存在性"));
        assertFalse(prompt.contains("审计范式切换：秘密存在性"));
        // 污点三段论仍是主判定范式
        assertTrue(prompt.contains(AuditPromptDefaults.TAINT_TRIAD_MARKER)
                || prompt.contains("严格污点逻辑"));
    }
}
