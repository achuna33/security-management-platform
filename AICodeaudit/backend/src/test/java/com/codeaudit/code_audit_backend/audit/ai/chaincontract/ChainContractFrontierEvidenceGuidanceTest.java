package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-129：待修前沿段必须给出 proposed_edges 的证据口径——
 * 「图查询边 + 补码方法体行号原样引用即充分，机械复验为包含匹配」，
 * 否则模型持续自评「缺行级证据」而从不提案（AVUL-SAST-00016209 三轮实测 0 提案）。
 */
class ChainContractFrontierEvidenceGuidanceTest {

    private static AuditChain brokenChain() {
        AuditChain chain = new AuditChain();
        chain.setChainId(repeat('a', 64));
        EntryPoint entry = new EntryPoint();
        entry.setType(EntryPointType.UNKNOWN);
        chain.setEntry(entry);
        return chain;
    }

    private static String repeat(char c, int n) {
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) {
            sb.append(c);
        }
        return sb.toString();
    }

    @Test
    void 待修前沿段_含提案证据口径与不得放弃提示() {
        String section = ChainContractPrompts.buildFrontierSection(
                Collections.singletonList(brokenChain()), 6);
        assertTrue(section.contains("待修前沿"));
        // 证据口径：图查询结果 + 补码方法体原样引用即充分
        assertTrue(section.contains("够用即提"), "应明确「够用即提」降低模型自设门槛");
        assertTrue(section.contains("不要因「图上无边」而放弃"));
        assertTrue(section.contains("原样引用"));
        assertTrue(section.contains("包含匹配"), "应说明复验是包含匹配而非严苛比对");
        // 保留既有纪律：不得编造
        assertTrue(section.contains("不得编造连接"));
        assertTrue(section.contains("不得凭记忆或推测编造"));
    }

    @Test
    void 无断链时不注入待修前沿段() {
        AuditChain chain = new AuditChain();
        chain.setChainId(repeat('b', 64));
        EntryPoint entry = new EntryPoint();
        entry.setType(EntryPointType.HTTP_ROUTE);
        entry.setRef("org.example.Ctl#m");
        chain.setEntry(entry);
        String section = ChainContractPrompts.buildFrontierSection(
                Collections.singletonList(chain), 6);
        assertFalse(section.contains("待修前沿"));
    }
}
