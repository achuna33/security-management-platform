package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 条件升档三态（M-defect7）：未配置 = auto（Worker 在时间预算充裕时自适应升档一次），
 * 显式 true / false 原样下发。此前 Java 侧默认 false 且总写进请求，深链默认漏检、Worker 侧永无机会升档。
 */
class PhpDepthEscalationModeTest {

    @Test
    void unsetAndUnknownValuesMeanAuto() {
        assertNull(PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation(null));
        // 认不出的值不静默当成开或关：按未配置（auto）处理
        assertNull(PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation("maybe"));
        assertNull(PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation("yes "));
    }

    @Test
    void explicitValuesArePassedThrough() {
        assertEquals(Boolean.TRUE, PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation("true"));
        assertEquals(Boolean.TRUE, PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation(" TRUE "));
        assertEquals(Boolean.TRUE, PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation("1"));
        assertEquals(Boolean.TRUE, PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation("on"));
        assertEquals(Boolean.FALSE, PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation("false"));
        assertEquals(Boolean.FALSE, PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation("0"));
        assertEquals(Boolean.FALSE, PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation("off"));
        // 空串是显式设过的空值：Worker 侧同样按关闭处理
        assertEquals(Boolean.FALSE, PhpStaticAnalysisEngine.resolveConfiguredDepthEscalation(""));
    }
}
