package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 依赖代码分析关闭时的 AI 豁免判定：嵌套归档条目与依赖目录路径命中；
 * 业务源码与 SCA 组件漏洞（file=组件名）不受影响。
 */
class DependencyCodeAnalysisGateTest {

    @Test
    void dependencyCodePathsAreRecognized() {
        assertTrue(DependencyCodeAnalysisGate.isDependencyCodePath("libs/foo.jar!com/x/Y.class"));
        assertTrue(DependencyCodeAnalysisGate.isDependencyCodePath("BOOT-INF/lib/foo.jar!/com/x/Y.class"));
        assertTrue(DependencyCodeAnalysisGate.isDependencyCodePath("BOOT-INF/lib/foo.jar"));
        assertTrue(DependencyCodeAnalysisGate.isDependencyCodePath("node_modules/lodash/lodash.js"));
        assertTrue(DependencyCodeAnalysisGate.isDependencyCodePath("src/main/node_modules/a/b.js"));
        assertTrue(DependencyCodeAnalysisGate.isDependencyCodePath("vendor/symfony/http-foundation/Request.php"));
        assertTrue(DependencyCodeAnalysisGate.isDependencyCodePath("target/dependency/commons-lang3-3.12.0.jar"));
        assertTrue(DependencyCodeAnalysisGate.isDependencyCodePath("/libs/foo.jar!/x/Y.class"));
    }

    @Test
    void sourceCodeAndScaComponentNamesAreNotDependencyCode() {
        assertFalse(DependencyCodeAnalysisGate.isDependencyCodePath("src/main/java/com/biz/Order.java"));
        assertFalse(DependencyCodeAnalysisGate.isDependencyCodePath("config/application.yml"));
        // SCA 组件漏洞 file=组件名（非路径、非归档）
        assertFalse(DependencyCodeAnalysisGate.isDependencyCodePath("org.springframework:spring-core"));
        assertFalse(DependencyCodeAnalysisGate.isDependencyCodePath("lodash"));
        assertFalse(DependencyCodeAnalysisGate.isDependencyCodePath(""));
        assertFalse(DependencyCodeAnalysisGate.isDependencyCodePath(null));
    }

    @Test
    void exemptCodeIsStable() {
        assertEquals("DEPENDENCY_CODE_EXEMPT", DependencyCodeAnalysisGate.EXEMPT_CODE);
    }
}
