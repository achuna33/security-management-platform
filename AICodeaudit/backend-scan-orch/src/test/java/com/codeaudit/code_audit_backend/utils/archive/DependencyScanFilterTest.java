package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 依赖扫描过滤器：ALL=忽略名单排除；CUSTOM=白名单不匹配即跳过；业务源码条目恒不跳过。
 */
class DependencyScanFilterTest {

    @Test
    void allModeSkipsIgnoredComponentsOnly() {
        ComponentIgnoreMatcher ignore = ComponentIgnoreMatcher.fromRules(
                java.util.Collections.singletonList(ComponentIgnoreMatcher.entry("MAVEN", "spring-core")));
        DependencyScanFilter filter = DependencyScanFilter.all(ignore);
        assertTrue(filter.skip("libs/spring-core-7.0.9.jar"));
        assertTrue(filter.skip("BOOT-INF/lib/spring-core-7.0.9.jar!/x/Y.class"));
        assertFalse(filter.skip("libs/my-demo-lib-1.0.jar"));
    }

    @Test
    void customModeKeepsOnlyPatternMatches() {
        DependencyScanFilter filter = DependencyScanFilter.custom(
                DependencyPatternMatcher.fromLines("*demo*"));
        assertFalse(filter.skip("target/dependency/my-demo-lib-1.0.jar"));
        assertFalse(filter.skip("libs/demo-api.jar!/com/x/Y.class"));
        assertTrue(filter.skip("libs/spring-core-7.0.9.jar"));
        // 空白名单＝依赖全排除
        assertTrue(DependencyScanFilter.custom(DependencyPatternMatcher.empty())
                .skip("libs/anything.jar"));
        assertTrue(filter.isCustomMode());
    }

    @Test
    void dependencyEntryDetectionCoversPrefixesAndNestedArchives() {
        assertTrue(DependencyScanFilter.isDependencyEntry("BOOT-INF/lib/a.jar"));
        assertTrue(DependencyScanFilter.isDependencyEntry("libs/a.jar"));
        assertTrue(DependencyScanFilter.isDependencyEntry("target/dependency/a-1.0.jar"));
        assertTrue(DependencyScanFilter.isDependencyEntry("node_modules/lodash/index.js"));
        assertTrue(DependencyScanFilter.isDependencyEntry("vendor/symfony/http-foundation/Request.php"));
        assertTrue(DependencyScanFilter.isDependencyEntry("libs/a.jar!/com/x/Y.class"));
        assertFalse(DependencyScanFilter.isDependencyEntry("src/main/java/com/biz/Order.java"));
        assertFalse(DependencyScanFilter.isDependencyEntry("BOOT-INF/classes/com/biz/App.class"));
        assertFalse(DependencyScanFilter.isDependencyEntry(null));
    }
}
