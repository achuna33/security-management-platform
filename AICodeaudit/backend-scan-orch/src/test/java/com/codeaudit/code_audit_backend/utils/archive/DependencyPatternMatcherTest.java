package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CUSTOM 模式依赖白名单匹配器：* 通配、多行 OR、注释行忽略、子串语义。
 */
class DependencyPatternMatcherTest {

    @Test
    void wildcardMatchesSubstringAnywhere() {
        DependencyPatternMatcher matcher = DependencyPatternMatcher.fromLines("*demo*");
        assertTrue(matcher.matches("initial/target/dependency/my-demo-lib-1.0.jar"));
        assertTrue(matcher.matches("libs/my-demo-lib-1.0.jar!/com/x/Y.class"));
        assertTrue(matcher.matches("src/demo/Util.java"));
        assertFalse(matcher.matches("libs/spring-core-7.0.9.jar"));
        assertFalse(matcher.matches("node_modules/lodash/index.js"));
    }

    @Test
    void multipleLinesAreOrEd() {
        DependencyPatternMatcher matcher = DependencyPatternMatcher.fromLines("*demo*\n*internal-sdk*");
        assertTrue(matcher.matches("target/dependency/company-internal-sdk-2.0.jar"));
        assertTrue(matcher.matches("BOOT-INF/lib/demo-api-1.0.jar!/x/Y.class"));
        assertFalse(matcher.matches("BOOT-INF/lib/spring-web-7.0.9.jar"));
    }

    @Test
    void literalRuleIsSubstringSemantics() {
        // 规则不含锚定：字面量规则等价首尾隐式 *（子串匹配）
        DependencyPatternMatcher matcher = DependencyPatternMatcher.fromLines("commons-demo");
        assertTrue(matcher.matches("libs/commons-demo-1.2.jar"));
        assertTrue(matcher.matches("libs/x-commons-demoXX-1.2.jar"));
        assertFalse(matcher.matches("libs/spring-core-7.0.9.jar"));
    }

    @Test
    void emptyOrNullRulesExcludeEverything() {
        assertFalse(DependencyPatternMatcher.fromLines(null).matches("libs/a.jar"));
        assertFalse(DependencyPatternMatcher.fromLines("").matches("libs/a.jar"));
        assertFalse(DependencyPatternMatcher.fromLines("  \n # comment\n").matches("libs/a.jar"));
        assertTrue(DependencyPatternMatcher.fromLines("  \n # comment\n").isEmpty());
    }

    @Test
    void backslashSeparatedPathsAreNormalized() {
        DependencyPatternMatcher matcher = DependencyPatternMatcher.fromLines("*demo*");
        assertTrue(matcher.matches("initial\\target\\dependency\\demo-lib.jar"));
    }

    @Test
    void digestSummaryIsStableAndSorted() {
        assertEquals("a|b",
                DependencyPatternMatcher.fromLines("b\na").digestSummary());
        assertEquals("none", DependencyPatternMatcher.fromLines("").digestSummary());
    }
}
