package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 组件忽略名单多语言换算与匹配：目录前缀（npm/vendor 布局，含嵌套）与 jar 文件名主干。
 */
class ComponentIgnoreMatcherTest {

    private static ComponentIgnoreMatcher.RuleEntry rule(String ecosystem, String name) {
        return ComponentIgnoreMatcher.entry(ecosystem, name);
    }

    @Test
    void npmRuleMatchesNodeModulesDirectoryIncludingNested() {
        ComponentIgnoreMatcher matcher = ComponentIgnoreMatcher.fromRules(
                Collections.singletonList(rule("NPM", "lodash")));
        assertTrue(matcher.matches("node_modules/lodash/src/x.js"));
        assertTrue(matcher.matches("web/node_modules/lodash/dist/lodash.js"));
        // 嵌套传递依赖布局
        assertTrue(matcher.matches("node_modules/foo/node_modules/lodash/index.js"));
        assertFalse(matcher.matches("node_modules/lodash-fork/index.js"));
        assertFalse(matcher.matches("src/lodash/util.js"));
    }

    @Test
    void scopedNpmPackageMatchesTwoSegments() {
        ComponentIgnoreMatcher matcher = ComponentIgnoreMatcher.fromRules(
                Collections.singletonList(rule("NPM", "@scope/util")));
        assertTrue(matcher.matches("node_modules/@scope/util/index.js"));
        assertFalse(matcher.matches("node_modules/@scope/other/index.js"));
    }

    @Test
    void composerAndGoRulesMatchVendorDirectory() {
        ComponentIgnoreMatcher matcher = ComponentIgnoreMatcher.fromRules(Arrays.asList(
                rule("COMPOSER", "symfony/http-foundation"),
                rule("GO", "github.com/gin-gonic/gin")));
        assertTrue(matcher.matches("vendor/symfony/http-foundation/Request.php"));
        assertTrue(matcher.matches("server/vendor/symfony/http-foundation/Response.php"));
        assertTrue(matcher.matches("vendor/github.com/gin-gonic/gin/gin.go"));
        assertFalse(matcher.matches("src/Controller/Home.php"));
    }

    @Test
    void mavenRuleMatchesJarFileNameStemOnly() {
        ComponentIgnoreMatcher matcher = ComponentIgnoreMatcher.fromRules(Arrays.asList(
                rule("MAVEN", "spring-core"),
                // group:artifact 形式取 artifactId
                rule("MAVEN", "org.apache.commons:commons-lang3")));
        assertTrue(matcher.matches("target/dependency/spring-core-5.3.20.jar"));
        assertTrue(matcher.matches("target/dependency/spring-core.jar"));
        assertTrue(matcher.matches("BOOT-INF/lib/spring-core-5.3.20.RELEASE.jar"));
        // 嵌套 jar 内条目（路径含 jar 名段）
        assertTrue(matcher.matches("libs/spring-core-5.3.20.jar!org/springframework/core/SpringVersion.class"));
        assertTrue(matcher.matches("libs/commons-lang3-3.12.0.jar!org/apache/commons/lang3/StringUtils.class"));
        // 防误伤：非版本后缀不命中
        assertFalse(matcher.matches("libs/spring-core-extensions.jar!x/Y.class"));
        assertFalse(matcher.matches("libs/spring-context-5.3.20.jar!x/Y.class"));
        // 非 jar 条目不做主干匹配
        assertFalse(matcher.matches("src/spring-core.txt"));
    }

    @Test
    void anyRuleCoversDirectoryAndJar() {
        ComponentIgnoreMatcher matcher = ComponentIgnoreMatcher.fromRules(
                Collections.singletonList(rule("ANY", "lodash")));
        assertTrue(matcher.matches("node_modules/lodash/index.js"));
        assertTrue(matcher.matches("vendor/lodash/src/Lodash.php"));
        assertTrue(matcher.matches("libs/lodash-4.17.21.jar!com/lodash/Core.class"));
    }

    @Test
    void nullRulesDegradeToEmpty() {
        assertTrue(ComponentIgnoreMatcher.fromRules(null).isEmpty());
        assertTrue(ComponentIgnoreMatcher.fromRules(
                Collections.<ComponentIgnoreMatcher.RuleEntry>emptyList()).isEmpty());
        // 禁用过滤由调用方负责；matcher 只处理传入规则
        assertTrue(!ComponentIgnoreMatcher.fromRules(
                Collections.singletonList(rule("NPM", "lodash"))).isEmpty());
        assertFalse(ComponentIgnoreMatcher.empty().matches("node_modules/lodash/index.js"));
    }

    @Test
    void mavenArtifactIdExtractionAndSummaryAreStable() {
        assertEquals("spring-core", ComponentIgnoreMatcher.mavenArtifactIdOf("org.springframework:spring-core"));
        assertEquals("spring-core", ComponentIgnoreMatcher.mavenArtifactIdOf("spring-core"));
        ComponentIgnoreMatcher matcher = ComponentIgnoreMatcher.fromRules(Arrays.asList(
                rule("MAVEN", "zeta"),
                rule("NPM", "alpha")));
        assertEquals("p:node_modules/alpha/|j:zeta", matcher.digestSummary());
    }
}
