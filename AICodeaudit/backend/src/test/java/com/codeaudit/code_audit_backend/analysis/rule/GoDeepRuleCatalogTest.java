package com.codeaudit.code_audit_backend.analysis.rule;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoDeepRuleCatalogTest {

    @Test
    void defaultSinkPatterns_coversFourTaintDetectors() {
        assertTrue(GoDeepRuleCatalog.defaultSinkPatterns("go-sql-injection", "SQL_INJECTION")
                .stream().anyMatch(p -> p.contains("Query")));
        assertTrue(GoDeepRuleCatalog.defaultSinkPatterns("go-command-injection", "COMMAND_INJECTION")
                .stream().anyMatch(p -> p.contains("exec")));
        assertTrue(GoDeepRuleCatalog.defaultSinkPatterns("go-path-traversal", "PATH_TRAVERSAL")
                .stream().anyMatch(p -> p.contains("ReadFile")));
        assertTrue(GoDeepRuleCatalog.defaultSinkPatterns("go-ssrf", "SSRF")
                .stream().anyMatch(p -> p.contains("http")));
    }

    @Test
    void defaultSinkPatterns_emptyForPatternDetectors() {
        List<String> patternDetectors = java.util.Arrays.asList(
                "go-insecure-tls", "go-hardcoded-credential", "go-weak-crypto",
                "go-weak-random", "go-jwt-auth-bypass", "go-auth-middleware-bypass",
                "go-unsafe-usage", "go-race-condition", "go-goroutine-leak",
                "go-csrf", "go-insecure-deserialization", "go-information-leak",
                "go-template-injection", "go-idor");
        for (String key : patternDetectors) {
            assertTrue(GoDeepRuleCatalog.defaultSinkPatterns(key, "ANY").isEmpty(),
                    key + " 是 AST 结构检测器，不应有默认 Sink 正则");
        }
    }

    @Test
    void definitions_matchWorkerBuiltinRuleCodes() {
        // 与 worker builtinRuleCodes（20 条）保持一致，缺项意味着平台 rulePack 不会启用该检测器
        List<String> workerBuiltinCodes = java.util.Arrays.asList(
                "go-sql-injection", "go-command-injection", "go-path-traversal", "go-ssrf",
                "go-xss", "go-open-redirect", "go-insecure-tls", "go-hardcoded-credential",
                "go-weak-crypto", "go-weak-random", "go-jwt-auth-bypass", "go-auth-middleware-bypass",
                "go-unsafe-usage", "go-race-condition", "go-goroutine-leak",
                "go-csrf", "go-insecure-deserialization", "go-information-leak",
                "go-template-injection", "go-idor");
        assertEquals(workerBuiltinCodes.size(), GoDeepRuleCatalog.definitions().size(),
                "规则目录条数须与 worker 内置检测器数一致");
        for (String code : workerBuiltinCodes) {
            assertTrue(GoDeepRuleCatalog.isBuiltinPattern(code), code + " 须登记为内置规则键");
        }
    }
}
