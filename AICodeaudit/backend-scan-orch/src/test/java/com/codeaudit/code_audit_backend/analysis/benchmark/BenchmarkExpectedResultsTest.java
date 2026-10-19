package com.codeaudit.code_audit_backend.analysis.benchmark;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-076 基线 PR-A:OWASP Benchmark 1.2 标注入库与解析回归。
 */
class BenchmarkExpectedResultsTest {

    @Test
    void fullCorpusLoadsWithExpectedShape() {
        BenchmarkExpectedResults results =
                BenchmarkExpectedResults.load("benchmark/expectedresults-1.2.csv");
        assertEquals(2740, results.size(), "OWASP Benchmark 1.2 全量标注");
        assertEquals(504, results.byCategory("sqli").size(), "sqli 类目数与勘察一致");
        assertEquals(59, results.byCategory("ldapi").size());
    }

    @Test
    void entryFieldsParseCorrectly() {
        BenchmarkExpectedResults results =
                BenchmarkExpectedResults.load("benchmark/expectedresults-1.2.csv");
        BenchmarkExpectedResults.Entry first = results.get("BenchmarkTest00001");
        assertNotNull(first);
        assertEquals("pathtraver", first.category);
        assertTrue(first.realVulnerability);
        assertEquals(22, first.cwe);
    }
}
