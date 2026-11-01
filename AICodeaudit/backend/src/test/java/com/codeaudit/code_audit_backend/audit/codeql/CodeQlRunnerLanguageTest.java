package com.codeaudit.code_audit_backend.audit.codeql;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CodeQlRunnerLanguageTest {

    @Test
    void resolveAnalyzeSuites_usesGoDefaultWhenGlobalSuiteIsJavaDefault() {
        ExposedRunner runner = new ExposedRunner();
        runner.codeqlQuerySuites = "java-security-extended.qls";

        assertEquals("go-security-extended.qls", runner.suites("go"));
    }

    @Test
    void resolveAnalyzeSuites_usesPerLanguageGoSuitesWhenConfigured() {
        ExposedRunner runner = new ExposedRunner();
        runner.goQuerySuites = "go-security-extended.qls, go-security-and-quality.qls";

        assertEquals("go-security-extended.qls go-security-and-quality.qls", runner.suites("golang"));
    }

    @Test
    void resolveAnalyzeSuites_keepsJavaSuiteForJavaLanguage() {
        ExposedRunner runner = new ExposedRunner();
        runner.javaQuerySuites = "java-security-and-quality.qls";

        assertEquals("java-security-and-quality.qls", runner.suites("java"));
    }

    @Test
    void resolveAnalyzeSuites_usesPythonDefaultWhenGlobalSuiteIsJavaDefault() {
        ExposedRunner runner = new ExposedRunner();
        runner.codeqlQuerySuites = "java-security-extended.qls";

        assertEquals("python-security-extended.qls", runner.suites("python"));
    }

    @Test
    void resolveAnalyzeSuites_usesPerLanguagePythonSuitesWhenConfigured() {
        ExposedRunner runner = new ExposedRunner();
        runner.pythonQuerySuites = "python-security-extended.qls, python-security-and-quality.qls";

        assertEquals("python-security-extended.qls python-security-and-quality.qls",
                runner.suites("Python"));
    }

    private static final class ExposedRunner extends AbstractCodeQlRunner {
        private String suites(String language) {
            return resolveAnalyzeSuites(language);
        }

        @Override
        public void runDatabaseCreate(Path srcDir, Path resultsDir) throws IOException {
        }

        @Override
        public void runDatabaseUpgrade(Path srcDir, Path resultsDir) throws IOException {
        }

        @Override
        public void runDatabaseAnalyze(Path srcDir, Path resultsDir) throws IOException {
        }

        @Override
        public void runDatabaseAnalyzeWithRuleQueries(Path srcDir, Path resultsDir, List<String> queryPathsInContainer)
                throws IOException {
        }

        @Override
        public String runnerMode() {
            return "test";
        }
    }
}
