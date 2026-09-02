package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

class StaticAnalysisEngineRegistryTest {

    @Test
    void resolvesCompatibilityAliasesToRegisteredEngine() {
        FakeEngine internal = new FakeEngine(AnalysisEngineCodes.INTERNAL_FAST,
                new HashSet<String>(Arrays.asList(AnalysisEngineCodes.INTERNAL, AnalysisEngineCodes.INTERNAL_FAST)));
        StaticAnalysisEngineRegistry registry = new StaticAnalysisEngineRegistry(
                Collections.<StaticAnalysisEngine>singletonList(internal));

        assertSame(internal, registry.resolve("INTERNAL"));
        assertSame(internal, registry.resolve("internal-fast"));
    }

    @Test
    void rejectsUnsupportedEngine() {
        FakeEngine internal = new FakeEngine(AnalysisEngineCodes.INTERNAL_FAST,
                Collections.singleton(AnalysisEngineCodes.INTERNAL_FAST));
        StaticAnalysisEngineRegistry registry = new StaticAnalysisEngineRegistry(
                Collections.<StaticAnalysisEngine>singletonList(internal));

        assertThrows(IllegalArgumentException.class, () -> registry.resolve(AnalysisEngineCodes.CODEQL));
    }

    private static final class FakeEngine implements StaticAnalysisEngine {
        private final String code;
        private final Set<String> aliases;

        private FakeEngine(String code, Set<String> aliases) {
            this.code = code;
            this.aliases = aliases;
        }

        @Override
        public String engineCode() {
            return code;
        }

        @Override
        public Set<String> engineCodes() {
            return aliases;
        }

        @Override
        public AnalysisCapabilities capabilities() {
            return AnalysisCapabilities.builder().build();
        }

        @Override
        public AnalysisHandle submit(AnalysisRequest request) throws IOException {
            return AnalysisHandle.of("test", code, AnalysisState.COMPLETED);
        }

        @Override
        public AnalysisStatus query(String analysisRunId) {
            return AnalysisStatus.builder().analysisRunId(analysisRunId).state(AnalysisState.COMPLETED).build();
        }

        @Override
        public AnalysisResult collect(String analysisRunId) {
            return AnalysisResult.builder().analysisRunId(analysisRunId).state(AnalysisState.COMPLETED).build();
        }

        @Override
        public void cancel(String analysisRunId) {
        }
    }
}
