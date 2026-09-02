package com.codeaudit.code_audit_backend.audit.codeql;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

public interface CodeQlRunner {
    Path resolveUploadedArchive(ProjectConfigDTO projectConfigDTO);

    void extractUploadedArchive(Path uploadedArchivePath, Path srcDir) throws IOException;

    void runDatabaseCreate(Path srcDir, Path resultsDir) throws IOException;

    default void runDatabaseCreate(Path srcDir, Path resultsDir, String codeqlLanguage) throws IOException {
        runDatabaseCreate(srcDir, resultsDir);
    }

    void runDatabaseUpgrade(Path srcDir, Path resultsDir) throws IOException;

    void runDatabaseAnalyze(Path srcDir, Path resultsDir) throws IOException;

    default void runDatabaseAnalyze(Path srcDir, Path resultsDir, String codeqlLanguage) throws IOException {
        runDatabaseAnalyze(srcDir, resultsDir);
    }

    void runDatabaseAnalyzeWithRuleQueries(Path srcDir, Path resultsDir, List<String> queryPathsInContainer) throws IOException;

    String runnerMode();

    default String effectiveRunnerMode() {
        return runnerMode();
    }

    default boolean isFallbackTriggered() {
        return false;
    }

    default String fallbackFromMode() {
        return null;
    }

    default String fallbackToMode() {
        return null;
    }

    default String fallbackReason() {
        return null;
    }

    default void clearFallbackState() {
        // default no-op
    }
}
