package com.codeaudit.code_audit_backend.audit.codeql;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Primary;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

@Component
@Primary
@Slf4j
public class CodeQlRunnerSelector implements CodeQlRunner {

    private final CodeQlCliRunner dockerRunner;
    private final LocalCodeQlRunner localRunner;

    @Value("${codeql.runner.mode:docker}")
    private String runnerMode;
    @Value("${codeql.cli.path:}")
    private String codeqlCliPath;
    @Value("${codeql.runner.autoFallback.enabled:false}")
    private boolean autoFallbackEnabled;
    @Value("${codeql.runner.autoFallback.from:docker}")
    private String autoFallbackFrom;
    @Value("${codeql.runner.autoFallback.to:local}")
    private String autoFallbackTo;

    private final ThreadLocal<String> sessionMode = new ThreadLocal<>();
    private final ThreadLocal<Boolean> fallbackTriggered = new ThreadLocal<>();
    private final ThreadLocal<String> fallbackReason = new ThreadLocal<>();
    private final ThreadLocal<String> fallbackFrom = new ThreadLocal<>();
    private final ThreadLocal<String> fallbackTo = new ThreadLocal<>();
    private final ThreadLocal<Boolean> fallbackConsumed = new ThreadLocal<>();

    public CodeQlRunnerSelector(CodeQlCliRunner dockerRunner, LocalCodeQlRunner localRunner) {
        this.dockerRunner = dockerRunner;
        this.localRunner = localRunner;
    }

    @PostConstruct
    public void logRunnerModeAtStartup() {
        this.runnerMode = CodeQlRunnerConfig.validateMode(runnerMode);
        CodeQlRunnerConfig.validateLocalCli(this.runnerMode, codeqlCliPath);
        log.info("CodeQL runner mode configured: {}, autoFallbackEnabled={}, from={}, to={}",
                runnerMode, autoFallbackEnabled, autoFallbackFrom, autoFallbackTo);
    }

    private String resolveSessionMode() {
        String mode = sessionMode.get();
        if (mode == null || mode.trim().isEmpty()) {
            mode = runnerMode;
            sessionMode.set(mode);
        }
        return mode;
    }

    private CodeQlRunner currentRunner() {
        String mode = resolveSessionMode();
        if ("local".equalsIgnoreCase(mode)) {
            return localRunner;
        }
        return dockerRunner;
    }

    @FunctionalInterface
    private interface RunnerAction {
        void run(CodeQlRunner runner) throws IOException;
    }

    private void executeWithFallback(String stage, RunnerAction action) throws IOException {
        clearFallbackSignal();
        CodeQlRunner primary = currentRunner();
        try {
            action.run(primary);
        } catch (IOException primaryErr) {
            if (!shouldFallback(primary)) {
                throw primaryErr;
            }

            CodeQlRunner fallback = localRunner;
            fallbackTriggered.set(true);
            fallbackFrom.set(primary.runnerMode());
            fallbackTo.set(fallback.runnerMode());
            fallbackReason.set(primaryErr.getMessage());
            fallbackConsumed.set(true);
            sessionMode.set(fallback.runnerMode());

            log.warn("CodeQL runner fallback triggered. stage={}, primaryRunner={}, fallbackRunner={}, switchReason={}",
                    stage, primary.runnerMode(), fallback.runnerMode(), primaryErr.getMessage());
            try {
                action.run(fallback);
                log.info("CodeQL runner fallback success. stage={}, effectiveRunner={}", stage, fallback.runnerMode());
            } catch (IOException fallbackErr) {
                log.error("CodeQL runner fallback failed. stage={}, primaryRunner={}, fallbackRunner={}, primaryError={}, fallbackError={}",
                        stage, primary.runnerMode(), fallback.runnerMode(), primaryErr.getMessage(), fallbackErr.getMessage(), fallbackErr);
                throw new IOException("RUNNER_EXEC_FAILED: fallback failed after switch from "
                        + primary.runnerMode() + " to " + fallback.runnerMode()
                        + ". primaryError=" + primaryErr.getMessage()
                        + ", fallbackError=" + fallbackErr.getMessage(), fallbackErr);
            }
        }
    }

    private boolean shouldFallback(CodeQlRunner primary) {
        if (!autoFallbackEnabled) {
            return false;
        }
        if (Boolean.TRUE.equals(fallbackConsumed.get())) {
            return false;
        }
        if (!autoFallbackFrom.equalsIgnoreCase(primary.runnerMode())) {
            return false;
        }
        return "local".equalsIgnoreCase(autoFallbackTo);
    }

    private void clearFallbackSignal() {
        fallbackTriggered.set(false);
        fallbackReason.remove();
        fallbackFrom.remove();
        fallbackTo.remove();
    }

    @Override
    public Path resolveUploadedArchive(ProjectConfigDTO projectConfigDTO) {
        CodeQlRunner runner = currentRunner();
        log.debug("CodeQL runner mode selected: {}", runner.runnerMode());
        return runner.resolveUploadedArchive(projectConfigDTO);
    }

    @Override
    public void extractUploadedArchive(Path uploadedArchivePath, Path srcDir) throws IOException {
        currentRunner().extractUploadedArchive(uploadedArchivePath, srcDir);
    }

    @Override
    public void runDatabaseCreate(Path srcDir, Path resultsDir) throws IOException {
        executeWithFallback("database-create", runner -> runner.runDatabaseCreate(srcDir, resultsDir));
    }

    @Override
    public void runDatabaseCreate(Path srcDir, Path resultsDir, String codeqlLanguage) throws IOException {
        executeWithFallback("database-create", runner -> runner.runDatabaseCreate(srcDir, resultsDir, codeqlLanguage));
    }

    @Override
    public void runDatabaseUpgrade(Path srcDir, Path resultsDir) throws IOException {
        executeWithFallback("database-upgrade", runner -> runner.runDatabaseUpgrade(srcDir, resultsDir));
    }

    @Override
    public void runDatabaseAnalyze(Path srcDir, Path resultsDir) throws IOException {
        executeWithFallback("database-analyze", runner -> runner.runDatabaseAnalyze(srcDir, resultsDir));
    }

    @Override
    public void runDatabaseAnalyze(Path srcDir, Path resultsDir, String codeqlLanguage) throws IOException {
        executeWithFallback("database-analyze", runner -> runner.runDatabaseAnalyze(srcDir, resultsDir, codeqlLanguage));
    }

    @Override
    public void runDatabaseAnalyzeWithRuleQueries(Path srcDir, Path resultsDir, List<String> queryPathsInContainer) throws IOException {
        executeWithFallback("database-analyze-rules", runner -> runner.runDatabaseAnalyzeWithRuleQueries(srcDir, resultsDir, queryPathsInContainer));
    }

    @Override
    public String runnerMode() {
        return resolveSessionMode();
    }

    @Override
    public String effectiveRunnerMode() {
        return currentRunner().runnerMode();
    }

    @Override
    public boolean isFallbackTriggered() {
        return Boolean.TRUE.equals(fallbackTriggered.get());
    }

    @Override
    public String fallbackFromMode() {
        return fallbackFrom.get();
    }

    @Override
    public String fallbackToMode() {
        return fallbackTo.get();
    }

    @Override
    public String fallbackReason() {
        return fallbackReason.get();
    }

    @Override
    public void clearFallbackState() {
        sessionMode.remove();
        fallbackTriggered.remove();
        fallbackReason.remove();
        fallbackFrom.remove();
        fallbackTo.remove();
        fallbackConsumed.remove();
    }
}
