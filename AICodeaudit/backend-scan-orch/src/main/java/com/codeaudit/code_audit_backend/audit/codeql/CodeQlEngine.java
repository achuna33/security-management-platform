package com.codeaudit.code_audit_backend.audit.codeql;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.entity.CodeQlRule;
import com.codeaudit.code_audit_backend.repository.CodeQlRuleRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.utils.ProgressManager;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * CodeQL SAST 引擎（MVP）。
 *
 * 设计目标：复用现有漏洞落库结构，并生成 AIAuditController 可解析的 callGraph。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class CodeQlEngine {

    private final ProjectConfigService projectConfigService;
    private final VulnerabilityService vulnerabilityService;
    private final CodeQlRuleRepository codeQlRuleRepository;

    private final CodeQlRunner codeQlRunner;
    private final CodeQlSarifParser sarifParser;
    private final CodeQlFindingMapper findingMapper;

    /**
     * 异步扫描流水线入口。
     */
    public Map<Long, List<Map<String, Object>>> executeForTask(ScanExecutionContext ctx) throws IOException {
        return executeCodeQlScan(ctx.projectIdAsInt(), ctx.getTaskId(), ctx.getProgressReporter());
    }

    /**
     * @return key=映射后的类型序号，value=该类型下的 findings（给前端 matchCount 用）
     */
    /**
     * @deprecated 请使用 {@link #executeForTask(ScanExecutionContext)} 或 {@code POST /api/scan-tasks}
     */
    @Deprecated
    public Map<Long, List<Map<String, Object>>> executeCodeQlScan(int projectId) throws IOException {
        return executeCodeQlScan(projectId, null, null);
    }

    /**
     * CodeQL 扫描，可选绑定 audit_task 与流水线进度。
     */
    public Map<Long, List<Map<String, Object>>> executeCodeQlScan(int projectId,
                                                                  Long auditTaskId,
                                                                  ScanProgressReporter scanReporter) throws IOException {
        codeQlRunner.clearFallbackState();
        Long pid = (long) projectId;
        boolean legacyProgress = scanReporter == null;
        if (legacyProgress) {
            ProgressManager.initProgress(pid, 100);
        }
        reportScanProgress(pid, scanReporter, 0, "CodeQL任务初始化...");
        String runnerMode = codeQlRunner.runnerMode();
        reportScanProgress(pid, scanReporter, 5, "执行模式初始化：runnerMode=" + runnerMode);
        log.info("[CodeQL][{}] scan started, runnerMode={}", projectId, runnerMode);

        ProjectConfigDTO projectConfigDTO = projectConfigService.getProjectConfigByProjectId((long) projectId);
        if (projectConfigDTO == null || projectConfigDTO.getFileUuid() == null) {
            if (legacyProgress) {
                ProgressManager.failProgress(pid, "项目配置缺失或未上传代码包");
            }
            log.warn("[CodeQL][{}] fail-fast: missing project config/fileUuid", projectId);
            throw new IllegalStateException("Missing project config/fileUuid for projectId=" + projectId);
        }

        String codeqlLanguage = resolveCodeQlLanguage(projectConfigDTO.getLanguage());
        List<CodeQlRule> enabledRules = loadEnabledCodeQlRules(projectId, pid, scanReporter, codeqlLanguage);

        // 1) 解压上传包到临时目录：用于 docker 挂载 + callGraph 映射用源码
        Path workDir = Files.createTempDirectory("codeql-work-");
        Path srcDir = workDir.resolve("src");
        Path resultsDir = workDir.resolve("results");
        Path queriesDir = resultsDir.resolve("queries");
        Files.createDirectories(srcDir);
        Files.createDirectories(resultsDir);
        Files.createDirectories(queriesDir);

        Path uploadedArchivePath = codeQlRunner.resolveUploadedArchive(projectConfigDTO);
        try {
            log.info("[CodeQL][{}] source archive resolved: {}, runnerMode={}", projectId, uploadedArchivePath, runnerMode);
            reportScanProgress(pid, scanReporter, 10, "解压上传包...");
            log.info("[CodeQL][{}] stage=extract start, runnerMode={}", projectId, runnerMode);
            codeQlRunner.extractUploadedArchive(uploadedArchivePath, srcDir);
            log.info("[CodeQL][{}] stage=extract done, runnerMode={}", projectId, runnerMode);

            reportScanProgress(pid, scanReporter, 20, "CodeQL建库中（database create）...");
            log.info("[CodeQL][{}] stage=database-create start, runnerMode={}", projectId, runnerMode);
            codeQlRunner.runDatabaseCreate(srcDir, resultsDir, codeqlLanguage);
            applyFallbackProgressIfNeeded(pid, projectId, 25, "database-create", scanReporter);
            log.info("[CodeQL][{}] stage=database-create done, runnerMode={}", projectId, runnerMode);

            // database upgrade 对全新数据库通常无意义，部分 CLI 版本会以非零码退出；
            // 这里降级为非致命操作：失败仅记录 WARN，继续执行 analyze。
            reportScanProgress(pid, scanReporter, 45, "CodeQL数据库升级中（database upgrade）...");
            log.info("[CodeQL][{}] stage=database-upgrade start, runnerMode={}", projectId, runnerMode);
            try {
                codeQlRunner.runDatabaseUpgrade(srcDir, resultsDir);
                applyFallbackProgressIfNeeded(pid, projectId, 50, "database-upgrade", scanReporter);
                log.info("[CodeQL][{}] stage=database-upgrade done, runnerMode={}", projectId, runnerMode);
            } catch (Exception upgradeEx) {
                log.warn("[CodeQL][{}] stage=database-upgrade failed (non-fatal, continuing to analyze): {}",
                        projectId, upgradeEx.getMessage());
            }

            reportScanProgress(pid, scanReporter, 70, "CodeQL分析中（database analyze）...");
            if (!enabledRules.isEmpty() && !LanguageCodes.isGo(codeqlLanguage)) {
                List<String> queryPathsInContainer = buildEnabledQueryFiles(projectId, enabledRules, queriesDir);
                log.info("[CodeQL][{}] stage=database-analyze start, mode=enabled-rules-only, rules={}, runnerMode={}",
                        projectId, queryPathsInContainer.size(), runnerMode);
                codeQlRunner.runDatabaseAnalyzeWithRuleQueries(srcDir, resultsDir, queryPathsInContainer);
            } else {
                log.info("[CodeQL][{}] stage=database-analyze start, mode=default-suite, runnerMode={}", projectId, runnerMode);
                codeQlRunner.runDatabaseAnalyze(srcDir, resultsDir, codeqlLanguage);
            }
            applyFallbackProgressIfNeeded(pid, projectId, 75, "database-analyze", scanReporter);
            log.info("[CodeQL][{}] stage=database-analyze done, runnerMode={}", projectId, runnerMode);
            Path sarifPath = resultsDir.resolve("issues.sarif");

            // 3) SARIF -> findings
            reportScanProgress(pid, scanReporter, 85, "解析SARIF结果...");
            log.info("[CodeQL][{}] stage=sarif-parse start", projectId);
            List<CodeQlFinding> findings = sarifParser.parseSarif(sarifPath);
            log.info("[CodeQL][{}] stage=sarif-parse done, findings={}", projectId, findings.size());

            // 4) findings -> VulnerabilityDTO（复用现有表字段）
            reportScanProgress(pid, scanReporter, 95, "映射漏洞并准备入库...");
            log.info("[CodeQL][{}] stage=finding-map start", projectId);
            List<VulnerabilityDTO> vulnerabilities = findingMapper.mapFindings(
                    findings,
                    (long) projectId,
                    srcDir,
                    codeqlLanguage
            );
            log.info("[CodeQL][{}] stage=finding-map done, mapped={}", projectId, vulnerabilities.size());

            // 5) 落库：设置 hit=true，让 AI 审查可立即触发
            Map<Long, List<Map<String, Object>>> result = new HashMap<>();
            log.info("[CodeQL][{}] stage=persist start", projectId);
            for (VulnerabilityDTO dto : vulnerabilities) {
                dto.setStatus("open");
                if (dto.getDetectedTime() == null) {
                    dto.setDetectedTime(LocalDateTime.now());
                }
                if (dto.getHit() == null) {
                    dto.setHit(true);
                }

                Long createdId = vulnerabilityService.addVulnerabilityReturnId(dto, auditTaskId);
                // 兼容：返回体只用于前端显示数量
                long groupKey = findingMapper.getGroupKey(dto.getType());
                result.computeIfAbsent(groupKey, __ -> new java.util.ArrayList<>());
                Map<String, Object> item = new HashMap<>();
                item.put("id", createdId);
                item.put("type", dto.getType());
                item.put("file", dto.getFile());
                item.put("line", dto.getLine());
                item.put("name", dto.getName());
                result.get(groupKey).add(item);
            }
            log.info("[CodeQL][{}] stage=persist done, saved={}", projectId, vulnerabilities.size());

            if (legacyProgress) {
                ProgressManager.completeProgress(pid);
            }
            log.info("[CodeQL][{}] scan completed, runnerMode={}", projectId, runnerMode);
            return result;
        } catch (Exception e) {
            CodeQlFailureClassifier.FailureDiagnosis diagnosis = CodeQlFailureClassifier.diagnose(e);
            if (legacyProgress) {
                ProgressManager.failProgress(pid, "CodeQL执行失败: " + e.getMessage());
            }
            log.error(
                    "CodeQL scan failed. projectId={}, runnerMode={}, diagnosisCode={}, diagnosisSummary={}, matchedSignal={}, suggestion={}, error={}",
                    projectId,
                    runnerMode,
                    diagnosis.getCode().name(),
                    diagnosis.getSummary(),
                    diagnosis.getMatchedSignal(),
                    diagnosis.getSuggestion(),
                    e.getMessage(),
                    e
            );
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            throw new IOException("CodeQL scan failed: " + e.getMessage(), e);
        } finally {
            codeQlRunner.clearFallbackState();
            try {
                if (Files.exists(workDir)) {
                    Files.walk(workDir)
                            .sorted(Comparator.reverseOrder())
                            .forEach(p -> {
                                try {
                                    Files.deleteIfExists(p);
                                } catch (IOException ex) {
                                    log.warn("[CodeQL][{}] failed to delete temp file: {}", projectId, p);
                                }
                            });
                    log.info("[CodeQL][{}] workDir cleaned up: {}", projectId, workDir);
                }
            } catch (Exception ignore) {
                log.warn("[CodeQL][{}] workDir cleanup failed: {}", projectId, workDir);
            }
        }
    }

    private List<CodeQlRule> loadEnabledCodeQlRules(int projectId, Long pid, ScanProgressReporter scanReporter, String codeqlLanguage) {
        if (LanguageCodes.isGo(codeqlLanguage)) {
            log.info("[CodeQL][{}] Go 项目暂不启用自定义 CodeQL 规则，改用默认 Go suite", projectId);
            return new ArrayList<CodeQlRule>();
        }
        List<CodeQlRule> candidates = codeQlRuleRepository.findByEnabledTrueAndCodeqlQueryIsNotNull();
        List<CodeQlRule> enabledRules = new ArrayList<>();
        for (CodeQlRule rule : candidates) {
            if (rule == null || rule.getCodeqlQuery() == null) {
                continue;
            }
            String query = rule.getCodeqlQuery().trim();
            if (query.isEmpty()) {
                continue;
            }
            enabledRules.add(rule);
        }
        log.info("[CodeQL][{}] enabled codeql rules loaded: {}", projectId, enabledRules.size());
        if (enabledRules.isEmpty()) {
            log.warn("[CodeQL][{}] no enabled codeql_query rule found, will fall back to default query suite", projectId);
            reportScanProgress(pid, scanReporter, 10, "无启用自定义规则，降级使用默认query suite...");
        }
        return enabledRules;
    }

    private String resolveCodeQlLanguage(String language) {
        if (LanguageCodes.isGo(language)) {
            return "go";
        }
        return "java";
    }

    private List<String> buildEnabledQueryFiles(int projectId, List<CodeQlRule> enabledRules, Path queriesDir) throws IOException {
        List<String> queryPathsInContainer = new ArrayList<>();
        for (CodeQlRule rule : enabledRules) {
            String baseName = sanitizeFileName(rule.getRuleName());
            String fileName = "rule-" + rule.getId() + "-" + baseName + ".ql";
            Path queryFile = queriesDir.resolve(fileName);
            String queryContent = stripYamlFrontmatter(rule.getCodeqlQuery());
            Files.write(queryFile, queryContent.getBytes(StandardCharsets.UTF_8));
            queryPathsInContainer.add("/opt/results/queries/" + fileName);
            log.info("[CodeQL][{}] enabled rule query: id={}, name={}", projectId, rule.getId(), rule.getRuleName());
        }
        return queryPathsInContainer;
    }

    /**
     * 剥离 YAML frontmatter（--- ... --- 块）后返回纯 CodeQL 查询内容。
     * 若无 frontmatter 则原样返回。
     */
    private String stripYamlFrontmatter(String query) {
        if (query == null) return "";
        String trimmed = query.trim();
        if (!trimmed.startsWith("---")) {
            return trimmed;
        }
        // 找到第二个 --- 结束位置
        int second = trimmed.indexOf("---", 3);
        if (second < 0) {
            return trimmed;
        }
        int afterFrontmatter = second + 3;
        // 跳过紧跟的换行符
        if (afterFrontmatter < trimmed.length() && trimmed.charAt(afterFrontmatter) == '\n') {
            afterFrontmatter++;
        } else if (afterFrontmatter + 1 < trimmed.length()
                && trimmed.charAt(afterFrontmatter) == '\r'
                && trimmed.charAt(afterFrontmatter + 1) == '\n') {
            afterFrontmatter += 2;
        }
        return trimmed.substring(afterFrontmatter).trim();
    }

    private String sanitizeFileName(String input) {
        if (input == null || input.trim().isEmpty()) {
            return "unnamed";
        }
        return input.replaceAll("[^a-zA-Z0-9._-]", "_");
    }

    private void applyFallbackProgressIfNeeded(Long pid, int projectId, int progress, String stage,
                                               ScanProgressReporter scanReporter) {
        if (!codeQlRunner.isFallbackTriggered()) {
            return;
        }
        String from = codeQlRunner.fallbackFromMode();
        String to = codeQlRunner.fallbackToMode();
        String reason = codeQlRunner.fallbackReason();
        String effective = codeQlRunner.effectiveRunnerMode();
        String message = "runner切换完成: " + from + " -> " + to + "，阶段=" + stage + "，当前模式=" + effective;
        reportScanProgress(pid, scanReporter, progress, message);
        log.info("[CodeQL][{}] runner switch event: primaryRunner={}, fallbackRunner={}, switchTriggered=true, switchReason={}, stage={}, effectiveRunner={}",
                projectId, from, to, reason, stage, effective);
    }

    /** CodeQL 内部 0–100 映射到流水线 SAST 阶段 46–78；legacy 模式写 ProgressManager。 */
    private void reportScanProgress(Long projectId, ScanProgressReporter scanReporter,
                                    double codeQlPercent, String message) {
        if (scanReporter != null) {
            int mapped = 46 + (int) Math.round(codeQlPercent * 0.32);
            scanReporter.update(Math.min(mapped, 78), ScanStage.SAST_SCAN, message);
        } else {
            ProgressManager.updateProgressPercent(projectId, codeQlPercent, message);
        }
    }
}
