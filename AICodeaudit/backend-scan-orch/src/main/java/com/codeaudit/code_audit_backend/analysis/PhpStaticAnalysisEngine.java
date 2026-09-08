package com.codeaudit.code_audit_backend.analysis;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.php.PhpProjectDetectionResult;
import com.codeaudit.code_audit_backend.audit.php.PhpProjectDetector;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.scan.ArtifactSimpleDetectorScanService;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
@RequiredArgsConstructor
@Slf4j
public class PhpStaticAnalysisEngine implements StaticAnalysisEngine {

    private static final Map<String, Long> SYNTHETIC_RULE_IDS = new HashMap<String, Long>();

    static {
        SYNTHETIC_RULE_IDS.put("SQL_INJECTION", -2101L);
        SYNTHETIC_RULE_IDS.put("COMMAND_INJECTION", -2102L);
        SYNTHETIC_RULE_IDS.put("CODE_EXECUTION", -2103L);
        SYNTHETIC_RULE_IDS.put("FILE_INCLUSION", -2104L);
        SYNTHETIC_RULE_IDS.put("DESERIALIZATION", -2105L);
        SYNTHETIC_RULE_IDS.put("PATH_TRAVERSAL", -2106L);
        SYNTHETIC_RULE_IDS.put("XSS", -2107L);
    }

    private final ArtifactSimpleDetectorScanService artifactSimpleDetectorScanService;
    private final VulnerabilityService vulnerabilityService;
    private final AnalysisRunService analysisRunService;
    private final PhpProjectDetector phpProjectDetector;
    private final Map<String, AnalysisResult> completedResults = new ConcurrentHashMap<String, AnalysisResult>();

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.PHP_SAST;
    }

    @Override
    public java.util.Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(
                AnalysisEngineCodes.PHP_SAST,
                "php-sast",
                "php_sast",
                "php内置引擎",
                "php商业级引擎"
        ));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList(LanguageCodes.PHP)))
                .sourceAnalysis(true)
                .bytecodeAnalysis(false)
                .mixedArtifactAnalysis(false)
                .callGraph(false)
                .pointsTo(false)
                .contextSensitive(false)
                .fieldSensitive(false)
                .flowSensitive(true)
                .incremental(true)
                .frameworkModels(true)
                .evidencePath(true)
                .cancellation(false)
                .legacyNeo4jTaint(false)
                .externalProcess(false)
                .requiresSastPermit(true)
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        long start = System.currentTimeMillis();
        validateRequest(request);
        analysisRunService.start(request, engineCode());
        try {
            Map<Long, List<Map<String, Object>>> legacyResult = execute(request);
            AnalysisResult result = AnalysisResult.completed(
                    request.getAnalysisRunId(),
                    engineCode(),
                    request.getProfile(),
                    legacyResult,
                    System.currentTimeMillis() - start);
            completedResults.put(request.getAnalysisRunId(), result);
            analysisRunService.complete(result);
            return AnalysisHandle.of(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED);
        } catch (Exception e) {
            analysisRunService.fail(request, engineCode(), e);
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            if (e instanceof RuntimeException) {
                throw (RuntimeException) e;
            }
            throw new IOException("PHP_SAST 分析失败: " + e.getMessage(), e);
        }
    }

    @Override
    public AnalysisStatus query(String analysisRunId) {
        AnalysisResult result = completedResults.get(analysisRunId);
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(engineCode())
                .state(result != null ? result.getState() : AnalysisState.QUEUED)
                .progressPercent(result != null ? 100 : 0)
                .stage(result != null ? "COMPLETED" : "QUEUED")
                .build();
    }

    @Override
    public AnalysisResult collect(String analysisRunId) {
        AnalysisResult result = completedResults.get(analysisRunId);
        if (result == null) {
            throw new IllegalStateException("分析结果尚未完成或不存在: " + analysisRunId);
        }
        return result;
    }

    @Override
    public void cancel(String analysisRunId) {
        completedResults.remove(analysisRunId);
    }

    private Map<Long, List<Map<String, Object>>> execute(AnalysisRequest request) throws IOException {
        ScanExecutionContext ctx = request.getScanExecutionContext();
        Path artifactPath = resolveArtifactPath(request, ctx);
        PhpProjectDetectionResult detection = phpProjectDetector.detect(artifactPath);
        ScanProgressReporter reporter = ctx.getProgressReporter();
        if (reporter != null) {
            reporter.update(50, ScanStage.SAST_SCAN,
                    "PHP 项目识别完成：framework=" + detection.getFramework()
                            + " files=" + detection.getPhpFileCount());
        }
        if (!detection.isPhpProject()) {
            log.warn("[PHP_SAST] 未识别到 PHP 项目，继续按 PHP 文件候选扫描 taskId={} artifact={}",
                    ctx.getTaskId(), artifactPath);
        }

        List<VulnerabilityDTO> findings = new ArrayList<VulnerabilityDTO>();
        int count = artifactSimpleDetectorScanService.scanAndCollect(
                ctx, artifactPath, request.getIncrementalScanPlan(), findings);
        Map<Long, List<Map<String, Object>>> grouped = new LinkedHashMap<Long, List<Map<String, Object>>>();
        String artifactName = artifactPath.getFileName() != null ? artifactPath.getFileName().toString() : "";
        for (VulnerabilityDTO finding : findings) {
            decorateFinding(ctx, finding, artifactName, detection);
            vulnerabilityService.addVulnerabilityReturnId(finding, ctx.getTaskId());
            addLegacyRow(grouped, finding, detection);
        }
        if (reporter != null) {
            reporter.update(78, ScanStage.SAST_SCAN, "PHP SAST 扫描完成，发现 " + count + " 个候选漏洞");
        }
        log.info("[PHP_SAST] 扫描完成 projectId={} taskId={} framework={} phpFiles={} findings={}",
                ctx.getProjectId(), ctx.getTaskId(), detection.getFramework(),
                detection.getPhpFileCount(), findings.size());
        return grouped;
    }

    private Path resolveArtifactPath(AnalysisRequest request, ScanExecutionContext ctx) {
        String path = request != null ? request.getArtifactPath() : null;
        if (!StringUtils.hasText(path) && ctx != null) {
            path = ctx.getArtifactPath();
        }
        if (!StringUtils.hasText(path)) {
            throw new IllegalArgumentException("PHP_SAST 分析请求缺少制品路径");
        }
        Path artifactPath = Paths.get(path).normalize();
        if (!Files.exists(artifactPath)) {
            throw new IllegalArgumentException("PHP_SAST 制品路径不存在: " + artifactPath);
        }
        return artifactPath;
    }

    private void decorateFinding(ScanExecutionContext ctx,
                                 VulnerabilityDTO dto,
                                 String artifactName,
                                 PhpProjectDetectionResult detection) {
        dto.setProjectId(ctx.getProjectId());
        if (!StringUtils.hasText(dto.getStatus())) {
            dto.setStatus("open");
        }
        if (dto.getDetectedTime() == null) {
            dto.setDetectedTime(LocalDateTime.now());
        }
        if (!StringUtils.hasText(dto.getMethodName())) {
            dto.setMethodName("php-file-scope");
        }
        if (!StringUtils.hasText(dto.getSourceLink())
                && StringUtils.hasText(artifactName)
                && StringUtils.hasText(dto.getFile())) {
            String line = StringUtils.hasText(dto.getLine()) ? dto.getLine().trim() : "1";
            dto.setSourceLink("entry://" + artifactName + "!" + dto.getFile() + "#" + line);
        }
        if (!StringUtils.hasText(dto.getCallGraph())) {
            dto.setCallGraph(buildCallGraph(dto, detection));
        }
        if (dto.getHit() == null) {
            dto.setHit(Boolean.TRUE);
        }
    }

    private String buildCallGraph(VulnerabilityDTO dto, PhpProjectDetectionResult detection) {
        Map<String, Object> callGraph = new LinkedHashMap<String, Object>();
        callGraph.put("relationship", "x");
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("name", dto.getMethodName());
        Map<String, String> props = new LinkedHashMap<String, String>();
        props.put("id", buildLogicalId(dto));
        props.put("logicalId", buildLogicalId(dto));
        props.put("language", LanguageCodes.PHP);
        props.put("framework", detection.getFramework().name());
        props.put("className", dto.getFile() != null ? dto.getFile() : "");
        props.put("name", dto.getMethodName() != null ? dto.getMethodName() : "");
        props.put("line", dto.getLine() != null ? dto.getLine() : "");
        node.put("properties", props);
        callGraph.put("x", node);
        return JSONObject.toJSONString(callGraph);
    }

    private String buildLogicalId(VulnerabilityDTO dto) {
        String file = dto.getFile() != null ? dto.getFile() : "";
        String method = dto.getMethodName() != null ? dto.getMethodName() : "";
        String line = dto.getLine() != null ? dto.getLine() : "";
        return "php:" + file + "#" + method + "#" + line;
    }

    private void addLegacyRow(Map<Long, List<Map<String, Object>>> grouped,
                              VulnerabilityDTO finding,
                              PhpProjectDetectionResult detection) {
        Long ruleId = SYNTHETIC_RULE_IDS.containsKey(finding.getType())
                ? SYNTHETIC_RULE_IDS.get(finding.getType())
                : -2199L;
        List<Map<String, Object>> rows = grouped.get(ruleId);
        if (rows == null) {
            rows = new ArrayList<Map<String, Object>>();
            grouped.put(ruleId, rows);
        }
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("relationship", "x");
        row.put("type", finding.getType());
        row.put("severity", finding.getSeverity());
        row.put("framework", detection.getFramework().name());
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("name", finding.getMethodName());
        Map<String, String> props = new LinkedHashMap<String, String>();
        props.put("id", buildLogicalId(finding));
        props.put("logicalId", buildLogicalId(finding));
        props.put("className", finding.getFile() != null ? finding.getFile() : "");
        props.put("name", finding.getMethodName() != null ? finding.getMethodName() : "");
        props.put("line", finding.getLine() != null ? finding.getLine() : "");
        props.put("language", LanguageCodes.PHP);
        props.put("framework", detection.getFramework().name());
        node.put("properties", props);
        row.put("x", node);
        rows.add(row);
    }

    private void validateRequest(AnalysisRequest request) {
        if (request == null || request.getScanExecutionContext() == null) {
            throw new IllegalArgumentException("PHP_SAST 分析请求缺少扫描上下文");
        }
        if (!LanguageCodes.isPhp(request.getLanguage())) {
            throw new IllegalArgumentException("PHP_SAST 仅支持 PHP 项目，当前语言: "
                    + LanguageCodes.displayName(request.getLanguage()));
        }
    }
}
