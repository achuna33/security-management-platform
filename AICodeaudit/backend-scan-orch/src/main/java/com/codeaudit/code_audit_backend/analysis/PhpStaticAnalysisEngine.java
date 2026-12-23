package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.php.PhpCallGraphPersistenceService;
import com.codeaudit.code_audit_backend.analysis.php.PhpFactImportService;
import com.codeaudit.code_audit_backend.analysis.php.PhpFactsIndex;
import com.codeaudit.code_audit_backend.analysis.php.PhpFindingBaselineService;
import com.codeaudit.code_audit_backend.analysis.php.PhpFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.php.PhpGraphCandidateService;
import com.codeaudit.code_audit_backend.analysis.worker.PhpAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.audit.php.PhpProjectDetectionResult;
import com.codeaudit.code_audit_backend.audit.php.PhpProjectDetector;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.scan.ArtifactSimpleDetectorScanService;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.util.VulnerabilityTypeCatalog;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

/**
 * PHP_SAST 引擎（M1.5+M2：Worker facts 主链路 + 正则降级兜底）。
 *
 * <p>主链路：php-analysis-worker 产出 facts（symbols/calls/findings/parseErrors）→
 * 符号导入 → 调用图落 Neo4j（只存关系索引，分层铁律 §5.1）→
 * 污点 findings 按 UnifiedFinding/五档 verdict 落库（规则关联 ruleCode ↔ sast_rules.ruleName）。
 *
 * <p>降级红线（§10.1，CI 门禁对象）：Worker 不可用时回落内置正则检测器，
 * 降级产物 hit=false、severity 封顶 medium、标注 degraded=regex、不合成调用图；
 * 规则 ID 禁止合成负数 ID（legacy 分组键为展示用位置键，与 Go 引擎同口径）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class PhpStaticAnalysisEngine implements StaticAnalysisEngine {

    private static final String ANALYZER_VERSION_WORKER = "php-analysis-worker/1";
    private static final String ANALYZER_VERSION_COMPAT = "php-detector-compat/1";

    private final ArtifactSimpleDetectorScanService artifactSimpleDetectorScanService;
    private final VulnerabilityService vulnerabilityService;
    private final AnalysisRunService analysisRunService;
    private final PhpProjectDetector phpProjectDetector;
    private final PhpAnalysisWorkerClient workerClient;
    private final PhpFactImportService factImportService;
    private final PhpCallGraphPersistenceService callGraphPersistenceService;
    private final PhpFindingPersistenceService findingPersistenceService;
    private final PhpFindingBaselineService baselineService;
    private final PhpGraphCandidateService graphCandidateService;
    private final SastRuleService sastRuleService;

    /** Worker 不可用/失败时是否回落内置正则检测器（降级红线约束下降级产物不做 HIGH/hit）。 */
    @Value("${analysis.php.fallback-to-detector:true}")
    private boolean fallbackToDetector = true;

    /** 是否把 facts 调用图写入 Neo4j（M2）；关闭时仅产出 result.callGraph。 */
    @Value("${analysis.php.persist-call-graph:true}")
    private boolean persistCallGraph = true;

    /**
     * T-01 / M-defect7 条件升档三态开关。
     * <ul>
     *   <li>未配置（默认）= auto：Phase B 触帽丢弃前沿非空、且首遍耗时不足时间预算一半时，Worker 加深 +4
     *       重跑一次——默认深度帽 8 下的深链漏检由此收掉，时间预算保护大项目不被拖垮；</li>
     *   <li>{@code true}：固定开启（T-01 行为，触帽即升档，可多跳）；</li>
     *   <li>{@code false}：显式关闭，永不升档（旧默认语义）。</li>
     * </ul>
     * 与 php-deep overlay 的 env {@code ANALYSIS_PHP_WORKER_DEPTH_ESCALATION} 对应；请求已显式设置时以请求为准。
     * 此前是布尔量、默认 false 且总是写进请求，Worker 侧收到的永远是"显式关闭"，自适应升档无从生效。
     */
    @Value("${analysis.php.worker.depth-escalation:#{null}}")
    private String depthEscalation;

    /**
     * 升档开关配置解析：true / 1 / on → 开启；false / 0 / off / 空 → 关闭；未配置或其它值 → null（auto）。
     * 认不出的值按未配置处理并告警——不把拼写错误静默当成"关闭"或"开启"。
     */
    static Boolean resolveConfiguredDepthEscalation(String configured) {
        if (configured == null) {
            return null;
        }
        String normalized = configured.trim();
        if (normalized.isEmpty()) {
            return Boolean.FALSE;
        }
        if ("true".equalsIgnoreCase(normalized) || "1".equals(normalized) || "on".equalsIgnoreCase(normalized)) {
            return Boolean.TRUE;
        }
        if ("false".equalsIgnoreCase(normalized) || "0".equals(normalized) || "off".equalsIgnoreCase(normalized)) {
            return Boolean.FALSE;
        }
        log.warn("[PHP_SAST] analysis.php.worker.depth-escalation 取值无法识别，按未配置（auto）处理: {}",
                configured);
        return null;
    }

    /**
     * M-G3 图候选白名单开关（2026-10-08 起默认关）：图候选是性能优化，但候选口径
     * （sink 名方法 ∪ sink 调用边 caller）依赖图的 sink 调用覆盖度；当前图未含
     * 门面/动态 sink 调用边（项目 64 实测 1074 边仅覆盖 3/13 漏洞方法），开着会
     * 系统性漏检（filterGraphCandidates 硬白名单）。图覆盖达标后再开启。
     */
    @Value("${analysis.php.graph-candidates-enabled:false}")
    private boolean graphCandidatesEnabled = false;

    private final Map<String, AnalysisResult> completedResults = new ConcurrentHashMap<String, AnalysisResult>();

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.PHP_SAST;
    }

    @Override
    public Set<String> engineCodes() {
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
        // PHP worker 可独立部署；能力声明必须覆盖远程 HTTP v2 形态，不能只看本地 CLI。
        boolean worker = workerClient.localAvailable() || workerClient.remoteAvailable();
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList(LanguageCodes.PHP)))
                // GO-003：Worker 是 php-parser AST 上的规则 + 污点传播，无类型推断 / SSA / 指针分析；
                // 此前 PHP 是唯一不声明 analysisLevel 的 worker 引擎（读出为 null）
                .analysisLevel("AST_HEURISTIC")
                .sourceAnalysis(true)
                .bytecodeAnalysis(false)
                .mixedArtifactAnalysis(false)
                .callGraph(worker)
                .pointsTo(false)
                .contextSensitive(false)
                .fieldSensitive(false)
                .flowSensitive(worker)
                .incremental(true)
                .frameworkModels(true)
                .evidencePath(worker)
                .cancellation(workerClient.remoteAvailable())
                .legacyNeo4jTaint(false)
                .externalProcess(worker)
                .requiresSastPermit(true)
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        validateRequest(request);
        if (workerClient.remoteAvailable()) {
            try {
                return submitViaWorker(request, false);
            } catch (Exception remoteError) {
                log.warn("[PHP_SAST] HTTP Worker 分析失败，尝试 CLI/降级 analysisRunId={} reason={}",
                        request.getAnalysisRunId(), remoteError.getMessage());
                if (workerClient.localAvailable()) {
                    try {
                        return submitViaWorker(request, true);
                    } catch (Exception cliError) {
                        log.warn("[PHP_SAST] HTTP 失败后 CLI 仍失败 analysisRunId={} reason={}",
                                request.getAnalysisRunId(), cliError.getMessage());
                        if (!fallbackToDetector) {
                            throw wrapWorkerFailure(cliError);
                        }
                        return submitCompat(request, "PHP HTTP+CLI Worker 执行失败: " + cliError.getMessage());
                    }
                }
                if (!fallbackToDetector) {
                    throw wrapWorkerFailure(remoteError);
                }
                return submitCompat(request, "PHP HTTP Worker 执行失败: " + remoteError.getMessage());
            }
        }
        if (workerClient.localAvailable()) {
            try {
                return submitViaWorker(request, false);
            } catch (Exception workerError) {
                log.warn("[PHP_SAST] Worker 分析失败，准备降级 analysisRunId={} reason={}",
                        request.getAnalysisRunId(), workerError.getMessage());
                if (!fallbackToDetector) {
                    throw wrapWorkerFailure(workerError);
                }
                return submitCompat(request, "PHP Worker 执行失败: " + workerError.getMessage());
            }
        }
        if (!fallbackToDetector) {
            throw new IllegalStateException("PHP Worker 未启用，且已关闭 PHP detector fallback");
        }
        return submitCompat(request, "PHP Worker 未启用或不可用");
    }

    // ---------------------------------------------------------------- Worker 主链路

    private AnalysisHandle submitViaWorker(AnalysisRequest request, boolean httpFailedFallbackToCli)
            throws IOException {
        long start = System.currentTimeMillis();
        analysisRunService.start(request, engineCode());
        try {
            ScanExecutionContext ctx = request.getScanExecutionContext();
            Path artifactPath = resolveArtifactPath(request, ctx);
            log.debug("[PHP_SAST] artifactKind={} path={}", artifactKind(artifactPath), artifactPath);
            PhpProjectDetectionResult detection = phpProjectDetector.detect(artifactPath);
            ScanProgressReporter reporter = ctx != null ? ctx.getProgressReporter() : null;
            if (reporter != null) {
                reporter.update(45, ScanStage.SAST_SCAN,
                        "PHP Worker facts 分析中 framework=" + detection.getFramework());
            }
            if (!detection.isPhpProject()) {
                log.warn("[PHP_SAST] 未识别到 PHP 项目，继续按目录扫描 taskId={} artifact={}",
                        ctx != null ? ctx.getTaskId() : null, artifactPath);
            }

            // M-G3：已有 PHP 图先给出结构候选，Worker 只负责值流验证。
            // 首次扫描图尚不存在时返回空集合，Worker 保持完整扫描，不牺牲召回率。
            // 2026-10-08：默认关闭（graph-candidates-enabled=false）——图 sink 覆盖不足时
            // 候选白名单造成系统性漏检（见开关注释），保召回优先。
            List<String> candidateSinkMethods = graphCandidatesEnabled
                    ? graphCandidateService
                            .collectCandidateSinkMethods(ctx != null ? ctx.getProjectId() : null)
                    : null;
            request.setCandidateSinkMethods(candidateSinkMethods);
            // M-R3：候选规模启发式（候选越少可略加深）：≤10 个候选深度 14，其余 12；
            // 无候选不设置（保持默认 8）。Worker 侧 ABSOLUTE 帽再闸（现 14）。
            if (candidateSinkMethods != null && !candidateSinkMethods.isEmpty()
                    && request.getMaxCallDepth() == null) {
                request.setMaxCallDepth(Integer.valueOf(
                        resolveRequestedMaxCallDepth(candidateSinkMethods.size())));
            }
            // T-01 / M-defect7 条件升档：部署开关三态或请求显式设置；未配置时保持 null（Worker 侧 auto）
            if (request.getDepthEscalation() == null) {
                Boolean configuredEscalation = resolveConfiguredDepthEscalation(depthEscalation);
                if (configuredEscalation != null) {
                    request.setDepthEscalation(configuredEscalation);
                }
            }

            // M-R2c：httpFailedFallbackToCli=true 时禁止再打 HTTP，强制 CLI。
            Map<String, Object> facts;
            boolean useCli = httpFailedFallbackToCli || !workerClient.remoteAvailable();
            if (useCli) {
                facts = workerClient.analyze(artifactPath,
                        detection.getFramework() != null ? detection.getFramework().name() : null,
                        request.getChangedFiles(), candidateSinkMethods,
                        request.getMaxCallDepth(), request);
            } else {
                facts = workerClient.analyzeRemote(request);
            }
            PhpFactsIndex index = factImportService.importFacts(facts);
            if (reporter != null) {
                reporter.update(60, ScanStage.SAST_SCAN,
                        "PHP facts 导入完成 symbols=" + index.getCallableSymbols().size()
                                + " resolvedCalls=" + index.resolvedEdgeCount()
                                + " findings=" + index.getFindings().size()
                                + " parseErrors=" + index.parseErrorCount());
            }

            // M-G4：增量 facts 只包含受影响闭包，执行精准文件替换；不再跳过图写入。
            boolean incrementalFacts = index.getRawFacts().get("incremental") != null;
            Map<String, Object> callGraph = callGraphPersistenceService.buildGraph(index);
            if (persistCallGraph && ctx != null && ctx.getProjectId() != null) {
                // §10 失败策略：Neo4j 写入失败 → 不生成 PHP 漏洞，任务失败
                if (incrementalFacts) {
                    callGraphPersistenceService.persistIncremental(
                            ctx.getProjectId(), request.getAnalysisRunId(), callGraph, index.getRawFacts());
                } else {
                    callGraphPersistenceService.persist(
                            ctx.getProjectId(), request.getAnalysisRunId(), callGraph, index.getRawFacts());
                }
            }

            List<UnifiedFinding> findings = mapWorkerFindings(index);
            // 规则治理：sast_rules(language=php) 启停过滤 + 严重级别覆盖（规则管理页操作真实生效）
            findings = applyRuleGating(findings);
            // M2.3 入口权限语境定级：unauthenticated 入口升一档 / privileged（超管自查）降一档
            int[] authAdjusted = applyAuthContextAdjustment(findings);
            // M4 误报基线：命中 suppress 指纹的 finding 复扫不再落库/进报告
            PhpFindingBaselineService.BaselineFilterResult baselineFiltered =
                    baselineService.filterFindings(ctx != null ? ctx.getProjectId() : null, findings);
            findings = baselineFiltered.getKept();

            AnalysisResult result = AnalysisResult.completed(
                    request.getAnalysisRunId(),
                    engineCode(),
                    request.getProfile(),
                    Collections.<Long, List<Map<String, Object>>>emptyMap(),
                    System.currentTimeMillis() - start);
            result.setFindings(findings);
            result.setAnalyzerVersion(ANALYZER_VERSION_WORKER);
            result.setModelPackVersion(request.getModelPackVersion());
            result.setCallGraph(callGraph);
            if (index.getRawFacts() != null && index.getRawFacts().containsKey("businessRelationFacts")) {
                result.setBusinessRelationFacts(new com.fasterxml.jackson.databind.ObjectMapper().convertValue(
                        com.codeaudit.code_audit_backend.audit.ai.evidence.PhpAuthorizationFacts.decode(index.getRawFacts().get("businessRelationFacts")), Map.class));
            }
            result.setCompleteness(index.parseErrorCount() > 0
                    ? AnalysisCompleteness.PARTIAL : AnalysisCompleteness.COMPLETE);
            List<AnalysisWarning> warnings = new ArrayList<AnalysisWarning>();
            if (index.parseErrorCount() > 0) {
                warnings.add(AnalysisWarning.builder()
                        .code("PHP_PARSE_ERRORS")
                        .message("PHP Worker 存在解析失败文件 count=" + index.parseErrorCount())
                        .stage("WORKER_FACTS")
                        .severity("WARNING")
                        .build());
            }
            if (baselineFiltered.getSuppressedCount() > 0) {
                warnings.add(AnalysisWarning.builder()
                        .code("PHP_BASELINE_SUPPRESSED")
                        .message("命中误报基线（suppress）过滤 count="
                                + baselineFiltered.getSuppressedCount())
                        .stage("BASELINE_FILTER")
                        .severity("INFO")
                        .build());
            }
            if (httpFailedFallbackToCli) {
                result.setDegradedReason("http_to_cli");
                warnings.add(AnalysisWarning.builder()
                        .code("PHP_HTTP_TO_CLI")
                        .message("degraded=http_to_cli：HTTP Worker 失败后改走 CLI 完成分析")
                        .stage("WORKER_ROUTE")
                        .severity("INFO")
                        .build());
            }
            if (!warnings.isEmpty()) {
                result.setWarnings(warnings);
            }
            result.setRequestedEngine(request.getEngine());
            result.setEffectiveEngine(engineCode());
            ensureLegacyProjection(result);

            com.codeaudit.code_audit_backend.analysis.php.PhpFindingPersistenceService.PersistStats persistStats =
                    findingPersistenceService.persistDetailed(request, result);
            result.getMetrics().setPersistedFindingCount(persistStats.attempts);
            // M6.3 三值对账：尝试数 / 去重后证据行数 / verdict 闸门后漏洞行数
            result.getMetrics().setEvidenceRowPersistedCount(persistStats.evidenceRows);
            result.getMetrics().setVulnerabilityRowPersistedCount(persistStats.vulnerabilityRows);
            // §15.1 任务页统计：框架/文件数/解析失败/verdict 置信分档随 resultSummary.analysis.metrics 透出
            fillWorkerMetrics(result, index, findings, baselineFiltered.getSuppressedCount(), authAdjusted);
            if (reporter != null) {
                reporter.update(78, ScanStage.SAST_SCAN,
                        "PHP SAST Worker 分析完成 findings=" + findings.size()
                                + " persisted=" + persistStats.attempts);
            }
            log.info("[PHP_SAST] Worker 主链路完成 projectId={} taskId={} framework={} symbols={} "
                            + "calls={}/{} findings={} persisted(attempts/evidenceRows/vulnRows)={}/{}/{} parseErrors={}",
                    ctx != null ? ctx.getProjectId() : null, ctx != null ? ctx.getTaskId() : null,
                    index.getFramework(), index.getCallableSymbols().size(),
                    index.resolvedEdgeCount(), index.getAllCalls() == null ? 0 : index.getAllCalls().size(),
                    findings.size(), persistStats.attempts, persistStats.evidenceRows,
                    persistStats.vulnerabilityRows, index.parseErrorCount());

            completedResults.put(request.getAnalysisRunId(), result);
            analysisRunService.complete(result);
            return AnalysisHandle.of(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED);
        } catch (Exception e) {
            analysisRunService.fail(request, engineCode(), asException(e));
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            if (e instanceof RuntimeException) {
                throw (RuntimeException) e;
            }
            throw new IOException("PHP Worker 分析失败: " + e.getMessage(), e);
        }
    }

    /** §15.1 任务页统计：metrics.failedFileCount + stageMetrics（框架/文件数/调用图规模/verdict 置信分档）。 */
    private void fillWorkerMetrics(AnalysisResult result, PhpFactsIndex index,
                                   List<UnifiedFinding> findings, int suppressedCount, int[] authAdjusted) {
        AnalysisMetrics metrics = result.getMetrics();
        if (metrics == null) {
            metrics = AnalysisMetrics.builder().build();
            result.setMetrics(metrics);
        }
        metrics.setFailedFileCount(index.parseErrorCount());
        metrics.setCandidateFindingCount(index.getFindings() == null ? 0 : index.getFindings().size());

        int proven = 0;
        int candidateVerdict = 0;
        int sanitized = 0;
        int notReachable = 0;
        int inconclusive = 0;
        if (findings != null) {
            for (UnifiedFinding finding : findings) {
                FindingVerdict verdict = finding != null ? finding.getProofStatus() : null;
                if (verdict == null) {
                    continue;
                }
                switch (verdict) {
                    case PROVEN:
                        proven++;
                        break;
                    case CANDIDATE:
                        candidateVerdict++;
                        break;
                    case SANITIZED:
                        sanitized++;
                        break;
                    case NOT_REACHABLE:
                        notReachable++;
                        break;
                    case INCONCLUSIVE:
                        inconclusive++;
                        break;
                    default:
                        break;
                }
            }
        }
        Map<String, Object> stage = new LinkedHashMap<String, Object>();
        stage.put("framework", index.getFramework());
        stage.put("phpFileCount", index.getPhpFileCount());
        stage.put("symbolCount", index.getCallableSymbols() == null ? 0 : index.getCallableSymbols().size());
        stage.put("resolvedCalls", index.resolvedEdgeCount());
        stage.put("totalCalls", index.getAllCalls() == null ? 0 : index.getAllCalls().size());
        stage.put("parseErrorCount", index.parseErrorCount());
        stage.put("suppressedCount", suppressedCount);
        // M2.3 权限语境定级调整计数（authContextBumped=升档 / authContextDemoted=降档）
        stage.put("authContextBumped", authAdjusted != null ? authAdjusted[0] : 0);
        stage.put("authContextDemoted", authAdjusted != null ? authAdjusted[1] : 0);
        stage.put("verdictProven", proven);
        stage.put("verdictCandidate", candidateVerdict);
        stage.put("verdictSanitized", sanitized);
        stage.put("verdictNotReachable", notReachable);
        stage.put("verdictInconclusive", inconclusive);
        // §15.1 置信分档：高置信=PROVEN；中低置信=CANDIDATE+INCONCLUSIVE（否定档 SANITIZED/NOT_REACHABLE 另列）
        stage.put("highConfidenceCount", proven);
        stage.put("lowConfidenceCount", candidateVerdict + inconclusive);
        metrics.setStageMetrics(stage);
    }

    /**
     * M2.3 入口权限语境定级（worker entryReach[].authContext 已随 UnifiedFinding 透出）：
     * - 任一入口链 unauthenticated（noNeedLogin 命中）→ 注入面无需登录，severity 升一档
     * - 全部入口链 privileged（superadmin 自查）→ 管理员后置条件，severity 降一档
     * - 描述附语境标注（AI 复核读 description，语境随复核上下文可见）
     *
     * @return {升档数, 降档数}
     */
    private int[] applyAuthContextAdjustment(List<UnifiedFinding> findings) {
        int bumped = 0;
        int demoted = 0;
        if (findings == null || findings.isEmpty()) {
            return new int[]{0, 0};
        }
        for (UnifiedFinding finding : findings) {
            if (finding == null) {
                continue;
            }
            FindingVerdict verdict = finding.getProofStatus();
            if (verdict != FindingVerdict.PROVEN && verdict != FindingVerdict.CANDIDATE) {
                continue; // 否定档不进台账，无需调整
            }
            String authContext = strongestAuthContext(finding);
            if (!StringUtils.hasText(authContext)) {
                continue;
            }
            String current = defaultText(finding.getSeverity(), "medium").toLowerCase(Locale.ROOT);
            String adjusted = current;
            if ("unauthenticated".equals(authContext)) {
                adjusted = bumpSeverity(current);
            } else if ("privileged".equals(authContext)) {
                adjusted = demoteSeverity(current);
            }
            if (!adjusted.equals(current)) {
                finding.setSeverity(adjusted);
                if ("unauthenticated".equals(authContext)) {
                    bumped++;
                } else {
                    demoted++;
                }
            }
            String marker = "【入口权限语境=" + authContext + "】";
            String description = defaultText(finding.getDescription(), "");
            if (!description.contains(marker)) {
                finding.setDescription(description
                        + (description.isEmpty() ? "" : " ") + marker
                        + (adjusted.equals(current) ? "" : "（严重级按语境调整 " + current + "→" + adjusted + "）"));
            }
        }
        if (bumped > 0 || demoted > 0) {
            log.info("[PHP_SAST] 入口权限语境定级生效 升档={} 降档={}", bumped, demoted);
        }
        return new int[]{bumped, demoted};
    }

    /** 最强权限语境：任一入口链 unauthenticated 即 unauthenticated；否则全部 privileged 才 privileged。 */
    private String strongestAuthContext(UnifiedFinding finding) {
        List<Map<String, Object>> chains = finding.getEntryReach();
        if (chains == null || chains.isEmpty()) {
            return null;
        }
        boolean anyPresent = false;
        boolean allPrivileged = true;
        for (Map<String, Object> chain : chains) {
            Object value = chain == null ? null : chain.get("authContext");
            if (value == null || !StringUtils.hasText(String.valueOf(value))) {
                continue;
            }
            anyPresent = true;
            if ("unauthenticated".equals(value)) {
                return "unauthenticated";
            }
            if (!"privileged".equals(value)) {
                allPrivileged = false;
            }
        }
        return anyPresent && allPrivileged ? "privileged" : null;
    }

    private static String bumpSeverity(String severity) {
        switch (severity) {
            case "low":
                return "medium";
            case "medium":
                return "high";
            case "high":
                return "critical";
            default:
                return severity; // critical 封顶
        }
    }

    private static String demoteSeverity(String severity) {
        switch (severity) {
            case "critical":
                return "high";
            case "high":
                return "medium";
            case "medium":
                return "low";
            default:
                return severity; // low 保底
        }
    }

    /**
     * 规则治理（worker 主链路）：按 sast_rules(language=php) 过滤停用规则并覆盖严重级别。
     * 规则服务不可达时原样放行（不因规则读取失败中断扫描）。
     */
    private List<UnifiedFinding> applyRuleGating(List<UnifiedFinding> findings) {
        if (findings == null || findings.isEmpty()) {
            return findings;
        }
        Map<String, SastRule> rulesByCode;
        try {
            rulesByCode = new HashMap<String, SastRule>();
            for (SastRule rule : sastRuleService.getRulesByLanguage(LanguageCodes.PHP)) {
                if (rule != null && StringUtils.hasText(rule.getRuleName())) {
                    rulesByCode.put(rule.getRuleName().toLowerCase(Locale.ROOT), rule);
                }
            }
        } catch (Exception e) {
            log.warn("[PHP_SAST] 读取 PHP 规则失败，本次跳过规则治理: {}", e.getMessage());
            return findings;
        }
        if (rulesByCode.isEmpty()) {
            return findings;
        }
        List<UnifiedFinding> kept = new ArrayList<UnifiedFinding>();
        int suppressed = 0;
        int overridden = 0;
        for (UnifiedFinding finding : findings) {
            SastRule rule = finding.getRuleCode() != null
                    ? rulesByCode.get(finding.getRuleCode().toLowerCase(Locale.ROOT)) : null;
            if (rule == null) {
                kept.add(finding); // 无对应规则的 finding（规则种子缺失）原样保留
                continue;
            }
            if (!rule.isEnabled()) {
                suppressed++;
                continue;
            }
            if (StringUtils.hasText(rule.getSeverity())
                    && !rule.getSeverity().equalsIgnoreCase(finding.getSeverity())) {
                finding.setSeverity(rule.getSeverity().trim().toUpperCase(Locale.ROOT));
                overridden++;
            }
            kept.add(finding);
        }
        if (suppressed > 0 || overridden > 0) {
            log.info("[PHP_SAST] 规则治理生效 停用过滤={} 级别覆盖={}", suppressed, overridden);
        }
        return kept;
    }

    /** facts findings（php-facts-v1.findings）→ UnifiedFinding（五档 verdict + trace 证据）。 */
    private List<UnifiedFinding> mapWorkerFindings(PhpFactsIndex index) {
        List<UnifiedFinding> result = new ArrayList<UnifiedFinding>();
        if (index.getFindings() == null) {
            return result;
        }
        for (Map<String, Object> row : index.getFindings()) {
            if (row == null || !StringUtils.hasText(text(row.get("ruleCode")))) {
                continue;
            }
            List<EvidenceStep> evidence = new ArrayList<EvidenceStep>();
            Object rawTrace = row.get("trace");
            int sequence = 0;
            if (rawTrace instanceof Iterable) {
                for (Object item : (Iterable<?>) rawTrace) {
                    if (!(item instanceof Map)) {
                        continue;
                    }
                    Map<?, ?> step = (Map<?, ?>) item;
                    evidence.add(EvidenceStep.builder()
                            .sequence(sequence++)
                            .kind(text(step.get("kind")))
                            .file(text(step.get("file")))
                            .line(integer(step.get("line")))
                            .logicalId(text(step.get("logicalId")))
                            .description(text(step.get("expr")))
                            .build());
                }
            }
            String file = defaultText(text(row.get("file")), "");
            // 以 Java SimpleAuditEngine 字典为基准归一 type，避免 WEAK_CRYPTO 等别名流入台账
            String type = VulnerabilityTypeCatalog.canonicalize(text(row.get("type")));
            String logicalId = text(row.get("logicalId"));
            UnifiedFinding finding = UnifiedFinding.builder()
                    .ruleCode(text(row.get("ruleCode")))
                    .type(type)
                    .severity(defaultText(text(row.get("severity")), "medium"))
                    .proofStatus(parseVerdict(text(row.get("verdict"))))
                    .confidenceScore(doubleValueOrNull(row.get("confidence")))
                    .scoreBreakdown(ConfidenceScoreDefaults.copyBreakdown(row.get("scoreBreakdown")))
                    .file(file)
                    .line(integer(row.get("line")))
                    .methodName(defaultText(text(row.get("methodName")),
                            logicalIdSuffix(logicalId)))
                    .title(VulnerabilityTypeCatalog.displayName(type) + "@" + file)
                    .description(text(row.get("message")))
                    .recommendation(text(row.get("fix")))
                    .sanitizers(stringList(row.get("sanitizers")))
                    .entryReach(mapList(row.get("entryReach")))
                    .entryReachTruncated(booleanValue(row.get("entryReachTruncated")))
                    .evidence(evidence)
                    .build();
            result.add(finding);
        }
        return result;
    }

    // ---------------------------------------------------------------- 正则降级兜底（红线 §10.1）

    private AnalysisHandle submitCompat(AnalysisRequest request, String fallbackReason) throws IOException {
        long start = System.currentTimeMillis();
        analysisRunService.start(request, engineCode());
        try {
            ScanExecutionContext ctx = request.getScanExecutionContext();
            Path artifactPath = resolveArtifactPath(request, ctx);
            PhpProjectDetectionResult detection = phpProjectDetector.detect(artifactPath);
            ScanProgressReporter reporter = ctx != null ? ctx.getProgressReporter() : null;
            if (reporter != null) {
                reporter.update(50, ScanStage.SAST_SCAN,
                        "PHP 项目识别完成（降级模式）：framework=" + detection.getFramework());
            }

            List<VulnerabilityDTO> findings = new ArrayList<VulnerabilityDTO>();
            int count = artifactSimpleDetectorScanService.scanAndCollect(
                    ctx, artifactPath, request.getIncrementalScanPlan(), findings);
            String artifactName = artifactPath.getFileName() != null
                    ? artifactPath.getFileName().toString() : "";
            for (VulnerabilityDTO finding : findings) {
                decorateDegradedFinding(ctx, finding, artifactName);
                vulnerabilityService.addVulnerabilityReturnId(finding, ctx != null ? ctx.getTaskId() : null);
            }

            AnalysisResult result = AnalysisResult.completed(
                    request.getAnalysisRunId(),
                    engineCode(),
                    request.getProfile(),
                    Collections.<Long, List<Map<String, Object>>>emptyMap(),
                    System.currentTimeMillis() - start);
            result.setFindings(toDegradedUnifiedFindings(findings));
            result.setAnalyzerVersion(ANALYZER_VERSION_COMPAT);
            result.setModelPackVersion(request.getModelPackVersion());
            result.setAnalysisLevel("PATTERN");
            result.setDegradedReason(fallbackReason);
            result.setRequestedEngine(request.getEngine());
            result.setEffectiveEngine(engineCode());
            List<AnalysisWarning> warnings = new ArrayList<AnalysisWarning>();
            warnings.add(AnalysisWarning.builder()
                    .code("PHP_SAST_COMPAT_FALLBACK")
                    .message("PHP_SAST 未实际执行 php-analysis-worker，已使用内置正则检测器降级兜底: "
                            + defaultText(fallbackReason, "unknown"))
                    .stage("ENGINE_FALLBACK")
                    .severity("WARNING")
                    .build());
            result.setWarnings(warnings);
            ensureLegacyProjection(result);
            result.getMetrics().setCandidateFindingCount(count);
            result.getMetrics().setPersistedFindingCount(findings.size());
            // §15.1：降级路径同样透出框架与档位标记（无污点 verdict 分档，均为 INCONCLUSIVE 兜底）
            Map<String, Object> compatStage = new LinkedHashMap<String, Object>();
            compatStage.put("framework", detection.getFramework() != null
                    ? detection.getFramework().name() : null);
            compatStage.put("degraded", "regex");
            compatStage.put("verdictInconclusive", findings.size());
            compatStage.put("lowConfidenceCount", findings.size());
            result.getMetrics().setStageMetrics(compatStage);
            if (reporter != null) {
                reporter.update(78, ScanStage.SAST_SCAN,
                        "PHP SAST 降级扫描完成（degraded=regex）candidates=" + count);
            }
            log.warn("[PHP_SAST] 降级兜底完成（degraded=regex）taskId={} framework={} candidates={} "
                            + "reason={}",
                    ctx != null ? ctx.getTaskId() : null, detection.getFramework(), count, fallbackReason);

            completedResults.put(request.getAnalysisRunId(), result);
            analysisRunService.complete(result);
            return AnalysisHandle.of(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED,
                    request.getEngine(), engineCode(), fallbackReason);
        } catch (Exception error) {
            analysisRunService.fail(request, engineCode(), asException(error));
            if (error instanceof IOException) {
                throw (IOException) error;
            }
            if (error instanceof RuntimeException) {
                throw (RuntimeException) error;
            }
            throw new IOException("PHP detector fallback 分析失败: " + error.getMessage(), error);
        }
    }

    /**
     * 降级产物装饰（红线 §10.1）：hit=false、severity 封顶 medium、
     * 描述标注 degraded=regex、不合成调用图（callGraph 留空）。
     */
    private void decorateDegradedFinding(ScanExecutionContext ctx, VulnerabilityDTO dto, String artifactName) {
        if (ctx != null) {
            dto.setProjectId(ctx.getProjectId());
        }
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
                && StringUtils.hasText(artifactName) && StringUtils.hasText(dto.getFile())) {
            String line = StringUtils.hasText(dto.getLine()) ? dto.getLine().trim() : "1";
            dto.setSourceLink("entry://" + artifactName + "!" + dto.getFile() + "#" + line);
        }
        // 红线：降级产物不作为污点命中，不报 HIGH
        dto.setHit(Boolean.FALSE);
        dto.setSeverity(capSeverity(dto.getSeverity()));
        String degradedNote = "〔degraded=regex：Worker 不可用，正则降级命中，未经污点证明〕";
        dto.setDescription(StringUtils.hasText(dto.getDescription())
                ? dto.getDescription() + degradedNote : degradedNote);
    }

    private List<UnifiedFinding> toDegradedUnifiedFindings(List<VulnerabilityDTO> findings) {
        List<UnifiedFinding> result = new ArrayList<UnifiedFinding>();
        for (VulnerabilityDTO dto : findings) {
            if (dto == null) {
                continue;
            }
            String type = VulnerabilityTypeCatalog.canonicalize(dto.getType());
            result.add(UnifiedFinding.builder()
                    .ruleCode(StringUtils.hasText(dto.getSlink()) ? dto.getSlink() : type)
                    .type(type)
                    .severity(dto.getSeverity())
                    .file(dto.getFile())
                    .line(parseLine(dto.getLine()))
                    .methodName(dto.getMethodName())
                    .title(VulnerabilityTypeCatalog.displayName(type))
                    .description(dto.getDescription())
                    .recommendation(dto.getRecommendation())
                    .proofStatus(FindingVerdict.INCONCLUSIVE)
                    .confidenceScore(0.35D)
                    .degradationReason("regex-fallback")
                    .build());
        }
        return result;
    }

    // ---------------------------------------------------------------- 生命周期

    @Override
    public AnalysisStatus query(String analysisRunId) {
        AnalysisResult result = completedResults.get(analysisRunId);
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(engineCode())
                .state(result != null ? result.getState() : AnalysisState.QUEUED)
                .progressPercent(result != null ? 100 : 0)
                .stage(result != null ? "COMPLETED" : "QUEUED")
                .degradedReason(result != null ? result.getDegradedReason() : null)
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
        if (workerClient.remoteAvailable()) {
            workerClient.cancel(analysisRunId);
        }
        completedResults.remove(analysisRunId);
    }

    // ---------------------------------------------------------------- 内部工具

    private static String artifactKind(Path artifactPath) {
        if (artifactPath == null) {
            return "unknown";
        }
        if (Files.isDirectory(artifactPath)) {
            return "dir";
        }
        Path namePath = artifactPath.getFileName();
        String name = namePath != null ? namePath.toString().toLowerCase(Locale.ROOT) : "";
        if (name.endsWith(".phar")) {
            return "phar";
        }
        if (name.endsWith(".zip")) {
            return "zip";
        }
        return "file";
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

    private void validateRequest(AnalysisRequest request) {
        if (request == null || request.getScanExecutionContext() == null) {
            throw new IllegalArgumentException("PHP_SAST 分析请求缺少扫描上下文");
        }
        if (!LanguageCodes.isPhp(request.getLanguage())) {
            throw new IllegalArgumentException("PHP_SAST 仅支持 PHP 项目，当前语言: "
                    + LanguageCodes.displayName(request.getLanguage()));
        }
    }

    /**
     * legacy 分组投影（旧快照消费方）：按 ruleCode 分组，
     * 键为位置负数（与 GoDeep 同口径，仅展示分组用，非规则关联）。
     */
    private static void ensureLegacyProjection(AnalysisResult result) {
        if (result == null) {
            return;
        }
        Map<String, List<UnifiedFinding>> grouped = new TreeMap<String, List<UnifiedFinding>>();
        if (result.getFindings() != null) {
            for (UnifiedFinding finding : result.getFindings()) {
                if (finding == null) {
                    continue;
                }
                String ruleCode = StringUtils.hasText(finding.getRuleCode())
                        ? finding.getRuleCode() : "php-sast:unknown";
                List<UnifiedFinding> group = grouped.get(ruleCode);
                if (group == null) {
                    group = new ArrayList<UnifiedFinding>();
                    grouped.put(ruleCode, group);
                }
                group.add(finding);
            }
        }
        Map<Long, List<Map<String, Object>>> legacy = new LinkedHashMap<Long, List<Map<String, Object>>>();
        long groupId = -1L;
        for (List<UnifiedFinding> group : grouped.values()) {
            List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
            for (UnifiedFinding finding : group) {
                Map<String, Object> row = new LinkedHashMap<String, Object>();
                row.put("ruleCode", finding.getRuleCode());
                row.put("type", finding.getType());
                row.put("severity", finding.getSeverity());
                row.put("file", finding.getFile());
                row.put("line", finding.getLine());
                row.put("message", finding.getDescription());
                row.put("degradationReason", finding.getDegradationReason());
                rows.add(row);
            }
            legacy.put(groupId--, rows);
        }
        result.setLegacyRuleResults(legacy);
        if (result.getMetrics() == null) {
            result.setMetrics(AnalysisMetrics.builder().build());
        }
        result.getMetrics().setRuleGroupCount(legacy.size());
    }

    private static FindingVerdict parseVerdict(String raw) {
        if (!StringUtils.hasText(raw)) {
            return FindingVerdict.CANDIDATE;
        }
        try {
            return FindingVerdict.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ignored) {
            return FindingVerdict.CANDIDATE;
        }
    }

    private static String capSeverity(String severity) {
        if (severity == null) {
            return "medium";
        }
        String lower = severity.toLowerCase(Locale.ROOT);
        return "critical".equals(lower) || "high".equals(lower) ? "medium" : lower;
    }

    private static String logicalIdSuffix(String logicalId) {
        if (!StringUtils.hasText(logicalId)) {
            return null;
        }
        int hash = logicalId.lastIndexOf('#');
        return hash >= 0 ? logicalId.substring(hash + 1) : logicalId;
    }

    private static Integer parseLine(String line) {
        if (!StringUtils.hasText(line)) {
            return null;
        }
        try {
            return Integer.valueOf(line.trim());
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static Integer integer(Object value) {
        if (value instanceof Number) {
            return Integer.valueOf(((Number) value).intValue());
        }
        if (value instanceof String) {
            return parseLine((String) value);
        }
        return null;
    }

    private static Boolean booleanValue(Object value) {
        if (value instanceof Boolean) {
            return (Boolean) value;
        }
        if (value instanceof String && StringUtils.hasText((String) value)) {
            return Boolean.valueOf("true".equalsIgnoreCase(((String) value).trim()));
        }
        return null;
    }

    private static Double doubleValue(Object value, double fallback) {
        Double parsed = doubleValueOrNull(value);
        return parsed != null ? parsed : Double.valueOf(fallback);
    }

    private static Double doubleValueOrNull(Object value) {
        if (value instanceof Number) {
            return Double.valueOf(((Number) value).doubleValue());
        }
        return null;
    }

    private static Exception asException(Throwable error) {
        return error instanceof Exception ? (Exception) error : new RuntimeException(error);
    }

    private static IOException wrapWorkerFailure(Exception error) {
        if (error instanceof IOException) {
            return (IOException) error;
        }
        return new IOException(error.getMessage(), error);
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    /** facts 列表字段 → List&lt;String&gt;（元素 toString；非列表/空返回 null）。 */
    private static List<String> stringList(Object value) {
        if (!(value instanceof Iterable) || !((Iterable<?>) value).iterator().hasNext()) {
            return null;
        }
        List<String> list = new ArrayList<String>();
        for (Object item : (Iterable<?>) value) {
            if (item != null && StringUtils.hasText(String.valueOf(item))) {
                list.add(String.valueOf(item));
            }
        }
        return list.isEmpty() ? null : list;
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }

    private static List<Map<String, Object>> mapList(Object value) {
        if (!(value instanceof Iterable)) {
            return null;
        }
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        for (Object item : (Iterable<?>) value) {
            if (item instanceof Map) {
                Map<String, Object> row = new LinkedHashMap<String, Object>();
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) item).entrySet()) {
                    row.put(String.valueOf(entry.getKey()), entry.getValue());
                }
                result.add(row);
            }
        }
        return result.isEmpty() ? null : result;
    }

    /** M-R3 候选规模启发式：候选越少可略加深（≤10 → 14，其余 → 12）；与 Worker ABSOLUTE 帽（14）对齐。 */
    static int resolveRequestedMaxCallDepth(int candidateCount) {
        if (candidateCount <= 0) {
            return 0;
        }
        return candidateCount <= 10 ? 14 : 12;
    }
}
