package com.codeaudit.javaanalysisworker.analysis;

import com.codeaudit.javaanalysisworker.dto.AnalysisMetrics;
import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.codeaudit.javaanalysisworker.dto.AnalysisState;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.HashSet;
import java.util.Iterator;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

@Service
public class JavaDeepAnalyzer {

    private static final int MAX_CFG_NODES_PER_METHOD = 2000;
    private static final int MAX_CFG_EDGES_PER_METHOD = 10000;
    private static final int MAX_CFG_FLOW_ITERATIONS = 4096;

    private static final int MAX_CFG_NODES = 2000;
    private static final int MAX_CFG_EDGES = 10000;
    private static final int MAX_FLOW_ITERATIONS = 64;
    private static final int MAX_INTERPROCEDURAL_ITERATIONS = 6;
    private static final int MAX_RECURSIVE_SCC_ITERATIONS = 8;

    private final RulePackParser rulePackParser;
    private final ArtifactTextExtractor artifactTextExtractor;

    public JavaDeepAnalyzer(RulePackParser rulePackParser, ArtifactTextExtractor artifactTextExtractor) {
        this.rulePackParser = rulePackParser;
        this.artifactTextExtractor = artifactTextExtractor;
    }

    public AnalysisResult analyze(AnalysisRequest request) throws IOException {
        return analyze(request, CancellationSignal.NONE);
    }

    public AnalysisResult analyze(AnalysisRequest request, CancellationSignal cancellationSignal) throws IOException {
        long start = System.currentTimeMillis();
        ensureNotCancelled(cancellationSignal);
        RulePack rulePack = rulePackParser.parse(request != null ? request.getAnalyzerOptions() : null);
        ArtifactExtractionResult extractionResult = artifactTextExtractor.extractDetailed(request, cancellationSignal);
        List<TextArtifact> artifacts = extractionResult.getTextArtifacts();
        ensureNotCancelled(cancellationSignal);
        List<SourceHit> sourceHits = discoverSources(artifacts, cancellationSignal);

        Map<Long, List<Map<String, Object>>> legacyRuleResults = new LinkedHashMap<Long, List<Map<String, Object>>>();
        int candidateCount = 0;
        int matchedRuleCount = 0;

        if (rulePack.getRules() != null) {
            List<Long> ruleKeys = distinctRuleKeys(rulePack.getRules());
            for (int i = 0; i < rulePack.getRules().size(); i++) {
                RuleSpec rule = rulePack.getRules().get(i);
                ensureNotCancelled(cancellationSignal);
                List<Map<String, Object>> ruleHits = matchRule(
                        rule, artifacts, sourceHits, extractionResult, cancellationSignal);
                if (!ruleHits.isEmpty()) {
                    legacyRuleResults.put(ruleKeys.get(i), ruleHits);
                    candidateCount += ruleHits.size();
                    matchedRuleCount++;
                }
            }
        }

        Map<String, Object> stageMetrics = new HashMap<String, Object>();
        stageMetrics.put("artifactCount", artifacts.size());
        stageMetrics.put("sourceHitCount", sourceHits.size());
        stageMetrics.put("matchedRuleCount", matchedRuleCount);
        stageMetrics.put("enabledRuleCount", rulePack.getRules() != null ? rulePack.getRules().size() : 0);
        stageMetrics.put("classpathEntryCount", extractionResult.getClasspathEntries().size());
        stageMetrics.put("classFileCount", extractionResult.getClassFileCount());
        stageMetrics.put("jvmMethodCount", extractionResult.getJvmMethodSignatures().size());
        stageMetrics.put("jvmInvocationSiteCount", extractionResult.getJvmInvocationSites().size());
        stageMetrics.put("unresolvedClassCount", extractionResult.getUnresolvedClassNames().size());
        stageMetrics.put("archiveCount", extractionResult.getArchiveCount());
        stageMetrics.put("nestedArchiveCount", extractionResult.getNestedArchiveCount());
        stageMetrics.put("artifactScanTruncated", extractionResult.isScanTruncated());
        stageMetrics.putAll(buildFindingQualityMetrics(legacyRuleResults));
        List<Object> warnings = buildWarnings(request, rulePack, extractionResult, sourceHits);
        String effectiveEngine = request != null ? request.getEngine() : null;
        Map<String, Object> callGraph = new JavaSourceCallGraphExporter().export(extractionResult, cancellationSignal);
        Map<String, Object> businessFacts = new JavaBusinessRelationExporter().export(extractionResult, cancellationSignal);

        return AnalysisResult.builder()
                .analysisRunId(request != null ? request.getAnalysisRunId() : null)
                .state(AnalysisState.COMPLETED)
                .engine(effectiveEngine)
                .requestedEngine(request != null ? request.getEngine() : null)
                .effectiveEngine(effectiveEngine)
                .degradedReason(degradedReason(warnings))
                .analyzerVersion("java-analysis-worker-0.21.0")
                .modelPackVersion(rulePack.getVersion())
                .profile(request != null ? request.getProfile() : null)
                .findings(flattenFindings(legacyRuleResults))
                .artifacts(buildArtifacts(request, rulePack, extractionResult))
                .callGraph(callGraph)
                .businessRelationFacts(businessFacts)
                .warnings(warnings)
                .legacyRuleResults(legacyRuleResults)
                .metrics(AnalysisMetrics.builder()
                        .elapsedMs(System.currentTimeMillis() - start)
                        .ruleGroupCount(legacyRuleResults.size())
                        .candidateFindingCount(candidateCount)
                        .persistedFindingCount(candidateCount)
                        .stageMetrics(stageMetrics)
                        .build())
                .build();
    }

    private Map<String, Object> buildFindingQualityMetrics(Map<Long, List<Map<String, Object>>> legacyRuleResults) {
        Map<String, Object> metrics = new HashMap<String, Object>();
        int proven = 0;
        int candidateOnly = 0;
        int inconclusive = 0;
        int interprocedural = 0;
        int semanticMethodCount = 0;
        int interproceduralPropagationCount = 0;
        int crossFilePropagationCount = 0;
        int typedReceiverPropagationCount = 0;
        int fieldTaintPropagationCount = 0;
        int returnTaintPropagationCount = 0;
        int collectionTaintPropagationCount = 0;
        int accessorTaintPropagationCount = 0;
        int methodSummaryCount = 0;
        int summaryBasedFindingCount = 0;
        int exactCallBindingCount = 0;
        int multiTargetCallSiteCount = 0;
        int incompleteCallSiteCount = 0;
        int cfgBlockCount = 0;
        int cfgEdgeCount = 0;
        int exceptionalEdgeCount = 0;
        int ssaVersionCount = 0;
        int phiMergeCount = 0;
        int controlFlowIncompleteFindingCount = 0;
        int dominatingFilterFindingCount = 0;
        int recursiveSccCount = 0;
        int recursiveSccIterationCount = 0;
        int recursiveBudgetFindingCount = 0;
        if (legacyRuleResults != null) {
            for (List<Map<String, Object>> rows : legacyRuleResults.values()) {
                if (rows == null) {
                    continue;
                }
                for (Map<String, Object> row : rows) {
                    if (row == null) {
                        continue;
                    }
                    if ("PROVEN".equals(row.get("proofStatus"))) {
                        proven++;
                    } else if ("INCONCLUSIVE".equals(row.get("proofStatus"))) {
                        inconclusive++;
                    } else {
                        candidateOnly++;
                    }
                    Object evidence = row.get("dataFlowEvidence");
                    if (evidence instanceof List && containsInterproceduralStep((List<?>) evidence)) {
                        interprocedural++;
                    }
                    semanticMethodCount = Math.max(semanticMethodCount, number(row.get("semanticMethodCount"), 0));
                    interproceduralPropagationCount = Math.max(
                            interproceduralPropagationCount,
                            number(row.get("interproceduralPropagationCount"), 0));
                    crossFilePropagationCount = Math.max(
                            crossFilePropagationCount,
                            number(row.get("crossFilePropagationCount"), 0));
                    typedReceiverPropagationCount = Math.max(
                            typedReceiverPropagationCount,
                            number(row.get("typedReceiverPropagationCount"), 0));
                    fieldTaintPropagationCount = Math.max(
                            fieldTaintPropagationCount,
                            number(row.get("fieldTaintPropagationCount"), 0));
                    returnTaintPropagationCount = Math.max(
                            returnTaintPropagationCount,
                            number(row.get("returnTaintPropagationCount"), 0));
                    collectionTaintPropagationCount = Math.max(
                            collectionTaintPropagationCount,
                            number(row.get("collectionTaintPropagationCount"), 0));
                    accessorTaintPropagationCount = Math.max(
                            accessorTaintPropagationCount,
                            number(row.get("accessorTaintPropagationCount"), 0));
                    methodSummaryCount = Math.max(methodSummaryCount, number(row.get("methodSummaryCount"), 0));
                    exactCallBindingCount = Math.max(exactCallBindingCount, number(row.get("exactCallBindingCount"), 0));
                    multiTargetCallSiteCount = Math.max(
                            multiTargetCallSiteCount, number(row.get("multiTargetCallSiteCount"), 0));
                    incompleteCallSiteCount = Math.max(
                            incompleteCallSiteCount, number(row.get("incompleteCallSiteCount"), 0));
                    cfgBlockCount = Math.max(cfgBlockCount, number(row.get("cfgBlockCount"), 0));
                    cfgEdgeCount = Math.max(cfgEdgeCount, number(row.get("cfgEdgeCount"), 0));
                    exceptionalEdgeCount = Math.max(
                            exceptionalEdgeCount, number(row.get("exceptionalEdgeCount"), 0));
                    ssaVersionCount = Math.max(ssaVersionCount, number(row.get("ssaVersionCount"), 0));
                    phiMergeCount = Math.max(phiMergeCount, number(row.get("phiMergeCount"), 0));
                    if (Boolean.FALSE.equals(row.get("controlFlowComplete"))) {
                        controlFlowIncompleteFindingCount++;
                    }
                    if ("FILTERED_ON_ALL_REACHABLE_PATHS".equals(row.get("filterStatus"))) {
                        dominatingFilterFindingCount++;
                    }
                    if (Boolean.TRUE.equals(row.get("summaryBasedFinding"))) {
                        summaryBasedFindingCount++;
                    }
                    recursiveSccCount = Math.max(recursiveSccCount, number(row.get("recursiveSccCount"), 0));
                    recursiveSccIterationCount = Math.max(
                            recursiveSccIterationCount, number(row.get("recursiveSccIterationCount"), 0));
                    if (Boolean.TRUE.equals(row.get("recursiveSummaryBudgetExceeded"))) {
                        recursiveBudgetFindingCount++;
                    }
                }
            }
        }
        metrics.put("provenFindingCount", proven);
        metrics.put("candidateOnlyFindingCount", candidateOnly);
        metrics.put("inconclusiveFindingCount", inconclusive);
        metrics.put("interproceduralFindingCount", interprocedural);
        metrics.put("semanticMethodCount", semanticMethodCount);
        metrics.put("interproceduralPropagationCount", interproceduralPropagationCount);
        metrics.put("crossFilePropagationCount", crossFilePropagationCount);
        metrics.put("typedReceiverPropagationCount", typedReceiverPropagationCount);
        metrics.put("fieldTaintPropagationCount", fieldTaintPropagationCount);
        metrics.put("returnTaintPropagationCount", returnTaintPropagationCount);
        metrics.put("collectionTaintPropagationCount", collectionTaintPropagationCount);
        metrics.put("accessorTaintPropagationCount", accessorTaintPropagationCount);
        metrics.put("methodSummaryCount", methodSummaryCount);
        metrics.put("exactCallBindingCount", exactCallBindingCount);
        metrics.put("multiTargetCallSiteCount", multiTargetCallSiteCount);
        metrics.put("incompleteCallSiteCount", incompleteCallSiteCount);
        metrics.put("cfgBlockCount", cfgBlockCount);
        metrics.put("cfgEdgeCount", cfgEdgeCount);
        metrics.put("exceptionalEdgeCount", exceptionalEdgeCount);
        metrics.put("ssaVersionCount", ssaVersionCount);
        metrics.put("phiMergeCount", phiMergeCount);
        metrics.put("controlFlowIncompleteFindingCount", controlFlowIncompleteFindingCount);
        metrics.put("dominatingFilterFindingCount", dominatingFilterFindingCount);
        metrics.put("summaryBasedFindingCount", summaryBasedFindingCount);
        metrics.put("recursiveSccCount", recursiveSccCount);
        metrics.put("recursiveSccIterationCount", recursiveSccIterationCount);
        metrics.put("recursiveBudgetFindingCount", recursiveBudgetFindingCount);
        return metrics;
    }

    private boolean containsInterproceduralStep(List<?> evidence) {
        if (evidence == null) {
            return false;
        }
        for (Object item : evidence) {
            if (!(item instanceof Map)) {
                continue;
            }
            Object description = ((Map<?, ?>) item).get("description");
            if (description != null && String.valueOf(description).contains("interprocedural call")) {
                return true;
            }
        }
        return false;
    }

    private List<Object> flattenFindings(Map<Long, List<Map<String, Object>>> legacyRuleResults) {
        List<Object> findings = new ArrayList<Object>();
        if (legacyRuleResults == null || legacyRuleResults.isEmpty()) {
            return findings;
        }
        for (Map.Entry<Long, List<Map<String, Object>>> entry : legacyRuleResults.entrySet()) {
            if (entry.getValue() == null) {
                continue;
            }
            for (Map<String, Object> row : entry.getValue()) {
                if (row == null) {
                    continue;
                }
                Map<String, Object> finding = new LinkedHashMap<String, Object>();
                finding.put("findingKey", stableFindingKey(entry.getKey(), row));
                finding.put("ruleId", entry.getKey());
                finding.put("ruleCode", row.get("ruleCode"));
                finding.put("ruleName", row.get("ruleName"));
                finding.put("severity", row.get("severity"));
                finding.put("type", row.get("type"));
                finding.put("file", row.get("file"));
                finding.put("line", row.get("line"));
                finding.put("methodName", row.get("methodName"));
                finding.put("proofStatus", defaultText(text(row.get("proofStatus")), "CANDIDATE"));
                Object confidence = row.get("confidenceScore");
                finding.put("confidenceScore", confidence instanceof Number ? confidence : 0.45d);
                finding.put("evidence", buildEvidence(row));
                findings.add(finding);
            }
        }
        return findings;
    }

    private List<Object> buildEvidence(Map<String, Object> row) {
        List<Object> evidence = new ArrayList<Object>();
        Object sourceContext = row.get("sourceContext");
        if (sourceContext != null) {
            Map<String, Object> source = new LinkedHashMap<String, Object>();
            source.put("kind", "source_hint");
            source.put("description", sourceContext);
            evidence.add(source);
        }
        Object dataFlowEvidence = row.get("dataFlowEvidence");
        if (dataFlowEvidence instanceof List) {
            for (Object step : (List<?>) dataFlowEvidence) {
                evidence.add(step);
            }
        }
        Map<String, Object> sink = new LinkedHashMap<String, Object>();
        sink.put("kind", "sink_match");
        sink.put("file", row.get("file"));
        sink.put("line", row.get("line"));
        sink.put("methodName", row.get("methodName"));
        sink.put("description", row.get("snippet"));
        evidence.add(sink);
        return evidence;
    }

    private Map<String, Object> buildArtifacts(AnalysisRequest request,
                                               RulePack rulePack,
                                               ArtifactExtractionResult extractionResult) {
        List<TextArtifact> artifacts = extractionResult != null
                ? extractionResult.getTextArtifacts()
                : Collections.<TextArtifact>emptyList();
        Map<String, Object> refs = new LinkedHashMap<String, Object>();
        refs.put("artifactPath", request != null ? request.getArtifactPath() : null);
        refs.put("artifactSha256", request != null ? request.getArtifactSha256() : null);
        refs.put("rulePackVersion", rulePack != null ? rulePack.getVersion() : null);
        refs.put("textArtifactCount", artifacts.size());
        List<String> paths = new ArrayList<String>();
        for (TextArtifact artifact : artifacts) {
            if (artifact != null && paths.size() < 50) {
                paths.add(artifact.getPath());
            }
        }
        refs.put("sampleTextArtifacts", paths);
        if (extractionResult != null) {
            List<String> unresolved = extractionResult.getUnresolvedClassNames();
            refs.put("requestedClasspathMode", request != null ? request.getClasspathMode() : null);
            refs.put("effectiveClasspathMode", "artifact");
            refs.put("classpathResolutionStatus", classpathResolutionStatus(extractionResult));
            refs.put("classpathFingerprint", extractionResult.getClasspathFingerprint());
            refs.put("classpathEntryCount", extractionResult.getClasspathEntries().size());
            refs.put("classFileCount", extractionResult.getClassFileCount());
            refs.put("declaredClassCount", extractionResult.getDeclaredClassNames().size());
            refs.put("jvmMethodCount", extractionResult.getJvmMethodSignatures().size());
            refs.put("jvmInvocationSiteCount", extractionResult.getJvmInvocationSites().size());
            refs.put("unresolvedClassCount", unresolved.size());
            refs.put("archiveCount", extractionResult.getArchiveCount());
            refs.put("nestedArchiveCount", extractionResult.getNestedArchiveCount());
            refs.put("scannedArchiveEntryCount", extractionResult.getScannedEntryCount());
            refs.put("artifactScanTruncated", extractionResult.isScanTruncated());
            refs.put("sampleClasspathEntries", first(extractionResult.getClasspathEntries(), 50));
            refs.put("sampleDeclaredClasses", first(extractionResult.getDeclaredClassNames(), 50));
            refs.put("sampleJvmMethodSignatures", first(extractionResult.getJvmMethodSignatures(), 50));
            refs.put("sampleUnresolvedClasses", first(unresolved, 50));
        }
        return refs;
    }

    private List<Object> buildWarnings(AnalysisRequest request,
                                       RulePack rulePack,
                                       ArtifactExtractionResult extractionResult,
                                       List<SourceHit> sourceHits) {
        List<Object> warnings = new ArrayList<Object>();
        List<TextArtifact> artifacts = extractionResult != null
                ? extractionResult.getTextArtifacts()
                : Collections.<TextArtifact>emptyList();
        if (extractionResult != null) {
            warnings.addAll(extractionResult.getWarnings());
            List<String> unresolved = extractionResult.getUnresolvedClassNames();
            if (extractionResult.getClassFileCount() > 0 && !unresolved.isEmpty()) {
                Map<String, Object> incomplete = warning(
                        "ANALYSIS_CLASSPATH_INCOMPLETE",
                        "制品 classpath 存在 " + unresolved.size() + " 个未解析类型，相关调用将保持保守置信度",
                        "RESOLVE_CLASSPATH");
                incomplete.put("unresolvedClassCount", unresolved.size());
                incomplete.put("sampleUnresolvedClasses", first(unresolved, 20));
                warnings.add(incomplete);
            }
        }
        if (request != null
                && StringUtils.hasText(request.getClasspathMode())
                && !"artifact".equalsIgnoreCase(request.getClasspathMode())) {
            Map<String, Object> degraded = warning(
                    "CLASSPATH_MODE_DEGRADED",
                    "当前 Worker 仅完成 artifact classpath 解析，请求模式 "
                            + request.getClasspathMode()
                            + " 已降级为 artifact",
                    "RESOLVE_CLASSPATH");
            degraded.put("requestedClasspathMode", request.getClasspathMode());
            degraded.put("effectiveClasspathMode", "artifact");
            warnings.add(degraded);
        }
        if (rulePack == null || rulePack.getRules() == null || rulePack.getRules().isEmpty()) {
            warnings.add(warning("NO_RULES", "没有启用的 JavaDeep 规则", "RULE_LOAD"));
        }
        if (artifacts.isEmpty()) {
            warnings.add(warning("NO_TEXT_ARTIFACTS", "未从制品中提取到可扫描文本文件", "MATERIALIZE_ARTIFACT"));
        }
        if (sourceHits == null || sourceHits.isEmpty()) {
            warnings.add(warning("NO_SOURCE_HINTS", "未发现 Web/请求入口线索，当前结果仅为 sink 候选", "SOURCE_DISCOVERY"));
        }
        if (rulePack != null
                && StringUtils.hasText(rulePack.getSchemaVersion())
                && !"java-deep-rule-pack/v1".equals(rulePack.getSchemaVersion())) {
            warnings.add(warning(
                    "UNSUPPORTED_RULE_PACK_SCHEMA",
                    "未识别的 JavaDeep 规则包 schema: " + rulePack.getSchemaVersion(),
                    "RULE_LOAD"));
        }
        addRuleValidationWarnings(warnings, rulePack);
        return warnings;
    }

    private String degradedReason(List<Object> warnings) {
        if (warnings == null || warnings.isEmpty()) {
            return null;
        }
        for (Object warning : warnings) {
            if (!(warning instanceof Map)) {
                continue;
            }
            Map<?, ?> map = (Map<?, ?>) warning;
            String code = text(map.get("code"));
            if (!isDegradedWarningCode(code)) {
                continue;
            }
            String message = text(map.get("message"));
            return StringUtils.hasText(message) ? message : code;
        }
        return null;
    }

    private boolean isDegradedWarningCode(String code) {
        return "ANALYSIS_ARTIFACT_MISSING".equals(code)
                || "ANALYSIS_ARTIFACT_CORRUPTED".equals(code)
                || "ANALYSIS_ARTIFACT_TRUNCATED".equals(code)
                || "ANALYSIS_CLASS_TRUNCATED".equals(code)
                || "ANALYSIS_CLASSPATH_INCOMPLETE".equals(code)
                || "ARCHIVE_ENTRY_LIMIT_REACHED".equals(code)
                || "NESTED_ARCHIVE_LIMIT_REACHED".equals(code)
                || "NESTED_ARCHIVE_TRUNCATED".equals(code)
                || "CLASS_FILE_LIMIT_REACHED".equals(code)
                || "JVM_METHOD_LIMIT_REACHED".equals(code)
                || "CLASSPATH_MODE_DEGRADED".equals(code);
    }

    private String classpathResolutionStatus(ArtifactExtractionResult extractionResult) {
        if (extractionResult == null || extractionResult.getClassFileCount() == 0) {
            return "NOT_AVAILABLE";
        }
        if (extractionResult.isScanTruncated() || !extractionResult.getUnresolvedClassNames().isEmpty()) {
            return "INCOMPLETE";
        }
        return "COMPLETE";
    }

    private List<String> first(List<String> values, int limit) {
        if (values == null || values.isEmpty()) {
            return Collections.emptyList();
        }
        return new ArrayList<String>(values.subList(0, Math.min(Math.max(0, limit), values.size())));
    }

    private void addRuleValidationWarnings(List<Object> warnings, RulePack rulePack) {
        if (warnings == null || rulePack == null || rulePack.getRules() == null) {
            return;
        }
        for (RuleSpec rule : rulePack.getRules()) {
            if (rule == null) {
                continue;
            }
            addInvalidPatternWarnings(warnings, rule, "source", rule.getSourcePatterns());
            addInvalidPatternWarnings(warnings, rule, "sink", rule.getSinkPatterns());
            addInvalidPatternWarnings(warnings, rule, "sanitizer", rule.getSanitizerPatterns());
            if (booleanOption(rule, "descriptorMigrated")) {
                Map<String, Object> migrated = warning(
                        "LEGACY_DESCRIPTOR_MIGRATED",
                        "已将 JVM descriptor 迁移为源码 sink 规则: "
                                + textOption(rule, "legacyDescriptorPattern"),
                        "RULE_LOAD");
                migrated.put("ruleCode", rule.getRuleCode());
                warnings.add(migrated);
            }
        }
    }

    private void addInvalidPatternWarnings(List<Object> warnings,
                                           RuleSpec rule,
                                           String patternType,
                                           List<String> patterns) {
        if (patterns == null) {
            return;
        }
        for (String pattern : patterns) {
            if (!StringUtils.hasText(pattern) || looksLikePlainLiteral(pattern.trim())) {
                continue;
            }
            try {
                Pattern.compile(pattern.trim(), Pattern.CASE_INSENSITIVE);
            } catch (PatternSyntaxException e) {
                Map<String, Object> invalid = warning(
                        "INVALID_RULE_PATTERN",
                        "JavaDeep " + patternType + " 正则无效: " + pattern + " (" + e.getDescription() + ")",
                        "RULE_LOAD");
                invalid.put("ruleCode", rule.getRuleCode());
                invalid.put("patternType", patternType);
                warnings.add(invalid);
            }
        }
    }

    private Map<String, Object> warning(String code, String message, String stage) {
        Map<String, Object> warning = new LinkedHashMap<String, Object>();
        warning.put("code", code);
        warning.put("message", message);
        warning.put("stage", stage);
        return warning;
    }

    private List<Map<String, Object>> matchRule(RuleSpec rule,
                                                List<TextArtifact> artifacts,
                                                List<SourceHit> sourceHits,
                                                ArtifactExtractionResult extractionResult,
                                                CancellationSignal cancellationSignal) {
        List<Map<String, Object>> hits = new ArrayList<Map<String, Object>>();
        if (rule == null || artifacts == null || artifacts.isEmpty()) {
            return hits;
        }
        List<PatternMatcher> matchers = compilePatterns(rule.getSinkPatterns());
        if (matchers.isEmpty()) {
            return hits;
        }
        List<PatternMatcher> sourceMatchers = compilePatterns(mergePatterns(defaultSourcePatterns(), rule.getSourcePatterns()));
        List<PatternMatcher> sanitizerMatchers = compilePatterns(mergePatterns(defaultSanitizerPatterns(), rule.getSanitizerPatterns()));
        SemanticIndex semanticIndex = buildSemanticIndex(
                artifacts, sourceMatchers, sanitizerMatchers, extractionResult, cancellationSignal);
        List<MethodSummary> summaries = buildMethodSummaries(semanticIndex, rule, matchers, sanitizerMatchers);
        semanticIndex.methodSummaryCount = summaries.size();
        int maxHits = resolveMaxHits(rule);
        for (TextArtifact artifact : artifacts) {
            ensureNotCancelled(cancellationSignal);
            if (artifact == null || artifact.getLines() == null) {
                continue;
            }
            String file = artifact.getPath();
            List<String> codeLines = stripJavaNoise(artifact.getLines());
            for (int i = 0; i < codeLines.size(); i++) {
                ensureNotCancelled(cancellationSignal);
                CodeStatement statement = assembleCodeStatement(codeLines, artifact.getLines(), i);
                String codeLine = statement.code;
                if (!containsAny(codeLine, matchers)) {
                    continue;
                }
                SinkCompatibility compatibility = assessSinkCompatibility(
                        semanticIndex, rule, file, i + 1, codeLine);
                if (!compatibility.compatible) {
                    continue;
                }
                String line = statement.raw;
                Map<String, Object> row = new LinkedHashMap<String, Object>();
                row.put("ruleCode", rule.getRuleCode());
                row.put("ruleName", rule.getName());
                row.put("severity", defaultText(rule.getSeverity(), "MEDIUM"));
                row.put("type", defaultText(rule.getType(), "java_deep"));
                row.put("file", file);
                row.put("line", i + 1);
                row.put("methodName", inferMethodName(artifact.getLines(), i));
                row.put("message", buildMessage(rule, codeLine));
                row.put("snippet", trimSnippet(line));
                row.put("matchKind", "sink");
                SinkAssessment assessment = assessSink(
                        semanticIndex, file, i + 1, statement.endLine, codeLine, line,
                        matchers, sanitizerMatchers, rule);
                if (!compatibility.ownerValidated) {
                    assessment.proven = false;
                }
                annotateSinkBinding(assessment, rule, compatibility);
                row.put("sourceContext", assessment.sourceContext != null
                        ? assessment.sourceContext
                        : nearestSource(sourceHits, file, i + 1));
                String proofStatus = assessment.proven
                        ? (assessment.targetSetComplete && assessment.controlFlowComplete
                        ? "PROVEN" : "INCONCLUSIVE") : "CANDIDATE";
                row.put("proofStatus", proofStatus);
                row.put("confidenceScore", tracedOrStatic(proofStatus, assessment.evidence));
                row.put("taintedVariables", assessment.taintedVariables);
                row.put("dataFlowEvidence", assessment.evidence);
                row.put("semanticMethodCount", semanticIndex.methods.size());
                row.put("interproceduralPropagationCount", semanticIndex.interproceduralPropagationCount);
                row.put("crossFilePropagationCount", semanticIndex.crossFilePropagationCount);
                row.put("typedReceiverPropagationCount", semanticIndex.typedReceiverPropagationCount);
                row.put("fieldTaintPropagationCount", semanticIndex.fieldTaintPropagationCount);
                row.put("returnTaintPropagationCount", semanticIndex.returnTaintPropagationCount);
                row.put("collectionTaintPropagationCount", semanticIndex.collectionTaintPropagationCount);
                row.put("accessorTaintPropagationCount", semanticIndex.accessorTaintPropagationCount);
                row.put("methodSummaryCount", semanticIndex.methodSummaryCount);
                row.put("recursiveSccCount", semanticIndex.recursiveSccCount);
                row.put("recursiveSccIterationCount", semanticIndex.recursiveSccIterationCount);
                row.put("recursiveSummaryBudgetExceeded", semanticIndex.recursiveSummaryBudgetExceeded);
                row.put("exactCallBindingCount", semanticIndex.exactCallBindingCount);
                row.put("multiTargetCallSiteCount", semanticIndex.multiTargetCallSiteCount);
                row.put("incompleteCallSiteCount", semanticIndex.incompleteCallSiteCount);
                row.put("summaryBasedFinding", false);
                row.put("descriptorMigrated", booleanOption(rule, "descriptorMigrated"));
                row.put("sinkOwnerValidation", compatibility.status);
                row.put("sinkDescriptorValidation", compatibility.descriptorStatus);
                row.put("sinkCriticalSlots", describeSinkCriticalSlots(rule));
                row.put("sinkSlotModelComplete", hasExplicitSinkSlotModel(rule));
                row.put("securityContext", textOption(rule, "securityContext"));
                row.put("targetSetComplete", assessment.targetSetComplete);
                row.put("resolvedTargets", assessment.resolvedTargets);
                appendControlFlowMetadata(row, assessment);
                if (!assessment.targetSetComplete) {
                    row.put("degradationReason", "CALL_TARGET_SET_INCOMPLETE");
                    row.put("targetResolutionReasons", assessment.targetResolutionReasons);
                } else if (!assessment.controlFlowComplete) {
                    row.put("degradationReason", assessment.controlFlowDegradationReasons.get(0));
                }
                row.put("relationship", buildRelationship(rule, assessment));
                row.putAll(buildLegacyNodes(file, i + 1, inferMethodName(artifact.getLines(), i), assessment));
                hits.add(row);
                i = statement.endLine - 1;
                if (hits.size() >= maxHits) {
                    return hits;
                }
            }
        }
        addSummaryBasedHits(rule, semanticIndex, summaries, hits, maxHits, cancellationSignal);
        return hits;
    }

    private List<MethodSummary> buildMethodSummaries(SemanticIndex index,
                                                     RuleSpec rule,
                                                     List<PatternMatcher> sinkMatchers,
                                                     List<PatternMatcher> sanitizerMatchers) {
        List<MethodSummary> summaries = new ArrayList<MethodSummary>();
        if (index == null || index.methods == null) {
            return summaries;
        }
        for (MethodFrame method : index.methods) {
            if (method.parameterNames.isEmpty()) {
                continue;
            }
            for (int i = 0; i < method.parameterNames.size(); i++) {
                String parameter = method.parameterNames.get(i);
                MethodFrame shadow = method.copyWithoutTaint();
                TaintEvidence summarySeed = TaintEvidence.source(
                        parameter,
                        method.file,
                        method.startLine,
                        "method summary parameter " + parameter);
                shadow.entryTaints.put(parameter, summarySeed);
                shadow.tainted.put(parameter, summarySeed);
                SemanticIndex shadowIndex = new SemanticIndex();
                shadowIndex.classInterfaces.putAll(index.classInterfaces);
                shadowIndex.classSuperTypes.putAll(index.classSuperTypes);
                shadowIndex.knownClasspathTypes.addAll(index.knownClasspathTypes);
                shadowIndex.addMethod(shadow);
                analyzeMethodControlFlow(
                        shadowIndex, shadow, Collections.<PatternMatcher>emptyList(), sanitizerMatchers);
                for (Map.Entry<Integer, String> line : shadow.lines.entrySet()) {
                    String codeLine = stripJavaNoise(line.getValue());
                    if (!containsAny(codeLine, sinkMatchers)) {
                        continue;
                    }
                    SinkCompatibility compatibility = assessSinkCompatibility(
                            index, rule, method.file, line.getKey(), codeLine);
                    if (!compatibility.compatible || !compatibility.ownerValidated) {
                        continue;
                    }
                    SinkAssessment assessment = assessSink(
                            shadowIndex, shadow.file, line.getKey(), line.getKey(), codeLine, line.getValue(),
                            sinkMatchers, sanitizerMatchers, rule);
                    annotateSinkBinding(assessment, rule, compatibility);
                    if (assessment.proven && assessment.targetSetComplete && assessment.controlFlowComplete) {
                        summaries.add(new MethodSummary(method, i, line.getKey(), codeLine, assessment, rule));
                    }
                }
            }
        }
        return summaries;
    }

    private void addSummaryBasedHits(RuleSpec rule,
                                     SemanticIndex index,
                                     List<MethodSummary> summaries,
                                     List<Map<String, Object>> hits,
                                     int maxHits,
                                     CancellationSignal cancellationSignal) {
        if (summaries == null || summaries.isEmpty() || index == null) {
            return;
        }
        for (MethodFrame caller : index.methods) {
            ensureNotCancelled(cancellationSignal);
            for (Map.Entry<Integer, String> line : caller.lines.entrySet()) {
                if (hits.size() >= maxHits) {
                    return;
                }
                String codeLine = stripJavaNoise(line.getValue());
                if (looksLikeMethodDeclaration(codeLine.trim())) {
                    continue;
                }
                for (MethodSummary summary : summaries) {
                    if (summary.method == caller) {
                        continue;
                    }
                    if (!codeLine.contains("." + summary.method.methodName + "(")
                            && !caller.file.equals(summary.method.file)) {
                        continue;
                    }
                    if (!caller.file.equals(summary.method.file)
                            && !isReceiverCompatible(index, caller, summary.method, codeLine)) {
                        continue;
                    }
                    CallSiteBinding binding = resolveCallSite(index, caller, line.getKey(), codeLine,
                            summary.method.methodName);
                    List<String> args = binding.arguments;
                    if (!binding.targets.contains(summary.method) || !binding.targetSetComplete
                            || args.size() <= summary.parameterIndex) {
                        continue;
                    }
                    TaintEvidence upstream = firstTaintedEvidence(index, caller, args.get(summary.parameterIndex), line.getKey());
                    if (upstream == null) {
                        continue;
                    }
                    Map<String, Object> summaryHit = buildSummaryHit(
                            rule, caller, line.getKey(), line.getValue(), summary, upstream, index, binding);
                    int existingIndex = findEquivalentHitIndex(hits, summaryHit);
                    if (existingIndex >= 0) {
                        Map<String, Object> existing = hits.get(existingIndex);
                        if (existing != null && !"PROVEN".equals(existing.get("proofStatus"))) {
                            hits.set(existingIndex, summaryHit);
                        }
                    } else {
                        hits.add(summaryHit);
                    }
                    if (hits.size() >= maxHits) {
                        return;
                    }
                }
            }
        }
    }

    private Map<String, Object> buildSummaryHit(RuleSpec rule,
                                                MethodFrame caller,
                                                int callLine,
                                                String callSnippet,
                                                MethodSummary summary,
                                                TaintEvidence upstream,
                                                SemanticIndex index,
                                                CallSiteBinding binding) {
        List<Map<String, Object>> evidence = new ArrayList<Map<String, Object>>();
        evidence.addAll(upstream.toEvidenceSteps());
        Map<String, Object> call = new LinkedHashMap<String, Object>();
        call.put("kind", "summary_call");
        call.put("file", caller.file);
        call.put("line", callLine);
        call.put("methodName", caller.methodName);
        call.put("description", trimSnippet(callSnippet));
        call.put("owner", binding != null ? binding.owner : null);
        call.put("methodName", binding != null ? binding.methodName : summary.method.methodName);
        call.put("descriptor", binding != null ? binding.descriptor : methodDescriptor(index, summary.method));
        call.put("resolvedTargets", binding != null ? binding.resolvedTargetIds : Collections.emptyList());
        call.put("targetSetComplete", binding != null && binding.targetSetComplete);
        call.put("targetResolutionReason", binding != null ? binding.reason : "MISSING_BINDING");
        evidence.add(call);
        for (Map<String, Object> step : summary.assessment.evidence) {
            evidence.add(step);
        }

        SinkAssessment assessment = new SinkAssessment();
        assessment.proven = true;
        assessment.sourceContext = upstream.sourceFile + ":" + upstream.sourceLine + " " + upstream.sourceSnippet;
        assessment.taintedVariables.add(summary.method.parameterNames.get(summary.parameterIndex));
        assessment.evidence.addAll(evidence);

        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("ruleCode", rule.getRuleCode());
        row.put("ruleName", rule.getName());
        row.put("severity", defaultText(rule.getSeverity(), "MEDIUM"));
        row.put("type", defaultText(rule.getType(), "java_deep"));
        row.put("file", summary.method.file);
        row.put("line", summary.sinkLine);
        row.put("methodName", summary.method.methodName);
        row.put("message", buildMessage(rule, summary.sinkSnippet));
        row.put("snippet", trimSnippet(summary.sinkSnippet));
        row.put("matchKind", "method_summary_sink");
        row.put("sourceContext", assessment.sourceContext);
        row.put("proofStatus", "PROVEN");
        row.put("confidenceScore", tracedOrStatic("PROVEN", assessment.evidence));
        row.put("taintedVariables", assessment.taintedVariables);
        row.put("dataFlowEvidence", assessment.evidence);
        row.put("semanticMethodCount", index.methods.size());
        row.put("interproceduralPropagationCount", index.interproceduralPropagationCount);
        row.put("crossFilePropagationCount", index.crossFilePropagationCount);
        row.put("typedReceiverPropagationCount", index.typedReceiverPropagationCount);
        row.put("fieldTaintPropagationCount", index.fieldTaintPropagationCount);
        row.put("returnTaintPropagationCount", index.returnTaintPropagationCount);
        row.put("collectionTaintPropagationCount", index.collectionTaintPropagationCount);
        row.put("accessorTaintPropagationCount", index.accessorTaintPropagationCount);
        row.put("methodSummaryCount", index.methodSummaryCount);
        row.put("exactCallBindingCount", index.exactCallBindingCount);
        row.put("multiTargetCallSiteCount", index.multiTargetCallSiteCount);
        row.put("incompleteCallSiteCount", index.incompleteCallSiteCount);
        row.put("summaryBasedFinding", true);
        row.put("descriptorMigrated", booleanOption(rule, "descriptorMigrated"));
        row.put("sinkOwnerValidation", booleanOption(rule, "descriptorMigrated") ? "VALIDATED" : "NOT_REQUIRED");
        row.put("sinkDescriptorValidation", StringUtils.hasText(textOption(rule, "expectedSinkDescriptor"))
                ? "VALIDATED_AT_SUMMARY_BUILD" : "NOT_REQUIRED");
        row.put("targetSetComplete", binding == null || binding.targetSetComplete);
        row.put("resolvedTargets", binding != null ? binding.resolvedTargetIds : Collections.emptyList());
        appendControlFlowMetadata(row, summary.assessment);
        row.put("sinkCriticalSlots", describeSinkCriticalSlots(rule));
        row.put("sinkSlotModelComplete", hasExplicitSinkSlotModel(rule));
        row.put("securityContext", textOption(rule, "securityContext"));
        row.put("relationship", buildRelationship(rule, assessment));
        row.putAll(buildLegacyNodes(summary.method.file, summary.sinkLine, summary.method.methodName, assessment));
        return row;
    }

    private int findEquivalentHitIndex(List<Map<String, Object>> hits, Map<String, Object> candidate) {
        if (hits == null || candidate == null) {
            return -1;
        }
        for (int i = 0; i < hits.size(); i++) {
            Map<String, Object> hit = hits.get(i);
            if (hit == null) {
                continue;
            }
            if (String.valueOf(hit.get("file")).equals(String.valueOf(candidate.get("file")))
                    && String.valueOf(hit.get("line")).equals(String.valueOf(candidate.get("line")))
                    && String.valueOf(hit.get("ruleCode")).equals(String.valueOf(candidate.get("ruleCode")))) {
                return i;
            }
        }
        return -1;
    }

    private SemanticIndex buildSemanticIndex(List<TextArtifact> artifacts,
                                             List<PatternMatcher> sourceMatchers,
                                             List<PatternMatcher> sanitizerMatchers,
                                             ArtifactExtractionResult extractionResult,
                                             CancellationSignal cancellationSignal) {
        SemanticIndex index = new SemanticIndex();
        addClasspathTypes(index, extractionResult);
        if (artifacts == null) {
            return index;
        }
        for (TextArtifact artifact : artifacts) {
            ensureNotCancelled(cancellationSignal);
            if (artifact == null || artifact.getLines() == null) {
                continue;
            }
            List<String> codeLines = stripJavaComments(artifact.getLines());
            MethodFrame current = null;
            String pendingMapping = null;
            String currentClass = "";
            String packageName = inferPackageName(codeLines);
            // J04-1：文件级 Solon 探测——@Mapping 与 MapStruct 同名，仅在 Solon 文件内按入口注解处理
            boolean solonArtifact = joinContains(artifact.getLines(), "org.noear.solon");
            Set<String> currentInterfaces = new HashSet<String>();
            Map<String, String> currentFields = new LinkedHashMap<String, String>();
            Map<String, String> currentFieldConcreteTypes = new LinkedHashMap<String, String>();
            java.util.ArrayDeque<TypeScope> typeScopes = new java.util.ArrayDeque<TypeScope>();
            int globalBraceDepth = 0;
            for (int i = 0; i < artifact.getLines().size(); i++) {
                ensureNotCancelled(cancellationSignal);
                String raw = artifact.getLines().get(i);
                String line = codeLines.get(i);
                String trimmed = line.trim();
                int lineNo = i + 1;
                while (!typeScopes.isEmpty() && globalBraceDepth < typeScopes.peek().bodyDepth) {
                    typeScopes.pop();
                }
                if (!typeScopes.isEmpty()) {
                    TypeScope active = typeScopes.peek();
                    currentClass = active.className;
                    currentInterfaces = active.implementedTypes;
                    currentFields = active.fieldTypes;
                    currentFieldConcreteTypes = active.fieldConcreteTypes;
                }
                if (trimmed.contains(" class ") || trimmed.startsWith("class ")
                        || trimmed.contains(" interface ") || trimmed.startsWith("interface ")) {
                    String declaredClass = inferDeclaredName(trimmed, "class");
                    if (!StringUtils.hasText(declaredClass)) {
                        declaredClass = inferDeclaredName(trimmed, "interface");
                    }
                    currentClass = declaredClass;
                    currentInterfaces = inferImplementedTypes(trimmed);
                    Set<String> currentSuperTypes = inferExtendedTypes(trimmed);
                    currentFields = new LinkedHashMap<String, String>();
                    currentFieldConcreteTypes = new LinkedHashMap<String, String>();
                    if (StringUtils.hasText(currentClass)) {
                        index.classInterfaces.put(currentClass, currentInterfaces);
                        index.classSuperTypes.put(currentClass, currentSuperTypes);
                        String owner = typeScopes.isEmpty()
                                ? qualifiedOwner(packageName, currentClass)
                                : typeScopes.peek().ownerName + "$" + currentClass;
                        typeScopes.push(new TypeScope(
                                currentClass, owner, currentInterfaces, currentFields,
                                currentFieldConcreteTypes, globalBraceDepth + 1));
                    }
                }
                if (isMappingAnnotation(trimmed) || isWebEntryAnnotation(trimmed, solonArtifact)) {
                    pendingMapping = trimSnippet(trimmed);
                }
                if (looksLikeMethodDeclaration(trimmed)) {
                    String frameMethodName = inferMethodName(artifact.getLines(), i);
                    current = new MethodFrame(
                            artifact.getPath(),
                            currentClass,
                            !typeScopes.isEmpty()
                                    ? typeScopes.peek().ownerName : qualifiedOwner(packageName, currentClass),
                            currentInterfaces,
                            currentFields,
                            currentFieldConcreteTypes,
                            frameMethodName,
                            inferMethodReturnType(trimmed, frameMethodName, currentClass),
                            lineNo);
                    current.requestEntry = pendingMapping != null || isWebEntryAnnotation(trimmed, solonArtifact)
                            || isStrutsActionEntryMethod(currentClass, index, frameMethodName);
                    current.annotation = pendingMapping;
                    seedTaintedParameters(current, trimmed, sourceMatchers);
                    pendingMapping = null;
                    index.addMethod(current);
                } else if (current == null && StringUtils.hasText(currentClass)) {
                    VariableDeclaration field = parseVariableDeclaration(trimmed);
                    if (field != null) {
                        currentFields.put(field.name, field.type);
                        String concreteType = inferNewExpressionType(trimmed);
                        if (StringUtils.hasText(concreteType)) {
                            currentFieldConcreteTypes.put(field.name, concreteType);
                        }
                    }
                }
                if (current != null) {
                    current.endLine = lineNo;
                    current.lines.put(lineNo, line);
                    analyzeLine(index, current, lineNo, line, sourceMatchers, sanitizerMatchers);
                    current.braceDepth += count(line, '{') - count(line, '}');
                    if (current.braceDepth <= 0
                            && (lineNo > current.startLine || line.indexOf('}') >= 0)) {
                        current = null;
                    }
                }
                globalBraceDepth += count(line, '{') - count(line, '}');
            }
        }
        if (extractionResult != null) {
            index.jvmInvocationSites.addAll(extractionResult.getJvmInvocationSites());
            index.hasBytecodeIndex = extractionResult.getClassFileCount() > 0;
            index.classpathResolutionComplete = !extractionResult.isScanTruncated()
                    && extractionResult.getUnresolvedClassNames().isEmpty();
        }
        for (MethodFrame method : index.methods) {
            method.controlFlow = buildMethodControlFlow(method);
        }
        detectRecursiveComponents(index, sanitizerMatchers);
        index.interproceduralPropagationCount = propagateInterprocedural(
                index, sourceMatchers, sanitizerMatchers, cancellationSignal);
        return index;
    }

    private void addClasspathTypes(SemanticIndex index, ArtifactExtractionResult extractionResult) {
        if (index == null || extractionResult == null) {
            return;
        }
        for (String className : extractionResult.getDeclaredClassNames()) {
            if (StringUtils.hasText(className)) {
                index.knownClasspathTypes.add(className);
                index.knownClasspathTypes.add(simpleTypeName(className));
            }
        }
        for (Map.Entry<String, Set<String>> entry : extractionResult.getClassParents().entrySet()) {
            String child = simpleTypeName(entry.getKey());
            Set<String> parents = index.classSuperTypes.get(child);
            if (parents == null) {
                parents = new HashSet<String>();
                index.classSuperTypes.put(child, parents);
            }
            for (String parent : entry.getValue()) {
                parents.add(simpleTypeName(parent));
            }
        }
    }

    private void analyzeLine(SemanticIndex index,
                             MethodFrame method,
                             int lineNo,
                             String line,
                             List<PatternMatcher> sourceMatchers,
                             List<PatternMatcher> sanitizerMatchers) {
        String arrayWriteReceiver = extractAssignedArrayReceiver(line);
        String lhs = StringUtils.hasText(arrayWriteReceiver) ? null : extractAssignedVariable(line);
        String lhsField = extractAssignedFieldName(method, line, lineNo);
        String assignedValue = extractAssignedValue(line);
        VariableDeclaration declaration = parseVariableDeclaration(line);
        if (declaration != null) {
            method.variableTypes.put(declaration.name, declaration.type);
            method.variableDeclarationLines.put(declaration.name, lineNo);
            if (isArrayDeclaration(line, declaration.name)) {
                method.arrayVariables.add(declaration.name);
            }
            String concreteType = inferNewExpressionType(line);
            if (StringUtils.hasText(concreteType)) {
                method.variableConcreteTypes.put(declaration.name, concreteType);
            }
        }
        String concreteAssignedType = inferNewExpressionType(line);
        if (StringUtils.hasText(lhs) && StringUtils.hasText(concreteAssignedType)) {
            if (StringUtils.hasText(lhsField)) {
                method.fieldConcreteTypes.put(lhsField, concreteAssignedType);
            } else {
                method.variableConcreteTypes.put(lhs, concreteAssignedType);
                if (isListType(concreteAssignedType)) {
                    bindListAllocation(method, lhs, lineNo);
                } else if (isMapType(concreteAssignedType)) {
                    bindMapAllocation(method, lhs, lineNo);
                } else if (isOptionalType(concreteAssignedType)) {
                    bindOptionalAllocation(method, lhs, lineNo);
                } else if (!isArrayDeclaration(line, lhs)) {
                    bindObjectAllocation(method, lhs, concreteAssignedType, lineNo);
                }
            }
        }
        boolean optionalAssignment = false;
        if (StringUtils.hasText(lhs) && !StringUtils.hasText(lhsField)) {
            boolean listViewAssignment = bindListViewAssignment(
                    index, method, lhs, assignedValue, lineNo, line);
            boolean iteratorAssignment = bindIteratorAssignment(method, lhs, assignedValue);
            boolean listToArrayAssignment = bindArrayFromList(
                    index, method, lhs, assignedValue, lineNo, line);
            if (!listViewAssignment) {
                updateListPointsToAssignment(index, method, lhs, assignedValue, lineNo, line);
            }
            if (!listToArrayAssignment) {
                updateArrayPointsToAssignment(index, method, lhs, assignedValue, lineNo, line);
            }
            updateMapPointsToAssignment(method, lhs, assignedValue, lineNo);
            optionalAssignment = updateOptionalPointsToAssignment(
                    index, method, lhs, assignedValue, lineNo, line);
            if (!iteratorAssignment) {
                method.iteratorStates.remove(lhs);
            }
            updateObjectPointsToAssignment(method, lhs, assignedValue);
        }
        String valueExpression = StringUtils.hasText(assignedValue) ? assignedValue : line;
        if (StringUtils.hasText(lhs) && isCompoundAssignment(line)) {
            valueExpression = lhs + " " + valueExpression;
        }
        SourceDescriptor sourceDescriptor = classifySourceExpression(valueExpression, sourceMatchers);
        boolean sourceLine = sourceDescriptor != null;
        boolean sanitized = containsAny(valueExpression, sanitizerMatchers);
        boolean arrayValueAssignment = StringUtils.hasText(arrayWriteReceiver)
                || (StringUtils.hasText(lhs) && method.arrayVariables.contains(lhs)
                && isArrayDeclaration(line, lhs));
        if (sourceLine && StringUtils.hasText(lhs) && !sanitized && !arrayValueAssignment) {
            TaintEvidence evidence = TaintEvidence.source(
                    lhs, method.file, lineNo, trimSnippet(line), sourceDescriptor);
            if (StringUtils.hasText(lhsField)) {
                setFieldTaint(index, method, lhsField, evidence.propagate(
                        "this." + lhsField, method.file, lineNo, trimSnippet(line)));
            } else {
                method.tainted.put(lhs, evidence);
            }
            index.sourceHits.add(new SourceHit(method.file, lineNo, trimSnippet(line)));
        } else if (StringUtils.hasText(lhs) && !arrayValueAssignment) {
            boolean invocationExpression = looksLikeMethodInvocation(valueExpression);
            boolean modeledCollectionRead = invocationExpression
                    && isModeledCollectionRead(index, method, valueExpression, lineNo);
            boolean modeledOptionalRead = invocationExpression
                    && isModeledOptionalRead(method, valueExpression);
            boolean modeledIteratorRead = invocationExpression
                    && isModeledIteratorRead(method, valueExpression);
            boolean knownMethodInvocation = invocationExpression && !modeledCollectionRead
                    && !modeledOptionalRead
                    && !modeledIteratorRead
                    && isKnownMethodInvocation(index, method, valueExpression, lineNo);
            boolean referenceAssignment = !StringUtils.hasText(lhsField)
                    && (method.listPointsTo.containsKey(lhs) || method.arrayPointsTo.containsKey(lhs)
                    || method.optionalPointsTo.containsKey(lhs));
            TaintEvidence upstream = sanitized || optionalAssignment || referenceAssignment
                    || (invocationExpression && !modeledCollectionRead && !modeledOptionalRead && !modeledIteratorRead
                    && knownMethodInvocation)
                    ? null
                    : modeledOptionalRead
                    ? resolveOptionalAccessTaint(method,
                    extractReceiverForInvocation(valueExpression, extractInvocationMethodName(valueExpression)),
                    valueExpression, method.optionalPointsTo, method.optionalHeap, lineNo)
                    : firstTaintedEvidence(index, method, valueExpression, lineNo);
            if (upstream != null && invocationExpression && !modeledCollectionRead
                    && !modeledOptionalRead && !modeledIteratorRead && !knownMethodInvocation) {
                upstream = upstream.withIncomplete("VALUE_FLOW_INCOMPLETE");
            }
            if (upstream != null) {
                TaintEvidence propagated = upstream.propagate(
                        StringUtils.hasText(lhsField) ? "this." + lhsField : lhs,
                        method.file,
                        lineNo,
                        trimSnippet(line));
                if (StringUtils.hasText(lhsField)) {
                    setFieldTaint(index, method, lhsField, propagated);
                } else {
                    method.tainted.put(lhs, propagated);
                }
            } else if (StringUtils.hasText(lhsField)) {
                clearFieldTaint(index, method, lhsField);
            } else {
                method.tainted.remove(lhs);
            }
        }
        if (!sanitized) {
            propagateCollectionWrite(index, method, lineNo, line);
            propagateArrayWrite(index, method, lineNo, line);
            propagateSystemArrayCopy(index, method, lineNo, line);
            applyUnknownListEscape(index, method, lineNo, line);
            applyUnknownArrayEscape(index, method, lineNo, line);
            applyUnknownMapEscape(index, method, lineNo, line);
            applyOptionalOperation(method, lineNo, line);
        }
        applyExternalTaintSeed(method, lineNo, sanitized);
        method.captureFlowSnapshot(lineNo);
    }

    private SinkAssessment assessSink(SemanticIndex index,
                                      String file,
                                      int lineNo,
                                      int flowLineNo,
                                      String codeLine,
                                      String rawLine,
                                      List<PatternMatcher> sinkMatchers,
                                      List<PatternMatcher> sanitizerMatchers,
                                      RuleSpec rule) {
        SinkAssessment assessment = new SinkAssessment();
        MethodFrame method = index.findMethod(file, lineNo);
        if (method == null) {
            return assessment;
        }
        Set<String> variables = extractSinkArgumentIdentifiers(
                codeLine, sinkMatchers, sanitizerMatchers, rule);
        for (String variable : variables) {
            TaintEvidence evidence = resolveTaintEvidenceAt(index, method, variable, rawLine, flowLineNo);
            if (evidence == null) {
                continue;
            }
            assessment.proven = true;
            if (StringUtils.hasText(evidence.incompleteReason)) {
                assessment.controlFlowComplete = false;
                addReason(assessment.controlFlowDegradationReasons, evidence.incompleteReason);
            }
            assessment.taintedVariables.add(variable);
            assessment.sourceContext = evidence.sourceFile + ":" + evidence.sourceLine + " " + evidence.sourceSnippet;
            assessment.evidence.addAll(evidence.toEvidenceSteps());
        }
        applyControlFlowQuality(assessment, method, variables, flowLineNo);
        applyBindingQuality(assessment);
        if (assessment.proven) {
            Map<String, Object> step = new LinkedHashMap<String, Object>();
            step.put("kind", "dataflow_sink");
            step.put("file", file);
            step.put("line", lineNo);
            step.put("methodName", method.methodName);
            step.put("description", trimSnippet(rawLine));
            step.put("criticalSlots", describeSinkCriticalSlots(rule));
            step.put("securityContext", textOption(rule, "securityContext"));
            step.put("targetSetComplete", assessment.targetSetComplete);
            appendControlFlowMetadata(step, assessment);
            assessment.evidence.add(step);
        }
        return assessment;
    }

    private SinkAssessment assessSink(MethodFrame method,
                                      int lineNo,
                                      String codeLine,
                                      String rawLine,
                                      List<PatternMatcher> sinkMatchers,
                                      List<PatternMatcher> sanitizerMatchers,
                                      RuleSpec rule) {
        SinkAssessment assessment = new SinkAssessment();
        if (method == null) {
            return assessment;
        }
        Set<String> variables = extractSinkArgumentIdentifiers(
                codeLine, sinkMatchers, sanitizerMatchers, rule);
        for (String variable : variables) {
            TaintEvidence evidence = resolveTaintEvidence(null, method, variable, rawLine, lineNo);
            if (evidence == null) {
                continue;
            }
            assessment.proven = true;
            if (StringUtils.hasText(evidence.incompleteReason)) {
                assessment.controlFlowComplete = false;
                addReason(assessment.controlFlowDegradationReasons, evidence.incompleteReason);
            }
            assessment.taintedVariables.add(variable);
            assessment.sourceContext = evidence.sourceFile + ":" + evidence.sourceLine + " " + evidence.sourceSnippet;
            assessment.evidence.addAll(evidence.toEvidenceSteps());
        }
        applyControlFlowQuality(assessment, method, variables, lineNo);
        applyBindingQuality(assessment);
        if (assessment.proven) {
            Map<String, Object> step = new LinkedHashMap<String, Object>();
            step.put("kind", "dataflow_sink");
            step.put("file", method.file);
            step.put("line", lineNo);
            step.put("methodName", method.methodName);
            step.put("description", trimSnippet(rawLine));
            step.put("criticalSlots", describeSinkCriticalSlots(rule));
            step.put("securityContext", textOption(rule, "securityContext"));
            step.put("targetSetComplete", assessment.targetSetComplete);
            appendControlFlowMetadata(step, assessment);
            assessment.evidence.add(step);
        }
        return assessment;
    }

    private void applyControlFlowQuality(SinkAssessment assessment,
                                         MethodFrame method,
                                         Set<String> variables,
                                         int sinkLine) {
        if (assessment == null) {
            return;
        }
        MethodFlowAnalysis flow = method != null ? method.flowAnalysis : null;
        if (flow == null) {
            assessment.controlFlowComplete = false;
            assessment.controlFlowDegradationReasons.add("MISSING_CFG");
            assessment.filterStatus = "NOT_EVALUATED";
            assessment.dominanceStatus = "NOT_EVALUATED";
            return;
        }
        assessment.controlFlowComplete = assessment.controlFlowComplete && flow.isComplete();
        assessment.cfgBlockCount = flow.blockCount();
        assessment.cfgEdgeCount = flow.edgeCount();
        assessment.exceptionalEdgeCount = flow.exceptionalEdgeCount();
        assessment.ssaVersionCount = flow.versionCount();
        assessment.phiMergeCount = flow.phiMerges.size();
        for (String reason : flow.degradationReasons()) {
            addReason(assessment.controlFlowDegradationReasons, reason);
        }
        boolean filtered = false;
        boolean observedTaint = false;
        if (variables != null) {
            for (String variable : variables) {
                if (!StringUtils.hasText(variable)) {
                    continue;
                }
                List<String> versions = flow.versionsAt(variable, sinkLine);
                if (!versions.isEmpty()) {
                    assessment.ssaVersions.put(variable, versions);
                }
                observedTaint = observedTaint || flow.hasObservedTaint(variable);
                if (!assessment.taintedVariables.contains(variable)
                        && flow.hasObservedTaint(variable)
                        && flow.sanitizerDominates(variable, sinkLine)) {
                    filtered = true;
                }
            }
        }
        if (assessment.proven) {
            assessment.filterStatus = "TAINT_REACHABLE";
            assessment.dominanceStatus = "NOT_APPLICABLE";
        } else if (filtered && assessment.controlFlowComplete) {
            assessment.filterStatus = "FILTERED_ON_ALL_REACHABLE_PATHS";
            assessment.dominanceStatus = "SANITIZER_DEFINITION_DOMINATES_SINK";
        } else if (observedTaint) {
            assessment.filterStatus = "NO_DOMINATING_FILTER_PROOF";
            assessment.dominanceStatus = "NOT_PROVEN";
        } else {
            assessment.filterStatus = "NO_TAINT_EVIDENCE";
            assessment.dominanceStatus = "NOT_APPLICABLE";
        }
    }

    private void addReason(List<String> reasons, String reason) {
        if (reasons != null && StringUtils.hasText(reason) && !reasons.contains(reason)) {
            reasons.add(reason);
        }
    }

    private void appendControlFlowMetadata(Map<String, Object> target, SinkAssessment assessment) {
        if (target == null || assessment == null) {
            return;
        }
        target.put("controlFlowComplete", assessment.controlFlowComplete);
        target.put("cfgBlockCount", assessment.cfgBlockCount);
        target.put("cfgEdgeCount", assessment.cfgEdgeCount);
        target.put("exceptionalEdgeCount", assessment.exceptionalEdgeCount);
        target.put("ssaVersionCount", assessment.ssaVersionCount);
        target.put("phiMergeCount", assessment.phiMergeCount);
        target.put("ssaVersions", assessment.ssaVersions);
        target.put("filterStatus", assessment.filterStatus);
        target.put("dominanceStatus", assessment.dominanceStatus);
        target.put("controlFlowDegradationReasons", assessment.controlFlowDegradationReasons);
    }

    private void applyBindingQuality(SinkAssessment assessment) {
        if (assessment == null) {
            return;
        }
        for (Map<String, Object> step : assessment.evidence) {
            if (step == null || !"dataflow_call".equals(text(step.get("kind")))) {
                continue;
            }
            Object complete = step.get("targetSetComplete");
            if (!Boolean.TRUE.equals(complete)) {
                assessment.targetSetComplete = false;
                String reason = text(step.get("targetResolutionReason"));
                if (StringUtils.hasText(reason) && !assessment.targetResolutionReasons.contains(reason)) {
                    assessment.targetResolutionReasons.add(reason);
                }
            }
            Object targets = step.get("resolvedTargets");
            if (targets instanceof Iterable) {
                for (Object target : (Iterable<?>) targets) {
                    String value = text(target);
                    if (StringUtils.hasText(value) && !assessment.resolvedTargets.contains(value)) {
                        assessment.resolvedTargets.add(value);
                    }
                }
            }
        }
    }

    private void annotateSinkBinding(SinkAssessment assessment,
                                     RuleSpec rule,
                                     SinkCompatibility compatibility) {
        if (assessment == null || compatibility == null) {
            return;
        }
        for (Map<String, Object> step : assessment.evidence) {
            if (step == null || !"dataflow_sink".equals(text(step.get("kind")))) {
                continue;
            }
            step.put("owner", textOption(rule, "expectedSinkOwner"));
            step.put("invokedName", textOption(rule, "expectedSinkMethod"));
            step.put("descriptor", textOption(rule, "expectedSinkDescriptor"));
            step.put("descriptorValidation", compatibility.descriptorStatus);
        }
    }

    private SinkCompatibility assessSinkCompatibility(SemanticIndex index,
                                                       RuleSpec rule,
                                                       String file,
                                                       int lineNo,
                                                       String codeLine) {
        if (!booleanOption(rule, "descriptorMigrated")) {
            return SinkCompatibility.validated("NOT_REQUIRED");
        }
        String owner = textOption(rule, "expectedSinkOwner");
        String methodName = textOption(rule, "expectedSinkMethod");
        if (!StringUtils.hasText(owner) || !StringUtils.hasText(methodName)) {
            return SinkCompatibility.unresolved("INVALID_METADATA");
        }
        String simpleOwner = simpleTypeName(owner);
        if (booleanOption(rule, "sinkConstructor")) {
            boolean matches = Pattern.compile(
                            "\\bnew\\s+(?:[A-Za-z_$][A-Za-z0-9_$]*\\s*\\.\\s*)*"
                                    + Pattern.quote(simpleOwner)
                                    + "\\s*\\(")
                    .matcher(codeLine)
                    .find();
            return matches
                    ? validateSinkDescriptor(index, rule, file, lineNo, codeLine, simpleOwner)
                    : SinkCompatibility.incompatible();
        }
        String compactCode = codeLine.replaceAll("\\s+", "");
        String receiver = extractReceiverForInvocation(compactCode, methodName);
        if (simpleOwner.equals(receiver)
                || ("java.lang.Runtime".equals(owner)
                && "exec".equals(methodName)
                && compactCode.contains("Runtime.getRuntime().exec("))) {
            return validateSinkDescriptor(index, rule, file, lineNo, codeLine, methodName);
        }
        MethodFrame method = index != null ? index.findMethod(file, lineNo) : null;
        String receiverType = resolveReceiverType(method, methodName, compactCode);
        if (!StringUtils.hasText(receiverType)) {
            return SinkCompatibility.unresolved("UNRESOLVED");
        }
        String actualType = simpleTypeName(receiverType);
        if (simpleOwner.equals(actualType)
                || hasTypeRelation(index, actualType, simpleOwner)) {
            return validateSinkDescriptor(index, rule, file, lineNo, codeLine, methodName);
        }
        if (isKnownProjectType(index, actualType)) {
            return SinkCompatibility.incompatible();
        }
        return SinkCompatibility.unresolved("UNRESOLVED");
    }

    private SinkCompatibility validateSinkDescriptor(SemanticIndex index,
                                                       RuleSpec rule,
                                                       String file,
                                                       int lineNo,
                                                       String codeLine,
                                                       String invocationName) {
        String expected = textOption(rule, "expectedSinkDescriptor");
        if (!StringUtils.hasText(expected)) {
            return SinkCompatibility.validated("VALIDATED", "NOT_DECLARED");
        }
        MethodFrame caller = index != null ? index.findMethod(file, lineNo) : null;
        String expectedName = textOption(rule, "expectedSinkMethod");
        JvmInvocationSite bytecode = caller != null
                ? findJvmInvocation(index, caller, lineNo, expectedName) : null;
        if (bytecode != null) {
            return descriptorMatchesExpected(expected, bytecode.getTargetDescriptor())
                    ? SinkCompatibility.validated("VALIDATED", "JVM_DESCRIPTOR_VALIDATED")
                    : SinkCompatibility.incompatible("JVM_DESCRIPTOR_MISMATCH");
        }
        List<String> arguments = extractInvocationArgs(codeLine, invocationName);
        if (arguments == null || caller == null) {
            return SinkCompatibility.unresolved("DESCRIPTOR_UNRESOLVED");
        }
        StringBuilder actual = new StringBuilder("(");
        for (String argument : arguments) {
            String type = inferArgumentType(index, caller, argument);
            if (!StringUtils.hasText(type)) {
                return SinkCompatibility.unresolved("DESCRIPTOR_UNRESOLVED");
            }
            actual.append(jvmTypeDescriptor(index, type));
        }
        actual.append(')');
        String expectedParameters = descriptorParameters(expected);
        return normalizeDescriptor(actual.toString()).equals(normalizeDescriptor(expectedParameters))
                ? SinkCompatibility.validated("VALIDATED", "SOURCE_DESCRIPTOR_VALIDATED")
                : SinkCompatibility.incompatible("SOURCE_DESCRIPTOR_MISMATCH");
    }

    private String descriptorParameters(String descriptor) {
        if (!StringUtils.hasText(descriptor)) {
            return "";
        }
        int close = descriptor.indexOf(')');
        return close >= 0 ? descriptor.substring(0, close + 1) : descriptor;
    }

    private boolean descriptorMatchesExpected(String expected, String actual) {
        if (!StringUtils.hasText(expected) || !StringUtils.hasText(actual)) {
            return false;
        }
        int close = expected.indexOf(')');
        boolean returnDeclared = close >= 0 && close + 1 < expected.length();
        String expectedPart = returnDeclared ? expected : descriptorParameters(expected);
        String actualPart = returnDeclared ? actual : descriptorParameters(actual);
        return normalizeDescriptor(expectedPart).equals(normalizeDescriptor(actualPart));
    }

    private void seedTaintedParameters(MethodFrame method,
                                       String declaration,
                                       List<PatternMatcher> sourceMatchers) {
        String params = extractBetween(declaration, '(', ')');
        if (!StringUtils.hasText(params)) {
            return;
        }
        for (String part : splitArguments(params)) {
            String param = part.trim();
            if (!StringUtils.hasText(param)) {
                continue;
            }
            String name = lastIdentifier(param);
            if (StringUtils.hasText(name) && !method.parameterNames.contains(name)) {
                method.parameterNames.add(name);
            }
            if (StringUtils.hasText(name)) {
                method.variableDeclarationLines.put(name, method.startLine);
            }
            String type = inferParameterType(param, name);
            method.parameterTypes.add(type);
            String descriptorType = inferDeclaredParameterType(param, name);
            method.parameterDescriptorTypes.add(descriptorType);
            if (StringUtils.hasText(name) && isArrayType(descriptorType)) {
                method.arrayVariables.add(name);
            }
            if (StringUtils.hasText(type)) {
                method.variableTypes.put(name, type);
            }
            SourceDescriptor source = classifySourceParameter(method, param, type, sourceMatchers);
            if (source == null) {
                continue;
            }
            if (StringUtils.hasText(name)) {
                TaintEvidence evidence = TaintEvidence.source(
                        name, method.file, method.startLine,
                        defaultText(method.annotation, trimSnippet(declaration)), source);
                method.entryTaints.put(name, evidence);
                method.tainted.put(name, evidence);
            }
        }
    }

    private SourceDescriptor classifySourceParameter(MethodFrame method,
                                                      String parameter,
                                                      String type,
                                                      List<PatternMatcher> sourceMatchers) {
        if (!StringUtils.hasText(parameter)) {
            return null;
        }
        if (isRequestCarrierType(type) || isFrameworkInfrastructureParameter(parameter, type)) {
            return null;
        }
        String annotationKind = requestBindingAnnotation(parameter);
        if (StringUtils.hasText(annotationKind)) {
            return SourceDescriptor.external(annotationKind, "FRAMEWORK_PARAMETER_ANNOTATION", "HTTP_REQUEST");
        }
        if (containsAny(parameter, sourceMatchers)) {
            return SourceDescriptor.external("WEB_REQUEST_PARAMETER", "RULE_SOURCE_PATTERN", "HTTP_REQUEST");
        }
        if (method != null && method.requestEntry) {
            return SourceDescriptor.external(
                    "WEB_REQUEST_PARAMETER", "FRAMEWORK_HANDLER_BINDING", "HTTP_REQUEST");
        }
        return null;
    }

    private SourceDescriptor classifySourceExpression(String expression,
                                                      List<PatternMatcher> sourceMatchers) {
        if (!StringUtils.hasText(expression) || !containsAny(expression, sourceMatchers)) {
            return null;
        }
        String normalized = normalize(expression).replaceAll("\\s+", "");
        if (normalized.contains(".getparameter(")) {
            return SourceDescriptor.external("HTTP_REQUEST_PARAMETER", "SERVLET_API_CALL", "HTTP_REQUEST");
        }
        if (normalized.contains(".getheader(")) {
            return SourceDescriptor.external("HTTP_REQUEST_HEADER", "SERVLET_API_CALL", "HTTP_REQUEST");
        }
        if (normalized.contains(".getinputstream(") || normalized.contains(".getreader(")) {
            return SourceDescriptor.external("HTTP_REQUEST_BODY", "SERVLET_API_CALL", "HTTP_REQUEST");
        }
        return SourceDescriptor.external("RULE_DEFINED_SOURCE", "RULE_SOURCE_PATTERN", "EXTERNAL_INPUT");
    }

    private boolean isRequestCarrierType(String type) {
        String simple = simpleTypeName(type);
        return "HttpServletRequest".equals(simple)
                || "ServletRequest".equals(simple)
                || "MultipartHttpServletRequest".equals(simple)
                || "WebRequest".equals(simple)
                || "NativeWebRequest".equals(simple)
                // Netty / Vert.x 入口载体（J04-1）：消息本体另行标污
                || "ChannelHandlerContext".equals(simple)
                || "RoutingContext".equals(simple)
                || "HttpServerRequest".equals(simple)
                || "HttpServerResponse".equals(simple);
    }

    private boolean isFrameworkInfrastructureParameter(String parameter, String type) {
        String simple = simpleTypeName(type);
        if (parameter.contains("@AuthenticationPrincipal")
                || parameter.contains("@CurrentSecurityContext")) {
            return true;
        }
        return "HttpServletResponse".equals(simple)
                || "ServletResponse".equals(simple)
                || "Model".equals(simple)
                || "ModelMap".equals(simple)
                || "BindingResult".equals(simple)
                || "Errors".equals(simple)
                || "RedirectAttributes".equals(simple)
                || "SessionStatus".equals(simple)
                || "Principal".equals(simple)
                || "Authentication".equals(simple)
                || "Locale".equals(simple)
                || "TimeZone".equals(simple)
                || "ZoneId".equals(simple)
                || "OutputStream".equals(simple)
                || "Writer".equals(simple)
                // 老 Spring MVC 绑定结果异常（J04-1）
                || "BindException".equals(simple);
    }

    private String requestBindingAnnotation(String parameter) {
        String[][] bindings = new String[][]{
                {"@RequestParam", "HTTP_REQUEST_PARAMETER"},
                {"@PathVariable", "HTTP_PATH_VARIABLE"},
                {"@RequestHeader", "HTTP_REQUEST_HEADER"},
                {"@CookieValue", "HTTP_COOKIE"},
                {"@RequestBody", "HTTP_REQUEST_BODY"},
                {"@RequestPart", "HTTP_MULTIPART_PART"},
                {"@MatrixVariable", "HTTP_MATRIX_VARIABLE"},
                {"@ModelAttribute", "HTTP_MODEL_ATTRIBUTE"},
                // JAX-RS 绑定注解（TODO-175）
                {"@QueryParam", "HTTP_REQUEST_PARAMETER"},
                {"@FormParam", "HTTP_REQUEST_PARAMETER"},
                {"@PathParam", "HTTP_PATH_VARIABLE"},
                {"@HeaderParam", "HTTP_REQUEST_HEADER"},
                {"@CookieParam", "HTTP_COOKIE"},
                {"@BeanParam", "HTTP_REQUEST_PARAMETER"}
        };
        for (String[] binding : bindings) {
            if (parameter.contains(binding[0])) {
                return binding[1];
            }
        }
        return null;
    }

    private void detectRecursiveComponents(SemanticIndex index,
                                           List<PatternMatcher> sanitizerMatchers) {
        if (index == null || index.methods.isEmpty()) {
            return;
        }
        Map<MethodFrame, Set<MethodFrame>> graph = new LinkedHashMap<MethodFrame, Set<MethodFrame>>();
        for (MethodFrame method : index.methods) {
            graph.put(method, new java.util.LinkedHashSet<MethodFrame>());
        }
        for (MethodFrame caller : index.methods) {
            for (Map.Entry<Integer, String> line : caller.lines.entrySet()) {
                String codeLine = stripJavaNoise(line.getValue());
                if (looksLikeMethodDeclaration(codeLine.trim()) || containsAny(codeLine, sanitizerMatchers)) {
                    continue;
                }
                String methodName = extractInvocationMethodName(codeLine);
                if (!StringUtils.hasText(methodName)) {
                    continue;
                }
                CallSiteBinding binding = resolveCallSite(index, caller, line.getKey(), codeLine, methodName);
                if (binding == null || binding.targets.isEmpty()) {
                    continue;
                }
                graph.get(caller).addAll(binding.targets);
            }
        }
        Map<MethodFrame, Integer> indexByMethod = new LinkedHashMap<MethodFrame, Integer>();
        Map<MethodFrame, Integer> lowLink = new LinkedHashMap<MethodFrame, Integer>();
        java.util.ArrayDeque<MethodFrame> stack = new java.util.ArrayDeque<MethodFrame>();
        Set<MethodFrame> onStack = new java.util.LinkedHashSet<MethodFrame>();
        int[] nextIndex = new int[]{0};
        for (MethodFrame method : graph.keySet()) {
            if (!indexByMethod.containsKey(method)) {
                collectRecursiveScc(method, graph, indexByMethod, lowLink, stack, onStack, nextIndex, index);
            }
        }
    }

    private void collectRecursiveScc(MethodFrame method,
                                     Map<MethodFrame, Set<MethodFrame>> graph,
                                     Map<MethodFrame, Integer> indexByMethod,
                                     Map<MethodFrame, Integer> lowLink,
                                     java.util.ArrayDeque<MethodFrame> stack,
                                     Set<MethodFrame> onStack,
                                     int[] nextIndex,
                                     SemanticIndex semanticIndex) {
        int currentIndex = nextIndex[0]++;
        indexByMethod.put(method, currentIndex);
        lowLink.put(method, currentIndex);
        stack.push(method);
        onStack.add(method);
        for (MethodFrame target : graph.get(method)) {
            if (!indexByMethod.containsKey(target)) {
                collectRecursiveScc(target, graph, indexByMethod, lowLink, stack, onStack, nextIndex, semanticIndex);
                lowLink.put(method, Math.min(lowLink.get(method), lowLink.get(target)));
            } else if (onStack.contains(target)) {
                lowLink.put(method, Math.min(lowLink.get(method), indexByMethod.get(target)));
            }
        }
        if (!lowLink.get(method).equals(indexByMethod.get(method))) {
            return;
        }
        List<MethodFrame> component = new ArrayList<MethodFrame>();
        MethodFrame member;
        do {
            member = stack.pop();
            onStack.remove(member);
            component.add(member);
        } while (member != method);
        boolean recursive = component.size() > 1
                || graph.get(method).contains(method);
        if (recursive) {
            semanticIndex.recursiveSccCount++;
            semanticIndex.recursiveMethods.addAll(component);
        }
    }

    private int propagateInterprocedural(SemanticIndex index,
                                         List<PatternMatcher> sourceMatchers,
                                         List<PatternMatcher> sanitizerMatchers,
                                         CancellationSignal cancellationSignal) {
        int propagationCount = 0;
        if (index == null || index.methods.isEmpty()) {
            return propagationCount;
        }
        int iterationLimit = index.recursiveMethods.isEmpty()
                ? MAX_INTERPROCEDURAL_ITERATIONS : MAX_RECURSIVE_SCC_ITERATIONS;
        int round;
        for (round = 0; round < iterationLimit; round++) {
            ensureNotCancelled(cancellationSignal);
            if (!index.recursiveMethods.isEmpty()) {
                index.recursiveSccIterationCount = Math.max(index.recursiveSccIterationCount, round + 1);
            }
            boolean changed = false;
            for (MethodFrame method : index.methods) {
                analyzeMethodControlFlow(index, method, sourceMatchers, sanitizerMatchers);
            }
            for (MethodFrame caller : index.methods) {
                for (Map.Entry<Integer, String> line : caller.lines.entrySet()) {
                    String codeLine = stripJavaNoise(line.getValue());
                    if (looksLikeMethodDeclaration(codeLine.trim())) {
                        continue;
                    }
                    if (containsAny(codeLine, sanitizerMatchers)) {
                        continue;
                    }
                    for (MethodFrame callee : index.findCallableMethods(caller.file)) {
                        if (callee == caller || !StringUtils.hasText(callee.methodName)) {
                            continue;
                        }
                        CallSiteBinding binding = resolveCallSite(index, caller, line.getKey(), codeLine,
                                callee.methodName);
                        if (!binding.targets.contains(callee)) {
                            continue;
                        }
                        boolean sameFile = caller.file.equals(callee.file);
                        List<String> args = binding.arguments;
                        if (!args.isEmpty()) {
                            int count = Math.min(args.size(), callee.parameterNames.size());
                            for (int i = 0; i < count; i++) {
                                TaintEvidence upstream = firstTaintedEvidence(index, caller, args.get(i), line.getKey());
                                if (upstream == null) {
                                    continue;
                                }
                                String parameter = callee.parameterNames.get(i);
                                if (callee.entryTaints.containsKey(parameter)) {
                                    continue;
                                }
                                TaintEvidence propagated = upstream.propagate(
                                        parameter,
                                        callee.file,
                                        callee.startLine,
                                        (sameFile ? "interprocedural call " : "cross-file interprocedural call ")
                                                + caller.methodName + " -> " + callee.methodName
                                                + " at " + caller.file + ":" + line.getKey());
                                if (isRecursiveMethod(index, callee)) {
                                    propagated = propagated.withIncomplete("RECURSIVE_SUMMARY_INCOMPLETE");
                                }
                                propagated = propagated.withCallBinding(binding, caller, callee, line.getKey());
                                callee.entryTaints.put(parameter, propagated);
                                callee.tainted.put(parameter, propagated);
                                changed = true;
                                propagationCount++;
                                if (!sameFile) {
                                    index.crossFilePropagationCount++;
                                    if (isTypedReceiverCompatible(index, caller, callee, line.getValue())) {
                                        index.typedReceiverPropagationCount++;
                                    }
                                }
                            }
                        }
                        if (propagateObjectArguments(index, caller, callee, line.getKey(), binding)) {
                            changed = true;
                            propagationCount++;
                        }
                        if (propagateSetterAccessor(index, caller, callee, line.getKey(), line.getValue(),
                                sanitizerMatchers, binding)) {
                            changed = true;
                            propagationCount++;
                        }
                        if (propagateObjectReturnValue(index, caller, callee, line.getKey(),
                                line.getValue(), sameFile, binding)) {
                            changed = true;
                            propagationCount++;
                        }
                        if (propagateReturnValue(index, caller, callee, line.getKey(), line.getValue(),
                                sanitizerMatchers, sameFile, binding)) {
                            changed = true;
                            propagationCount++;
                        }
                    }
                }
            }
            if (!changed) {
                break;
            }
        }
        if (round >= iterationLimit) {
            index.recursiveSummaryBudgetExceeded = !index.recursiveMethods.isEmpty();
        }
        for (MethodFrame method : index.methods) {
            analyzeMethodControlFlow(index, method, sourceMatchers, sanitizerMatchers);
        }
        return propagationCount;
    }

    private boolean propagateObjectArguments(SemanticIndex index,
                                              MethodFrame caller,
                                              MethodFrame callee,
                                              int callLine,
                                              CallSiteBinding binding) {
        if (index == null || caller == null || callee == null || binding == null
                || !binding.targetSetComplete || binding.arguments.isEmpty()) {
            return false;
        }
        boolean changed = false;
        int count = Math.min(binding.arguments.size(), callee.parameterNames.size());
        for (int i = 0; i < count; i++) {
            String parameter = callee.parameterNames.get(i);
            String parameterType = i < callee.parameterTypes.size() ? callee.parameterTypes.get(i) : null;
            if (!isObjectStateType(parameterType)) {
                continue;
            }
            Set<String> targets = objectTargetsForArgument(caller, callLine, binding.arguments.get(i));
            if (targets.isEmpty()) {
                continue;
            }
            Set<String> existing = callee.objectParameterPointsTo.get(parameter);
            if (existing == null) {
                existing = new java.util.LinkedHashSet<String>();
                callee.objectParameterPointsTo.put(parameter, existing);
            }
            int before = existing.size();
            existing.addAll(targets);
            String concreteType = commonObjectAllocationType(existing);
            if (StringUtils.hasText(concreteType)) {
                callee.variableConcreteTypes.put(parameter, concreteType);
            } else {
                callee.variableConcreteTypes.remove(parameter);
            }
            if (existing.size() != before) {
                changed = true;
                invalidateCallBindings(index, callee);
            }
        }
        return changed;
    }

    private void invalidateCallBindings(SemanticIndex index, MethodFrame method) {
        if (index == null || method == null) {
            return;
        }
        for (Integer lineNo : method.lines.keySet()) {
            String prefix = method.file + ":" + lineNo + ":";
            Iterator<String> iterator = index.callBindings.keySet().iterator();
            while (iterator.hasNext()) {
                if (iterator.next().startsWith(prefix)) {
                    iterator.remove();
                }
            }
        }
    }

    private Set<String> objectTargetsForArgument(MethodFrame caller,
                                                  int callLine,
                                                  String argument) {
        if (caller == null || !StringUtils.hasText(argument)) {
            return Collections.emptySet();
        }
        String expression = stripJavaNoise(argument).trim();
        if (expression.endsWith(";")) {
            expression = expression.substring(0, expression.length() - 1).trim();
        }
        Set<String> targets = objectTargetsAt(caller, callLine, expression);
        if (!targets.isEmpty()) {
            return targets;
        }
        String newType = inferNewExpressionType(expression);
        if (StringUtils.hasText(newType)) {
            return Collections.singleton(objectAllocationSite(caller, newType, callLine));
        }
        return Collections.emptySet();
    }

    private boolean propagateObjectReturnValue(SemanticIndex index,
                                               MethodFrame caller,
                                               MethodFrame callee,
                                               int callLine,
                                               String callSnippet,
                                               boolean sameFile,
                                               CallSiteBinding binding) {
        if (index == null || caller == null || callee == null || binding == null
                || !binding.targetSetComplete) {
            return false;
        }
        String codeSnippet = stripJavaNoise(callSnippet);
        String lhs = extractAssignedVariable(codeSnippet);
        if (!StringUtils.hasText(lhs)) {
            return false;
        }
        String returnExpression = objectReturnExpression(callee);
        if (!StringUtils.hasText(returnExpression)) {
            return false;
        }
        Set<String> targets = objectTargetsAt(callee, callee.endLine, returnExpression);
        if (targets.isEmpty()) {
            targets = objectTargetsForReturnExpression(
                    caller, callee, callLine, codeSnippet, returnExpression);
        }
        if (targets.isEmpty()) {
            return false;
        }
        Set<String> existing = caller.objectPointsTo.get(lhs);
        if (existing == null) {
            existing = new java.util.LinkedHashSet<String>();
            caller.objectPointsTo.put(lhs, existing);
        }
        int before = existing.size();
        existing.addAll(targets);
        for (String allocationSite : targets) {
            String allocationType = objectAllocationType(allocationSite);
            if (!StringUtils.hasText(allocationType)) {
                continue;
            }
            Set<String> sites = caller.objectAllocationSites.get(allocationType);
            if (sites == null) {
                sites = new java.util.LinkedHashSet<String>();
                caller.objectAllocationSites.put(allocationType, sites);
            }
            sites.add(allocationSite);
        }
        String commonType = commonObjectAllocationType(existing);
        if (StringUtils.hasText(commonType)) {
            caller.variableConcreteTypes.put(lhs, commonType);
        }
        if (existing.size() == before) {
            return false;
        }
        invalidateCallBindings(index, caller);
        return true;
    }

    private String objectReturnExpression(MethodFrame callee) {
        if (callee == null) {
            return null;
        }
        for (String raw : callee.lines.values()) {
            String trimmed = raw != null ? raw.trim() : "";
            if (!trimmed.startsWith("return ")) {
                continue;
            }
            String expression = trimmed.substring("return".length()).trim();
            if (expression.endsWith(";")) {
                expression = expression.substring(0, expression.length() - 1).trim();
            }
            if (looksLikePlainLiteral(expression) || "this".equals(expression)
                    || StringUtils.hasText(inferNewExpressionType(expression))) {
                return expression;
            }
            if (callee.objectPointsTo.containsKey(expression)
                    || callee.objectParameterPointsTo.containsKey(expression)) {
                return expression;
            }
        }
        return null;
    }

    private Set<String> objectTargetsForReturnExpression(MethodFrame caller,
                                                          MethodFrame callee,
                                                          int callLine,
                                                          String callSnippet,
                                                          String expression) {
        if (callee == null || !StringUtils.hasText(expression)) {
            return Collections.emptySet();
        }
        if (callee.objectParameterPointsTo.containsKey(expression)) {
            return new java.util.LinkedHashSet<String>(callee.objectParameterPointsTo.get(expression));
        }
        if (callee.objectPointsTo.containsKey(expression)) {
            return new java.util.LinkedHashSet<String>(callee.objectPointsTo.get(expression));
        }
        if ("this".equals(expression)) {
            String receiver = extractReceiverForInvocation(callSnippet, callee.methodName);
            Set<String> receiverTargets = objectTargetsAt(caller, callLine, receiver);
            return receiverTargets;
        }
        String newType = inferNewExpressionType(expression);
        if (StringUtils.hasText(newType)) {
            return Collections.singleton(objectAllocationSite(callee, newType, callee.startLine));
        }
        return Collections.emptySet();
    }

    /**
     * Builds a deliberately conservative, source-line CFG. It is sufficient for local
     * assignment, branch, early-return and loop joins; unsupported structured constructs
     * stay analyzable but lower the proof ceiling instead of silently assuming linear flow.
     */
    private MethodControlFlow buildMethodControlFlow(MethodFrame method) {
        MethodControlFlow flow = new MethodControlFlow(method);
        if (method == null || method.lines.isEmpty()) {
            flow.degrade("EMPTY_METHOD_BODY");
            return flow;
        }
        List<Integer> lines = new ArrayList<Integer>(method.lines.keySet());
        for (Integer line : lines) {
            flow.addNode(line);
        }
        if (lines.size() > MAX_CFG_NODES_PER_METHOD) {
            flow.degrade("CFG_NODE_LIMIT_REACHED");
            return flow;
        }

        Map<Integer, Integer> braceEnds = matchingBraceEnds(method, lines);
        for (int i = 0; i < lines.size(); i++) {
            int lineNo = lines.get(i);
            String code = normalizedControlLine(method.lines.get(lineNo));
            if (!isTerminalControlLine(code) && i + 1 < lines.size()) {
                flow.addEdge(lineNo, lines.get(i + 1));
            }
        }

        for (int i = 0; i < lines.size(); i++) {
            int lineNo = lines.get(i);
            String code = normalizedControlLine(method.lines.get(lineNo));
            if (isIfControlLine(code)) {
                configureIfEdges(flow, method, lines, braceEnds, i, code);
            } else if (isLoopControlLine(code)) {
                configureLoopEdges(flow, method, lines, braceEnds, i, code);
            } else if (isTryControlLine(code)) {
                configureExceptionEdges(flow, method, lines, braceEnds, i);
            } else if (isUnsupportedControlLine(code)) {
                flow.degrade("UNSUPPORTED_CONTROL_FLOW");
            }
            if (flow.edgeCount() > MAX_CFG_EDGES_PER_METHOD) {
                flow.degrade("CFG_EDGE_LIMIT_REACHED");
                break;
            }
        }
        flow.calculateDominators();
        return flow;
    }

    private Map<Integer, Integer> matchingBraceEnds(MethodFrame method, List<Integer> lines) {
        Map<Integer, Integer> ends = new LinkedHashMap<Integer, Integer>();
        java.util.ArrayDeque<Integer> openings = new java.util.ArrayDeque<Integer>();
        for (Integer lineNo : lines) {
            String line = method.lines.get(lineNo);
            if (line == null) {
                continue;
            }
            boolean inString = false;
            boolean inChar = false;
            boolean escaped = false;
            for (int i = 0; i < line.length(); i++) {
                char ch = line.charAt(i);
                if (escaped) {
                    escaped = false;
                    continue;
                }
                if (ch == '\\') {
                    escaped = inString || inChar;
                    continue;
                }
                if (!inChar && ch == '"') {
                    inString = !inString;
                    continue;
                }
                if (!inString && ch == '\'') {
                    inChar = !inChar;
                    continue;
                }
                if (inString || inChar) {
                    continue;
                }
                if (ch == '{') {
                    openings.push(lineNo);
                } else if (ch == '}' && !openings.isEmpty()) {
                    ends.put(openings.pop(), lineNo);
                }
            }
        }
        return ends;
    }

    private void configureIfEdges(MethodControlFlow flow,
                                  MethodFrame method,
                                  List<Integer> lines,
                                  Map<Integer, Integer> braceEnds,
                                  int headerIndex,
                                  String code) {
        int header = lines.get(headerIndex);
        if (code.contains("} else") || code.matches(".*\\belse\\s*\\{.*")) {
            flow.degrade("INLINE_ELSE_UNSUPPORTED");
            return;
        }
        int trueStartIndex = headerIndex + 1;
        if (trueStartIndex >= lines.size()) {
            flow.degrade("MALFORMED_IF_BODY");
            return;
        }
        int trueEnd = controlBodyEnd(lines, braceEnds, headerIndex, code);
        int trueEndIndex = lines.indexOf(trueEnd);
        if (trueEndIndex < trueStartIndex) {
            flow.degrade("MALFORMED_IF_BODY");
            return;
        }
        String trueEndCode = normalizedControlLine(method.lines.get(trueEnd));
        if (trueEndCode.contains("} else")) {
            Integer falseEnd = braceEnds.get(trueEnd);
            int falseStartIndex = trueEndIndex + 1;
            int falseEndIndex = falseEnd != null ? lines.indexOf(falseEnd) : -1;
            int thenLastIndex = trueEndIndex - 1;
            if (falseEndIndex < falseStartIndex || thenLastIndex < trueStartIndex) {
                flow.degrade("INLINE_ELSE_UNSUPPORTED");
                return;
            }
            int joinIndex = falseEndIndex + 1;
            flow.setSuccessors(header, lines.get(trueStartIndex), lines.get(falseStartIndex));
            if (!isTerminalControlLine(normalizedControlLine(method.lines.get(lines.get(thenLastIndex))))) {
                flow.setSuccessors(lines.get(thenLastIndex), successorAt(lines, joinIndex));
            }
            flow.setSuccessors(trueEnd, lines.get(falseStartIndex));
            flow.setSuccessors(falseEnd, successorAt(lines, joinIndex));
            return;
        }

        int elseIndex = nextElseIndex(method, lines, trueEndIndex + 1);
        if (elseIndex >= 0) {
            String elseCode = normalizedControlLine(method.lines.get(lines.get(elseIndex)));
            if (elseCode.startsWith("else if")) {
                flow.degrade("ELSE_IF_APPROXIMATION");
                return;
            }
            int falseStartIndex = elseIndex + 1;
            if (falseStartIndex >= lines.size()) {
                flow.degrade("MALFORMED_ELSE_BODY");
                return;
            }
            int falseEnd = controlBodyEnd(lines, braceEnds, elseIndex, elseCode);
            int falseEndIndex = lines.indexOf(falseEnd);
            if (falseEndIndex < falseStartIndex) {
                flow.degrade("MALFORMED_ELSE_BODY");
                return;
            }
            int joinIndex = falseEndIndex + 1;
            flow.setSuccessors(header, lines.get(trueStartIndex), lines.get(falseStartIndex));
            flow.setSuccessors(trueEnd, successorAt(lines, joinIndex));
            flow.setSuccessors(lines.get(elseIndex), lines.get(falseStartIndex));
            flow.setSuccessors(falseEnd, successorAt(lines, joinIndex));
            return;
        }

        int joinIndex = trueEndIndex + 1;
        flow.setSuccessors(header, lines.get(trueStartIndex), successorAt(lines, joinIndex));
        flow.setSuccessors(trueEnd, successorAt(lines, joinIndex));
    }

    private void configureLoopEdges(MethodControlFlow flow,
                                    MethodFrame method,
                                    List<Integer> lines,
                                    Map<Integer, Integer> braceEnds,
                                    int headerIndex,
                                    String code) {
        if (code.startsWith("do") || code.startsWith("while") && headerIndex > 0
                && normalizedControlLine(method.lines.get(lines.get(headerIndex - 1))).startsWith("}")) {
            flow.degrade("DO_WHILE_APPROXIMATION");
            return;
        }
        int header = lines.get(headerIndex);
        int bodyStartIndex = headerIndex + 1;
        if (bodyStartIndex >= lines.size()) {
            flow.degrade("MALFORMED_LOOP_BODY");
            return;
        }
        int bodyEnd = controlBodyEnd(lines, braceEnds, headerIndex, code);
        int bodyEndIndex = lines.indexOf(bodyEnd);
        if (bodyEndIndex < bodyStartIndex) {
            flow.degrade("MALFORMED_LOOP_BODY");
            return;
        }
        int afterLoopIndex = bodyEndIndex + 1;
        flow.setSuccessors(header, lines.get(bodyStartIndex), successorAt(lines, afterLoopIndex));
        flow.setSuccessors(bodyEnd, header);
        for (int i = bodyStartIndex; i <= bodyEndIndex; i++) {
            String bodyCode = normalizedControlLine(method.lines.get(lines.get(i)));
            if (bodyCode.startsWith("break")) {
                flow.setSuccessors(lines.get(i), successorAt(lines, afterLoopIndex));
            } else if (bodyCode.startsWith("continue")) {
                flow.setSuccessors(lines.get(i), header);
            }
        }
    }

    private void configureExceptionEdges(MethodControlFlow flow,
                                         MethodFrame method,
                                         List<Integer> lines,
                                         Map<Integer, Integer> braceEnds,
                                         int tryIndex) {
        String tryCode = normalizedControlLine(method.lines.get(lines.get(tryIndex)));
        int tryEnd = controlBodyEnd(lines, braceEnds, tryIndex, tryCode);
        int tryEndIndex = lines.indexOf(tryEnd);
        String tryEndCode = tryEndIndex >= 0
                ? normalizedControlLine(method.lines.get(lines.get(tryEndIndex))) : "";
        int catchIndex = tryEndCode.contains(" catch") || tryEndCode.contains(" finally")
                ? tryEndIndex : nextCatchIndex(method, lines, tryEndIndex + 1);
        if (catchIndex < 0) {
            flow.degrade("EXCEPTION_FLOW_PARTIAL");
            return;
        }
        String catchCode = normalizedControlLine(method.lines.get(lines.get(catchIndex)));
        int catchStartIndex = catchIndex + 1;
        if (catchStartIndex >= lines.size()) {
            flow.degrade("EXCEPTION_FLOW_PARTIAL");
            return;
        }
        for (int i = tryIndex + 1; i < tryEndIndex && i < lines.size(); i++) {
            flow.addExceptionalEdge(lines.get(i), lines.get(catchStartIndex));
        }
        int catchEnd = controlBodyEnd(lines, braceEnds, catchIndex, catchCode);
        int catchEndIndex = lines.indexOf(catchEnd);
        int join = successorAt(lines, catchEndIndex + 1);
        flow.setSuccessors(tryEnd, join);
        if (catchIndex != tryEndIndex) {
            flow.setSuccessors(lines.get(catchIndex), lines.get(catchStartIndex));
        }
        // Java exception dispatch depends on checked types and finally semantics. Edges are
        // retained for reachability, while proof promotion remains disabled for this method.
        if (catchCode.startsWith("catch") || catchCode.contains(" catch")) {
            flow.degrade("EXCEPTION_FLOW_PARTIAL");
        }
    }

    private int controlBodyEnd(List<Integer> lines,
                               Map<Integer, Integer> braceEnds,
                               int headerIndex,
                               String code) {
        int header = lines.get(headerIndex);
        if (code.contains("{")) {
            Integer end = braceEnds.get(header);
            if (end != null) {
                return end;
            }
        }
        return successorAt(lines, headerIndex + 1);
    }

    private int successorAt(List<Integer> lines, int index) {
        return index >= 0 && index < lines.size() ? lines.get(index) : MethodControlFlow.EXIT_NODE;
    }

    private int nextElseIndex(MethodFrame method, List<Integer> lines, int start) {
        if (start < 0 || start >= lines.size()) {
            return -1;
        }
        String code = normalizedControlLine(method.lines.get(lines.get(start)));
        return code.startsWith("else") ? start : -1;
    }

    private int nextCatchIndex(MethodFrame method, List<Integer> lines, int start) {
        if (start < 0 || start >= lines.size()) {
            return -1;
        }
        String code = normalizedControlLine(method.lines.get(lines.get(start)));
        return code.startsWith("catch") || code.startsWith("finally") ? start : -1;
    }

    private String normalizedControlLine(String line) {
        return line != null ? stripJavaNoise(line).trim().replaceAll("\\s+", " ") : "";
    }

    private boolean isTerminalControlLine(String code) {
        return code.startsWith("return ") || "return;".equals(code) || code.startsWith("throw ");
    }

    private boolean isIfControlLine(String code) {
        return code.startsWith("if (") || code.startsWith("if(");
    }

    private boolean isLoopControlLine(String code) {
        return code.startsWith("for (") || code.startsWith("for(")
                || code.startsWith("while (") || code.startsWith("while(") || code.startsWith("do {");
    }

    private boolean isTryControlLine(String code) {
        return code.startsWith("try") && (code.length() == 3 || code.charAt(3) == ' ' || code.charAt(3) == '(' || code.charAt(3) == '{');
    }

    private boolean isUnsupportedControlLine(String code) {
        return code.startsWith("switch (") || code.startsWith("switch(")
                || code.startsWith("synchronized (") || code.startsWith("synchronized(")
                || code.startsWith("yield ");
    }

    private void analyzeMethodControlFlow(SemanticIndex index,
                                          MethodFrame method,
                                          List<PatternMatcher> sourceMatchers,
                                          List<PatternMatcher> sanitizerMatchers) {
        if (method == null || method.lines.isEmpty()) {
            return;
        }
        MethodControlFlow flow = method.controlFlow != null ? method.controlFlow : buildMethodControlFlow(method);
        method.controlFlow = flow;
        method.resetFlowState();
        method.flowAnalysis = new MethodFlowAnalysis(flow);
        if (flow.nodes.isEmpty()) {
            return;
        }

        Map<Integer, FlowState> inStates = new LinkedHashMap<Integer, FlowState>();
        java.util.ArrayDeque<Integer> workQueue = new java.util.ArrayDeque<Integer>();
        Set<Integer> queued = new HashSet<Integer>();
        int entry = flow.entryNode();
        inStates.put(entry, FlowState.entry(method));
        workQueue.add(entry);
        queued.add(entry);
        int transfers = 0;
        while (!workQueue.isEmpty()) {
            int lineNo = workQueue.removeFirst();
            queued.remove(lineNo);
            if (++transfers > MAX_CFG_FLOW_ITERATIONS) {
                flow.degrade("CFG_FIXPOINT_LIMIT_REACHED");
                break;
            }
            FlowState input = inStates.get(lineNo);
            if (input == null) {
                continue;
            }
            method.tainted.clear();
            method.tainted.putAll(input.taints);
            method.collectionKeyTaints.clear();
            method.collectionKeyTaints.putAll(input.collectionTaints);
            method.listPointsTo.clear();
            for (Map.Entry<String, Set<String>> pointsEntry : input.listPointsTo.entrySet()) {
                method.listPointsTo.put(pointsEntry.getKey(),
                        new java.util.LinkedHashSet<String>(pointsEntry.getValue()));
            }
            method.listHeap.clear();
            for (Map.Entry<String, ListState> listEntry : input.listHeap.entrySet()) {
                method.listHeap.put(listEntry.getKey(), listEntry.getValue().copy());
            }
            method.listViewOffsets.clear();
            method.listViewOffsets.putAll(input.listViewOffsets);
            method.listViewLengths.clear();
            method.listViewLengths.putAll(input.listViewLengths);
            method.iteratorStates.clear();
            for (Map.Entry<String, IteratorState> iteratorEntry : input.iteratorStates.entrySet()) {
                method.iteratorStates.put(iteratorEntry.getKey(), iteratorEntry.getValue().copy());
            }
            method.arrayPointsTo.clear();
            for (Map.Entry<String, Set<String>> arrayEntry : input.arrayPointsTo.entrySet()) {
                method.arrayPointsTo.put(arrayEntry.getKey(),
                        new java.util.LinkedHashSet<String>(arrayEntry.getValue()));
            }
            method.arrayHeap.clear();
            for (Map.Entry<String, ListState> arrayEntry : input.arrayHeap.entrySet()) {
                method.arrayHeap.put(arrayEntry.getKey(), arrayEntry.getValue().copy());
            }
            method.arrayNestedHeap.clear();
            for (Map.Entry<String, Map<String, ListState>> nestedEntry : input.arrayNestedHeap.entrySet()) {
                Map<String, ListState> rows = new LinkedHashMap<String, ListState>();
                for (Map.Entry<String, ListState> row : nestedEntry.getValue().entrySet()) {
                    rows.put(row.getKey(), row.getValue().copy());
                }
                method.arrayNestedHeap.put(nestedEntry.getKey(), rows);
            }
            method.mapPointsTo.clear();
            for (Map.Entry<String, Set<String>> mapEntry : input.mapPointsTo.entrySet()) {
                method.mapPointsTo.put(mapEntry.getKey(),
                        new java.util.LinkedHashSet<String>(mapEntry.getValue()));
            }
            method.mapHeap.clear();
            for (Map.Entry<String, MapState> mapEntry : input.mapHeap.entrySet()) {
                method.mapHeap.put(mapEntry.getKey(), mapEntry.getValue().copy());
            }
            method.optionalPointsTo.clear();
            for (Map.Entry<String, Set<String>> optionalEntry : input.optionalPointsTo.entrySet()) {
                method.optionalPointsTo.put(optionalEntry.getKey(),
                        new java.util.LinkedHashSet<String>(optionalEntry.getValue()));
            }
            method.optionalHeap.clear();
            for (Map.Entry<String, OptionalState> optionalEntry : input.optionalHeap.entrySet()) {
                method.optionalHeap.put(optionalEntry.getKey(), optionalEntry.getValue().copy());
            }
            method.objectPointsTo.clear();
            for (Map.Entry<String, Set<String>> objectEntry : input.objectPointsTo.entrySet()) {
                method.objectPointsTo.put(objectEntry.getKey(),
                        new java.util.LinkedHashSet<String>(objectEntry.getValue()));
            }
            String line = method.lines.get(lineNo);
            boolean sanitizerConsumesTaint = containsAny(extractAssignedValue(line), sanitizerMatchers)
                    && firstTaintedEvidence(index, method, extractAssignedValue(line), lineNo) != null;
            analyzeLine(index, method, lineNo, line, sourceMatchers, sanitizerMatchers);
            FlowState output = FlowState.fromMethod(method, input.definitions);
            String lhs = extractAssignedVariable(line);
            if (StringUtils.hasText(lhs)) {
                output.define(lhs, lhs + "@" + lineNo);
                method.flowAnalysis.recordDefinition(lhs, lineNo);
                if (sanitizerConsumesTaint) {
                    method.flowAnalysis.recordSanitizerDefinition(lhs, lineNo);
                }
            }
            method.flowAnalysis.observe(output, lineNo);
            for (Integer successor : flow.successors(lineNo)) {
                if (successor == null || successor.intValue() == MethodControlFlow.EXIT_NODE) {
                    continue;
                }
                FlowState existing = inStates.get(successor);
                FlowState merged = existing == null ? output.copy() : existing.merge(output);
                if (existing == null || !existing.sameShape(merged)) {
                    inStates.put(successor, merged);
                    method.flowAnalysis.recordPhiMerge(successor, existing, output, merged);
                    if (queued.add(successor)) {
                        workQueue.add(successor);
                    }
                }
            }
        }
        method.flowAnalysis.finish(inStates, transfers);
    }

    private TaintEvidence firstTaintedEvidence(SemanticIndex index, MethodFrame method, String line, int lineNo) {
        if (method == null || !StringUtils.hasText(line)) {
            return null;
        }
        TaintEvidence iteratorEvidence = resolveIteratorNextTaint(method, line, lineNo);
        if (iteratorEvidence != null) {
            return iteratorEvidence;
        }
        Set<String> ids = extractIdentifiers(line);
        for (String id : ids) {
            TaintEvidence evidence = resolveTaintEvidence(index, method, id, line, lineNo);
            if (evidence != null) {
                return evidence;
            }
        }
        return null;
    }

    private boolean isModeledIteratorRead(MethodFrame method, String expression) {
        if (method == null || !StringUtils.hasText(expression)) {
            return false;
        }
        String receiver = extractReceiverForInvocation(expression, "next");
        return StringUtils.hasText(receiver) && method.iteratorStates.containsKey(receiver);
    }

    private TaintEvidence resolveIteratorNextTaint(MethodFrame method, String expression, int lineNo) {
        if (!isModeledIteratorRead(method, expression)) {
            return null;
        }
        String receiver = extractReceiverForInvocation(expression, "next");
        IteratorState iterator = method.iteratorStates.get(receiver);
        if (iterator == null) {
            return null;
        }
        TaintEvidence evidence = null;
        String incompleteReason = iterator.incomplete ? "ITERATOR_STATE_INCOMPLETE" : null;
        for (String target : iterator.targets) {
            ListState state = method.listHeap.get(target);
            ListRead read = state != null
                    ? state.read(iterator.position)
                    : ListRead.unknown("HEAP_POINTS_TO_INCOMPLETE");
            if (evidence == null && read.evidence != null) {
                evidence = read.evidence;
            }
            if (!StringUtils.hasText(incompleteReason) && StringUtils.hasText(read.incompleteReason)) {
                incompleteReason = read.incompleteReason;
            }
        }
        iterator.position++;
        if (evidence == null) {
            return null;
        }
        TaintEvidence read = evidence.withOperation(
                receiver, "iterator_next", String.valueOf(iterator.position - 1),
                method.file, lineNo, expression);
        return StringUtils.hasText(incompleteReason) ? read.withIncomplete(incompleteReason) : read;
    }

    private boolean isRecursiveMethod(SemanticIndex index, MethodFrame method) {
        return index != null && method != null && index.recursiveMethods.contains(method);
    }

    private void propagateCollectionWrite(SemanticIndex index,
                                          MethodFrame method,
                                          int lineNo,
                                          String line) {
        if (index == null || method == null || !StringUtils.hasText(line)) {
            return;
        }
        String clearReceiver = extractReceiverForInvocation(line, "clear");
        if (StringUtils.hasText(clearReceiver) && isListReceiver(method, clearReceiver)) {
            applyListMutationToTargets(index, method, clearReceiver, "clear",
                    Collections.<String>emptyList(), lineNo, line);
            return;
        }
        if (StringUtils.hasText(clearReceiver) && isMapReceiver(method, clearReceiver)) {
            applyMapMutation(index, method, clearReceiver, "clear",
                    Collections.<String>emptyList(), lineNo, line);
            return;
        }
        String[] writeMethods = new String[]{"add", "put", "offer", "set"};
        for (String methodName : writeMethods) {
            String receiver = extractReceiverForInvocation(line, methodName);
            if (!StringUtils.hasText(receiver)) {
                continue;
            }
            List<String> args = extractInvocationArgs(line, methodName);
            if (args == null || args.isEmpty()) {
                continue;
            }
            if (isListReceiver(method, receiver)) {
                applyListMutation(index, method, receiver, methodName, args, lineNo, line);
                return;
            }
            if (isMapReceiver(method, receiver)) {
                applyMapMutation(index, method, receiver, methodName, args, lineNo, line);
                return;
            }
            if (method.tainted.containsKey(receiver)) {
                continue;
            }
            if ("put".equals(methodName) && args.size() > 1) {
                String key = normalizeCollectionKey(args.get(0));
                if (StringUtils.hasText(key)) {
                    String collectionKey = collectionKey(method, receiver, key);
                    if (method.collectionKeyTaints.containsKey(collectionKey)) {
                        return;
                    }
                    TaintEvidence upstream = firstTaintedEvidence(index, method, args.get(1), lineNo);
                    if (upstream != null) {
                        method.collectionKeyTaints.put(collectionKey, upstream.propagate(
                                receiver + ".get(\"" + key + "\")",
                                method.file,
                                lineNo,
                                "map key write " + trimSnippet(line)));
                        index.recordCollectionPropagation(method.file, lineNo, receiver + "[" + key + "]");
                        return;
                    }
                }
            }
            String payload = collectionPayloadExpression(methodName, args);
            if (!StringUtils.hasText(payload)) {
                continue;
            }
            TaintEvidence upstream = firstTaintedEvidence(index, method, payload, lineNo);
            if (upstream == null) {
                continue;
            }
            method.tainted.put(receiver, upstream.propagate(
                    receiver,
                    method.file,
                    lineNo,
                    "collection write " + trimSnippet(line)));
            index.recordCollectionPropagation(method.file, lineNo, receiver);
            return;
        }
        String receiver = extractReceiverForInvocation(line, "remove");
        if (StringUtils.hasText(receiver) && isListReceiver(method, receiver)) {
            List<String> args = extractInvocationArgs(line, "remove");
            if (args != null && !args.isEmpty()) {
                applyListMutation(index, method, receiver, "remove", args, lineNo, line);
            }
        } else if (StringUtils.hasText(receiver) && isMapReceiver(method, receiver)) {
            List<String> args = extractInvocationArgs(line, "remove");
            if (args != null && !args.isEmpty()) {
                applyMapMutation(index, method, receiver, "remove", args, lineNo, line);
            }
        }
    }

    private boolean isListReceiver(MethodFrame method, String receiver) {
        if (method == null || !StringUtils.hasText(receiver)) {
            return false;
        }
        String concrete = method.variableConcreteTypes.get(receiver);
        String declared = method.variableTypes.get(receiver);
        return "List".equals(simpleTypeName(declared))
                || "ArrayList".equals(simpleTypeName(declared))
                || "LinkedList".equals(simpleTypeName(declared))
                || "List".equals(simpleTypeName(concrete))
                || "ArrayList".equals(simpleTypeName(concrete))
                || "LinkedList".equals(simpleTypeName(concrete))
                || method.listPointsTo.containsKey(receiver);
    }

    private boolean isMapReceiver(MethodFrame method, String receiver) {
        if (method == null || !StringUtils.hasText(receiver)) {
            return false;
        }
        return isMapType(method.variableConcreteTypes.get(receiver))
                || isMapType(method.variableTypes.get(receiver))
                || method.mapPointsTo.containsKey(receiver);
    }

    private boolean isArrayReceiver(MethodFrame method, String receiver) {
        return method != null && StringUtils.hasText(receiver)
                && (method.arrayVariables.contains(receiver)
                || method.arrayPointsTo.containsKey(receiver));
    }

    private void bindObjectAllocation(MethodFrame method,
                                      String variable,
                                      String concreteType,
                                      int lineNo) {
        if (method == null || !StringUtils.hasText(variable) || !StringUtils.hasText(concreteType)
                || isListType(concreteType) || isArrayType(concreteType)) {
            return;
        }
        String type = simpleTypeName(concreteType);
        if (!StringUtils.hasText(type)) {
            return;
        }
        Set<String> sites = method.objectPointsTo.get(variable);
        if (sites == null) {
            sites = new java.util.LinkedHashSet<String>();
            method.objectPointsTo.put(variable, sites);
        }
        String allocation = objectAllocationSite(method, type, lineNo);
        sites.clear();
        sites.add(allocation);
        Set<String> all = method.objectAllocationSites.get(type);
        if (all == null) {
            all = new java.util.LinkedHashSet<String>();
            method.objectAllocationSites.put(type, all);
        }
        all.add(allocation);
    }

    private void updateObjectPointsToAssignment(MethodFrame method,
                                                String lhs,
                                                String assignedValue) {
        if (method == null || !StringUtils.hasText(lhs) || !StringUtils.hasText(assignedValue)
                || method.arrayPointsTo.containsKey(lhs) || method.listPointsTo.containsKey(lhs)) {
            return;
        }
        String alias = stripJavaNoise(assignedValue).trim();
        if (alias.endsWith(";")) {
            alias = alias.substring(0, alias.length() - 1).trim();
        }
        Set<String> referenced = new java.util.LinkedHashSet<String>();
        if (Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]*").matcher(alias).matches()) {
            Set<String> direct = method.objectPointsTo.get(alias);
            if (direct != null) {
                referenced.addAll(direct);
            }
        } else {
            referenced.addAll(objectTargetsForConditionalExpression(method, alias));
        }
        if (referenced.isEmpty()) {
            return;
        }
        Set<String> targets = new java.util.LinkedHashSet<String>(referenced);
        if (!targets.isEmpty()) {
            method.objectPointsTo.put(lhs, targets);
            String concreteType = commonObjectAllocationType(targets);
            if (StringUtils.hasText(concreteType)) {
                method.variableConcreteTypes.put(lhs, concreteType);
            } else {
                method.variableConcreteTypes.remove(lhs);
            }
        }
    }

    private Set<String> objectTargetsForConditionalExpression(MethodFrame method, String expression) {
        if (method == null || !StringUtils.hasText(expression)) {
            return Collections.emptySet();
        }
        int question = expression.indexOf('?');
        int colon = question >= 0 ? expression.indexOf(':', question + 1) : -1;
        if (question < 0 || colon < 0) {
            return Collections.emptySet();
        }
        String onTrue = stripOuterParentheses(expression.substring(question + 1, colon).trim());
        String onFalse = stripOuterParentheses(expression.substring(colon + 1).trim());
        if (!Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]*").matcher(onTrue).matches()
                || !Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]*").matcher(onFalse).matches()) {
            return Collections.emptySet();
        }
        Set<String> trueTargets = method.objectPointsTo.get(onTrue);
        Set<String> falseTargets = method.objectPointsTo.get(onFalse);
        if (trueTargets == null || trueTargets.isEmpty() || falseTargets == null || falseTargets.isEmpty()) {
            return Collections.emptySet();
        }
        Set<String> targets = new java.util.LinkedHashSet<String>(trueTargets);
        targets.addAll(falseTargets);
        return targets;
    }

    private String commonObjectAllocationType(Set<String> allocationSites) {
        if (allocationSites == null || allocationSites.isEmpty()) {
            return null;
        }
        String commonType = null;
        for (String allocationSite : allocationSites) {
            if (!StringUtils.hasText(allocationSite)) {
                return null;
            }
            String type = objectAllocationType(allocationSite);
            if (!StringUtils.hasText(type)) {
                return null;
            }
            if (commonType == null) {
                commonType = type;
            } else if (!commonType.equals(type)) {
                return null;
            }
        }
        return commonType;
    }

    private String objectAllocationType(String allocationSite) {
        if (!StringUtils.hasText(allocationSite)) {
            return null;
        }
        int marker = allocationSite.indexOf("@object:");
        if (marker < 0) {
            return null;
        }
        String suffix = allocationSite.substring(marker + "@object:".length());
        int lineSeparator = suffix.lastIndexOf(':');
        String type = lineSeparator > 0 ? suffix.substring(0, lineSeparator) : suffix;
        return simpleTypeName(type);
    }

    private String objectAllocationSite(MethodFrame method, String type, int lineNo) {
        String owner = method != null && StringUtils.hasText(method.ownerName)
                ? method.ownerName : method != null ? method.className : "unknown";
        String name = method != null && StringUtils.hasText(method.methodName)
                ? method.methodName : "unknown";
        return owner + "#" + name + "@object:" + type + ":" + lineNo;
    }

    private boolean isArrayDeclaration(String line, String variable) {
        if (!StringUtils.hasText(line) || !StringUtils.hasText(variable)) {
            return false;
        }
        String normalized = stripJavaNoise(line);
        return Pattern.compile("\\b[A-Za-z_$][A-Za-z0-9_$.<>?]*(?:\\s*\\[\\s*\\]\\s*)+"
                        + Pattern.quote(variable) + "\\b")
                .matcher(normalized)
                .find()
                || normalized.matches(".*\\b" + Pattern.quote(variable) + "\\s*=\\s*new\\s+[^;]+\\[.*");
    }

    private void bindArrayAllocation(SemanticIndex index,
                                     MethodFrame method,
                                     String variable,
                                     int lineNo,
                                     String initializer,
                                     String line) {
        if (method == null || !StringUtils.hasText(variable)) {
            return;
        }
        String allocation = arrayAllocationSite(method, lineNo);
        Set<String> targets = new java.util.LinkedHashSet<String>();
        targets.add(allocation);
        method.arrayPointsTo.put(variable, targets);
        ListState state = new ListState();
        List<String> dimensions = arrayDimensionExpressions(line);
        if (!dimensions.isEmpty()) {
            Integer outerLength = parseConstantInteger(dimensions.get(0));
            if (outerLength != null && outerLength.intValue() >= 0) {
                state.setLengthRange(outerLength.intValue(), outerLength.intValue());
                for (int i = 0; i < outerLength.intValue(); i++) {
                    state.add(ListCell.unknown());
                }
            } else {
                state.setLengthRange(0, -1);
                state.markUnknownStructure("ARRAY_LENGTH_INCOMPLETE");
            }
            if (dimensions.size() > 1) {
                Map<String, ListState> rows = new LinkedHashMap<String, ListState>();
                Integer rowLength = parseConstantInteger(dimensions.get(1));
                for (int i = 0; outerLength != null && i < outerLength.intValue(); i++) {
                    ListState row = new ListState();
                    if (rowLength != null && rowLength.intValue() >= 0) {
                        row.setLengthRange(rowLength.intValue(), rowLength.intValue());
                        for (int j = 0; j < rowLength.intValue(); j++) {
                            row.add(ListCell.unknown());
                        }
                    } else {
                        row.setLengthRange(0, -1);
                        row.markUnknownStructure("ARRAY_LENGTH_INCOMPLETE");
                    }
                    rows.put(String.valueOf(i), row);
                }
                method.arrayNestedHeap.put(allocation, rows);
            }
        }
        if (StringUtils.hasText(initializer) && initializer.contains("{") && initializer.contains("}")) {
            String body = initializer.trim();
            if (body.endsWith(";")) {
                body = body.substring(0, body.length() - 1).trim();
            }
            int open = body.indexOf('{');
            int close = body.lastIndexOf('}');
            if (open >= 0 && close > open) {
                body = body.substring(open + 1, close);
                for (String element : splitArguments(body)) {
                    state.add(arrayCellForExpression(index, method, element, lineNo, line));
                }
            }
        }
        method.arrayHeap.put(allocation, state);
    }

    private List<String> arrayDimensionExpressions(String expression) {
        List<String> dimensions = new ArrayList<String>();
        if (!StringUtils.hasText(expression)) {
            return dimensions;
        }
        int newIndex = expression.indexOf("new ");
        if (newIndex < 0) {
            return dimensions;
        }
        java.util.regex.Matcher matcher = Pattern.compile("\\[([^\\]]*)\\]")
                .matcher(expression.substring(newIndex));
        while (matcher.find()) {
            dimensions.add(matcher.group(1).trim());
        }
        return dimensions;
    }

    private void updateArrayPointsToAssignment(SemanticIndex index,
                                               MethodFrame method,
                                               String lhs,
                                               String assignedValue,
                                               int lineNo,
                                               String line) {
        if (method == null || !StringUtils.hasText(lhs) || !StringUtils.hasText(assignedValue)) {
            return;
        }
        if (!method.arrayVariables.contains(lhs)
                && !method.arrayPointsTo.containsKey(lhs)
                && !isArrayDeclaration(line, lhs)) {
            return;
        }
        if (assignedValue.contains("{") && assignedValue.contains("}")) {
            bindArrayAllocation(index, method, lhs, lineNo, assignedValue, line);
            return;
        }
        Set<String> targets = new java.util.LinkedHashSet<String>();
        for (String identifier : extractIdentifiers(assignedValue)) {
            Set<String> referenced = method.arrayPointsTo.get(identifier);
            if (referenced != null) {
                targets.addAll(referenced);
            }
        }
        if (assignedValue.contains("new ") && assignedValue.contains("[")) {
            bindArrayAllocation(index, method, lhs, lineNo, assignedValue, line);
            return;
        }
        if (targets.isEmpty()) {
            method.arrayPointsTo.remove(lhs);
            return;
        }
        method.arrayPointsTo.put(lhs, targets);
    }

    private String arrayAllocationSite(MethodFrame method, int lineNo) {
        String owner = method != null && StringUtils.hasText(method.ownerName)
                ? method.ownerName : method != null ? method.className : "unknown";
        String name = method != null && StringUtils.hasText(method.methodName)
                ? method.methodName : "unknown";
        return owner + "#" + name + "@array:" + lineNo;
    }

    private String extractAssignedArrayReceiver(String line) {
        if (!StringUtils.hasText(line)) {
            return null;
        }
        int equals = findAssignmentOperator(line);
        if (equals < 0) {
            return null;
        }
        String left = line.substring(0, equals).trim();
        java.util.regex.Matcher matcher = Pattern.compile(
                "^([A-Za-z_$][A-Za-z0-9_$]*)(?:\\s*\\[\\s*[^\\]]+\\s*\\])+$")
                .matcher(left);
        return matcher.find() ? matcher.group(1) : null;
    }

    private String extractArrayIndex(String expression, String receiver) {
        if (!StringUtils.hasText(expression) || !StringUtils.hasText(receiver)) {
            return null;
        }
        List<String> indices = extractArrayIndices(expression, receiver);
        return indices.isEmpty() ? null : indices.get(0);
    }

    private List<String> extractArrayIndices(String expression, String receiver) {
        List<String> indices = new ArrayList<String>();
        if (!StringUtils.hasText(expression) || !StringUtils.hasText(receiver)) {
            return indices;
        }
        java.util.regex.Matcher matcher = Pattern.compile(
                "\\b" + Pattern.quote(receiver) + "((?:\\s*\\[[^\\]]+\\])+)")
                .matcher(expression);
        if (!matcher.find()) {
            return indices;
        }
        java.util.regex.Matcher indexMatcher = Pattern.compile("\\[\\s*([^\\]]+)\\s*\\]")
                .matcher(matcher.group(1));
        while (indexMatcher.find()) {
            indices.add(indexMatcher.group(1).trim());
        }
        return indices;
    }

    private void propagateArrayWrite(SemanticIndex index, MethodFrame method, int lineNo, String line) {
        String receiver = extractAssignedArrayReceiver(line);
        if (!StringUtils.hasText(receiver) || !isArrayReceiver(method, receiver)) {
            return;
        }
        String indexExpression = extractArrayIndex(line.substring(0, Math.max(0, findAssignmentOperator(line))), receiver);
        String value = extractAssignedValue(line);
        Integer indexValue = parseConstantInteger(indexExpression);
        Set<String> targets = method.arrayPointsTo.get(receiver);
        if (targets == null || targets.isEmpty()) {
            return;
        }
        boolean weakUpdate = targets.size() > 1;
        List<String> indices = extractArrayIndices(line.substring(0, Math.max(0, findAssignmentOperator(line))), receiver);
        if (indices.size() > 1) {
            propagateNestedArrayWrite(index, method, receiver, indices, value, lineNo, line, targets, weakUpdate);
            return;
        }
        for (String target : new java.util.LinkedHashSet<String>(targets)) {
            ListState state = method.arrayHeap.get(target);
            if (state == null) {
                state = new ListState();
                method.arrayHeap.put(target, state);
            }
            ListState before = state.copy();
            ListCell cell = arrayCellForExpression(index, method, value, lineNo, line);
            if (indexValue == null) {
                state.markUnknownStructure("ARRAY_INDEX_INCOMPLETE");
                if (cell != null && cell.kind == ListCell.TAINTED && cell.evidence != null) {
                    state.unknownEvidence = cell.evidence.withIncomplete("ARRAY_INDEX_INCOMPLETE");
                }
            } else {
                while (state.cells.size() <= indexValue.intValue()) {
                    state.add(ListCell.unknown());
                }
                state.set(indexValue.intValue(), cell);
            }
            if (weakUpdate) {
                method.arrayHeap.put(target, before.merge(state));
            }
        }
    }

    private void propagateNestedArrayWrite(SemanticIndex index,
                                           MethodFrame method,
                                           String receiver,
                                           List<String> indices,
                                           String value,
                                           int lineNo,
                                           String line,
                                           Set<String> targets,
                                           boolean weakUpdate) {
        Integer outer = parseConstantInteger(indices.get(0));
        Integer inner = parseConstantInteger(indices.get(1));
        ListCell cell = arrayCellForExpression(index, method, value, lineNo, line);
        for (String target : new java.util.LinkedHashSet<String>(targets)) {
            Map<String, ListState> rows = method.arrayNestedHeap.get(target);
            if (rows == null || outer == null || inner == null) {
                ListState state = method.arrayHeap.get(target);
                if (state == null) {
                    state = new ListState();
                    method.arrayHeap.put(target, state);
                }
                state.markUnknownStructure("ARRAY_INDEX_INCOMPLETE");
                if (cell != null && cell.evidence != null) {
                    state.unknownEvidence = cell.evidence.withIncomplete("ARRAY_INDEX_INCOMPLETE");
                }
                continue;
            }
            ListState row = rows.get(String.valueOf(outer.intValue()));
            if (row == null) {
                row = new ListState();
                row.markUnknownStructure("ARRAY_INDEX_INCOMPLETE");
                rows.put(String.valueOf(outer.intValue()), row);
            }
            ListState before = row.copy();
            while (row.cells.size() <= inner.intValue()) {
                row.add(ListCell.unknown());
            }
            row.set(inner.intValue(), cell);
            if (weakUpdate) {
                rows.put(String.valueOf(outer.intValue()), before.merge(row));
            }
        }
    }

    private void propagateSystemArrayCopy(SemanticIndex index,
                                          MethodFrame method,
                                          int lineNo,
                                          String line) {
        if (index == null || method == null || !StringUtils.hasText(line)
                || !line.contains("System.arraycopy(")) {
            return;
        }
        List<String> args = extractInvocationArgs(line, "arraycopy");
        if (args == null || args.size() < 5) {
            return;
        }
        String source = firstIdentifier(args.get(0));
        String destination = firstIdentifier(args.get(2));
        Integer sourcePos = parseConstantInteger(args.get(1));
        Integer destinationPos = parseConstantInteger(args.get(3));
        Integer length = parseConstantInteger(args.get(4));
        Set<String> sources = source != null ? method.arrayPointsTo.get(source) : null;
        Set<String> destinations = destination != null ? method.arrayPointsTo.get(destination) : null;
        if (sources == null || destinations == null || sources.isEmpty() || destinations.isEmpty()
                || sourcePos == null || destinationPos == null || length == null || length.intValue() < 0) {
            markArrayCopyIncomplete(method, destinations, firstTaintedEvidence(index, method, joinArguments(args, 0), lineNo));
            return;
        }
        boolean weak = sources.size() > 1 || destinations.size() > 1;
        for (String destinationTarget : new java.util.LinkedHashSet<String>(destinations)) {
            ListState destinationState = method.arrayHeap.get(destinationTarget);
            if (destinationState == null) {
                destinationState = new ListState();
                method.arrayHeap.put(destinationTarget, destinationState);
            }
            ListState before = destinationState.copy();
            for (int offset = 0; offset < length.intValue(); offset++) {
                ListCell copied = ListCell.unknown();
                for (String sourceTarget : new java.util.LinkedHashSet<String>(sources)) {
                    ListState sourceState = method.arrayHeap.get(sourceTarget);
                    ListRead read = sourceState != null
                            ? sourceState.read(Integer.valueOf(sourcePos.intValue() + offset))
                            : ListRead.unknown("ARRAY_COPY_INCOMPLETE");
                    if (read.evidence != null) {
                        TaintEvidence evidence = read.evidence.withOperation(
                                destination, "array_copy", source + "[" + (sourcePos.intValue() + offset) + "]",
                                method.file, lineNo, line);
                        copied = ListCell.tainted(evidence);
                    }
                }
                while (destinationState.cells.size() <= destinationPos.intValue() + offset) {
                    destinationState.add(ListCell.unknown());
                }
                destinationState.set(destinationPos.intValue() + offset, copied);
            }
            if (weak) {
                method.arrayHeap.put(destinationTarget, before.merge(destinationState));
            }
        }
    }

    private void markArrayCopyIncomplete(MethodFrame method,
                                         Set<String> destinations,
                                         TaintEvidence evidence) {
        if (method == null || destinations == null) {
            return;
        }
        for (String target : destinations) {
            ListState state = method.arrayHeap.get(target);
            if (state == null) {
                state = new ListState();
                method.arrayHeap.put(target, state);
            }
            state.markUnknownStructure("ARRAY_COPY_INCOMPLETE");
            if (evidence != null) {
                state.unknownEvidence = evidence.withIncomplete("ARRAY_COPY_INCOMPLETE");
            }
        }
    }

    private ListCell arrayCellForExpression(SemanticIndex index,
                                            MethodFrame method,
                                            String expression,
                                            int lineNo,
                                            String line) {
        TaintEvidence evidence = firstTaintedEvidence(index, method, expression, lineNo);
        if (evidence != null) {
            return ListCell.tainted(evidence.propagate(
                    "array element", method.file, lineNo,
                    "array write " + trimSnippet(line)));
        }
        String normalized = stripOuterParentheses(expression != null ? expression.trim() : "");
        if ((normalized.startsWith("\"") && normalized.endsWith("\""))
                || (normalized.startsWith("'") && normalized.endsWith("'"))
                || normalized.matches("-?\\d+(?:\\.\\d+)?[fFdDlL]?")) {
            return ListCell.clean();
        }
        return ListCell.clean();
    }

    private void applyUnknownArrayEscape(SemanticIndex index,
                                         MethodFrame method,
                                         int lineNo,
                                         String line) {
        if (index == null || method == null || method.controlFlow == null || !StringUtils.hasText(line)
                || looksLikeMethodDeclaration(stripJavaNoise(line).trim())) {
            return;
        }
        String methodName = extractInvocationMethodName(line);
        if (!StringUtils.hasText(methodName) || "arraycopy".equals(methodName)
                || isKnownMethodInvocation(index, method, line, lineNo)) {
            return;
        }
        List<String> args = extractInvocationArgs(line, methodName);
        if (args == null) {
            return;
        }
        Set<String> escapedTargets = new java.util.LinkedHashSet<String>();
        List<String> escapedVariables = new ArrayList<String>();
        for (String argument : args) {
            for (String identifier : extractIdentifiers(argument)) {
                Set<String> targets = method.arrayPointsTo.get(identifier);
                if (targets != null && !targets.isEmpty()) {
                    escapedTargets.addAll(targets);
                    if (!escapedVariables.contains(identifier)) {
                        escapedVariables.add(identifier);
                    }
                }
            }
        }
        if (escapedTargets.isEmpty()) {
            return;
        }
        TaintEvidence upstream = firstTaintedEvidence(index, method, joinArguments(args, 0), lineNo);
        if (upstream != null) {
            upstream = upstream.propagate(
                    "escaped array content", method.file, lineNo,
                    "unknown call may mutate array " + trimSnippet(line))
                    .withHeapOperation(escapedVariables, methodName, method.file, lineNo, line)
                    .withIncomplete("HEAP_ESCAPE_UNKNOWN");
        }
        for (String target : escapedTargets) {
            ListState state = method.arrayHeap.get(target);
            if (state == null) {
                state = new ListState();
                method.arrayHeap.put(target, state);
            }
            state.markEscaped(upstream, escapedVariables, methodName, method.file, lineNo, line);
        }
    }

    private void bindListAllocation(MethodFrame method, String variable, int lineNo) {
        if (method == null || !StringUtils.hasText(variable)) {
            return;
        }
        String allocation = listAllocationSite(method, lineNo);
        Set<String> targets = new java.util.LinkedHashSet<String>();
        targets.add(allocation);
        method.listPointsTo.put(variable, targets);
        if (!method.listHeap.containsKey(allocation)) {
            method.listHeap.put(allocation, new ListState());
        }
    }

    private void bindMapAllocation(MethodFrame method, String variable, int lineNo) {
        if (method == null || !StringUtils.hasText(variable)) {
            return;
        }
        String allocation = mapAllocationSite(method, lineNo);
        Set<String> targets = new java.util.LinkedHashSet<String>();
        targets.add(allocation);
        method.mapPointsTo.put(variable, targets);
        if (!method.mapHeap.containsKey(allocation)) {
            method.mapHeap.put(allocation, new MapState());
        }
    }

    private void bindOptionalAllocation(MethodFrame method, String variable, int lineNo) {
        if (method == null || !StringUtils.hasText(variable)) {
            return;
        }
        String allocation = optionalAllocationSite(method, lineNo);
        Set<String> targets = new java.util.LinkedHashSet<String>();
        targets.add(allocation);
        method.optionalPointsTo.put(variable, targets);
        if (!method.optionalHeap.containsKey(allocation)) {
            method.optionalHeap.put(allocation, new OptionalState());
        }
    }

    private String optionalAllocationSite(MethodFrame method, int lineNo) {
        String owner = method != null && StringUtils.hasText(method.ownerName)
                ? method.ownerName : method != null ? method.className : "unknown";
        String name = method != null && StringUtils.hasText(method.methodName)
                ? method.methodName : "unknown";
        return owner + "#" + name + "@optional:" + lineNo;
    }

    private boolean updateOptionalPointsToAssignment(SemanticIndex index,
                                                     MethodFrame method,
                                                     String lhs,
                                                     String assignedValue,
                                                     int lineNo,
                                                     String line) {
        if (method == null || !StringUtils.hasText(lhs) || !StringUtils.hasText(assignedValue)) {
            return false;
        }
        String operation = extractOptionalOperation(assignedValue);
        String receiver = StringUtils.hasText(operation)
                ? extractReceiverForInvocation(assignedValue, operation) : null;
        List<String> args = StringUtils.hasText(operation)
                ? extractInvocationArgs(assignedValue, operation) : null;
        if ("of".equals(operation) || "ofNullable".equals(operation) || "empty".equals(operation)) {
            String allocation = optionalAllocationSite(method, lineNo);
            Set<String> targets = new java.util.LinkedHashSet<String>();
            targets.add(allocation);
            method.optionalPointsTo.put(lhs, targets);
            OptionalState state = new OptionalState();
            if ("empty".equals(operation)) {
                state.presence = OptionalState.EMPTY;
                state.cell = ListCell.clean();
            } else {
                String value = args != null && !args.isEmpty() ? args.get(0) : null;
                ListCell cell = listCellForExpression(index, method, value, lineNo, line);
                state.cell = cell;
                state.presence = "of".equals(operation)
                        ? OptionalState.PRESENT : OptionalState.UNKNOWN;
                if ("ofNullable".equals(operation)) {
                    state.markUnknown("OPTIONAL_STATE_INCOMPLETE",
                            cell != null ? cell.evidence : null);
                }
            }
            method.optionalHeap.put(allocation, state);
            return true;
        }
        if (StringUtils.hasText(operation) && ("map".equals(operation)
                || "flatMap".equals(operation) || "filter".equals(operation))) {
            Set<String> sourceTargets = receiver != null ? method.optionalPointsTo.get(receiver) : null;
            String allocation = optionalAllocationSite(method, lineNo) + ":" + operation;
            Set<String> targets = new java.util.LinkedHashSet<String>();
            targets.add(allocation);
            OptionalState result = new OptionalState();
            result.markUnknown("OPTIONAL_STATE_INCOMPLETE", null);
            if (sourceTargets != null) {
                for (String source : sourceTargets) {
                    OptionalState sourceState = method.optionalHeap.get(source);
                    if (sourceState != null && sourceState.cell != null
                            && sourceState.cell.evidence != null && result.cell.evidence == null) {
                        result.cell = ListCell.tainted(sourceState.cell.evidence
                                .withIncomplete("OPTIONAL_STATE_INCOMPLETE"));
                    }
                }
            }
            method.optionalPointsTo.put(lhs, targets);
            method.optionalHeap.put(allocation, result);
            return true;
        }
        if ("get".equals(operation) || "orElse".equals(operation)) {
            return false;
        }
        Set<String> targets = new java.util.LinkedHashSet<String>();
        for (String identifier : extractIdentifiers(assignedValue)) {
            Set<String> referenced = method.optionalPointsTo.get(identifier);
            if (referenced != null) {
                targets.addAll(referenced);
            }
        }
        boolean optionalAssignment = method.optionalPointsTo.containsKey(lhs) || !targets.isEmpty()
                || isOptionalType(method.variableTypes.get(lhs));
        if (!optionalAssignment) {
            return false;
        }
        if (targets.isEmpty() && looksLikeMethodInvocation(assignedValue)) {
            String allocation = optionalAllocationSite(method, lineNo) + ":unknown-return";
            targets.add(allocation);
            OptionalState state = new OptionalState();
            state.markUnknown("OPTIONAL_STATE_INCOMPLETE", null);
            method.optionalHeap.put(allocation, state);
        }
        if (targets.isEmpty()) {
            method.optionalPointsTo.remove(lhs);
        } else {
            method.optionalPointsTo.put(lhs, targets);
        }
        return true;
    }

    private boolean isOptionalReceiver(MethodFrame method, String receiver) {
        return method != null && StringUtils.hasText(receiver)
                && (isOptionalType(method.variableTypes.get(receiver))
                || isOptionalType(method.variableConcreteTypes.get(receiver))
                || method.optionalPointsTo.containsKey(receiver));
    }

    private boolean isModeledOptionalRead(MethodFrame method, String expression) {
        if (method == null || !StringUtils.hasText(expression)) {
            return false;
        }
        String operation = extractOptionalOperation(expression);
        if (!"get".equals(operation) && !"orElse".equals(operation)) {
            return false;
        }
        return isOptionalReceiver(method, extractReceiverForInvocation(expression, operation));
    }

    private String extractOptionalOperation(String expression) {
        if (!StringUtils.hasText(expression)) {
            return null;
        }
        String[] operations = new String[]{"ofNullable", "orElse", "flatMap", "filter", "iterator",
                "map", "empty", "of", "get"};
        for (String operation : operations) {
            if (expression.contains("." + operation + "(")) {
                return operation;
            }
        }
        return extractInvocationMethodName(expression);
    }

    private void applyOptionalOperation(MethodFrame method, int lineNo, String line) {
        if (method == null || !StringUtils.hasText(line)) {
            return;
        }
        String operation = extractOptionalOperation(line);
        if (!"filter".equals(operation)) {
            return;
        }
        String receiver = extractReceiverForInvocation(line, operation);
        if (!isOptionalReceiver(method, receiver)) {
            return;
        }
        Set<String> targets = method.optionalPointsTo.get(receiver);
        if (targets == null) {
            return;
        }
        for (String target : targets) {
            OptionalState state = method.optionalHeap.get(target);
            if (state != null) {
                state.markUnknown("OPTIONAL_STATE_INCOMPLETE", state.cell != null ? state.cell.evidence : null);
            }
        }
    }

    private TaintEvidence resolveOptionalAccessTaint(MethodFrame method,
                                                      String variable,
                                                      String line,
                                                      Map<String, Set<String>> pointsTo,
                                                      Map<String, OptionalState> heap,
                                                      int lineNo) {
        if (method == null || !StringUtils.hasText(variable) || !StringUtils.hasText(line)) {
            return null;
        }
        String operation = extractOptionalOperation(line);
        if (!"get".equals(operation) && !"orElse".equals(operation)) {
            return null;
        }
        String receiver = extractReceiverForInvocation(line, operation);
        if (!StringUtils.hasText(receiver) || !receiver.equals(variable)) {
            return null;
        }
        Set<String> targets = pointsTo != null ? pointsTo.get(receiver) : null;
        if (targets == null || targets.isEmpty()) {
            return null;
        }
        List<String> args = extractInvocationArgs(line, operation);
        TaintEvidence evidence = null;
        String incompleteReason = targets.size() > 1 ? "HEAP_POINTS_TO_INCOMPLETE" : null;
        for (String target : targets) {
            OptionalState state = heap != null ? heap.get(target) : null;
            OptionalRead read = state != null
                    ? state.read(operation, args, method, this, lineNo, line)
                    : OptionalRead.unknown("OPTIONAL_STATE_INCOMPLETE");
            if (evidence == null && read.evidence != null) {
                evidence = read.evidence;
            }
            if (!StringUtils.hasText(incompleteReason) && StringUtils.hasText(read.incompleteReason)) {
                incompleteReason = read.incompleteReason;
            }
        }
        if (evidence == null) {
            return null;
        }
        TaintEvidence access = evidence.withOperation(
                receiver, "get".equals(operation) ? "optional_get" : "optional_orElse",
                args != null && !args.isEmpty() ? args.get(0) : null,
                method.file, lineNo, line);
        return StringUtils.hasText(incompleteReason)
                ? access.withIncomplete(incompleteReason) : access;
    }

    private void updateMapPointsToAssignment(MethodFrame method,
                                             String lhs,
                                             String assignedValue,
                                             int lineNo) {
        if (method == null || !StringUtils.hasText(lhs) || !StringUtils.hasText(assignedValue)) {
            return;
        }
        String newType = inferNewExpressionType(assignedValue);
        if (StringUtils.hasText(newType) && isMapType(newType)) {
            bindMapAllocation(method, lhs, lineNo);
            return;
        }
        Set<String> targets = new java.util.LinkedHashSet<String>();
        for (String identifier : extractIdentifiers(assignedValue)) {
            Set<String> referenced = method.mapPointsTo.get(identifier);
            if (referenced != null) {
                targets.addAll(referenced);
            }
        }
        boolean invocationExpression = looksLikeMethodInvocation(assignedValue);
        boolean mapAssignment = isMapReceiver(method, lhs) || !targets.isEmpty();
        if (!mapAssignment) {
            return;
        }
        if (invocationExpression && targets.isEmpty()) {
            String unknownReturn = mapAllocationSite(method, lineNo);
            targets.add(unknownReturn);
            MapState state = method.mapHeap.get(unknownReturn);
            if (state == null) {
                state = new MapState();
                method.mapHeap.put(unknownReturn, state);
            }
            state.markUnknownStructure("HEAP_ESCAPE_UNKNOWN");
        }
        if (!targets.isEmpty()) {
            method.mapPointsTo.put(lhs, targets);
        }
    }

    private String mapAllocationSite(MethodFrame method, int lineNo) {
        String owner = method != null && StringUtils.hasText(method.ownerName)
                ? method.ownerName : method != null ? method.className : "unknown";
        String name = method != null && StringUtils.hasText(method.methodName)
                ? method.methodName : "unknown";
        return owner + "#" + name + "@map:" + lineNo;
    }

    private void applyMapMutation(SemanticIndex index,
                                  MethodFrame method,
                                  String receiver,
                                  String methodName,
                                  List<String> args,
                                  int lineNo,
                                  String line) {
        if (method == null || !StringUtils.hasText(receiver)) {
            return;
        }
        Set<String> targets = method.mapPointsTo.get(receiver);
        if (targets == null || targets.isEmpty()) {
            bindMapAllocation(method, receiver, lineNo);
            targets = method.mapPointsTo.get(receiver);
        }
        boolean weakUpdate = targets != null && targets.size() > 1;
        for (String target : new java.util.LinkedHashSet<String>(targets)) {
            MapState state = method.mapHeap.get(target);
            if (state == null) {
                state = new MapState();
                method.mapHeap.put(target, state);
            }
            MapState before = state.copy();
            if ("clear".equals(methodName)) {
                state.clear();
            } else if ("remove".equals(methodName)) {
                String key = args != null && !args.isEmpty()
                        ? normalizeCollectionKey(args.get(0)) : null;
                if (key == null) {
                    state.markUnknownKey(firstTaintedEvidence(index, method,
                            joinArguments(args, 0), lineNo));
                } else {
                    state.remove(key);
                }
            } else if ("put".equals(methodName)) {
                String key = args != null && !args.isEmpty()
                        ? normalizeCollectionKey(args.get(0)) : null;
                ListCell cell = args != null && args.size() > 1
                        ? listCellForExpression(index, method, joinArguments(args, 1), lineNo, line)
                        : ListCell.unknown();
                if (key == null) {
                    state.markUnknownKey(cell != null && cell.evidence != null
                            ? cell.evidence.withIncomplete("MAP_KEY_INCOMPLETE") : null);
                } else {
                    state.put(key, cell);
                    if (cell != null && cell.evidence != null) {
                        index.recordCollectionPropagation(method.file, lineNo,
                                receiver + "[" + key + "]");
                    }
                }
            }
            if (weakUpdate) {
                method.mapHeap.put(target, before.merge(state));
            }
        }
    }

    private void applyUnknownMapEscape(SemanticIndex index,
                                       MethodFrame method,
                                       int lineNo,
                                       String line) {
        if (index == null || method == null || method.controlFlow == null || !StringUtils.hasText(line)
                || looksLikeMethodDeclaration(stripJavaNoise(line).trim())) {
            return;
        }
        String methodName = extractInvocationMethodName(line);
        if (!StringUtils.hasText(methodName) || isModeledMapOperation(methodName)
                || isKnownMethodInvocation(index, method, line, lineNo)) {
            return;
        }
        List<String> args = extractInvocationArgs(line, methodName);
        if (args == null) {
            return;
        }
        for (String argument : args) {
            for (String identifier : extractIdentifiers(argument)) {
                Set<String> targets = method.mapPointsTo.get(identifier);
                if (targets == null) {
                    continue;
                }
                TaintEvidence upstream = firstTaintedEvidence(index, method, argument, lineNo);
                if (upstream != null) {
                    upstream = upstream.withHeapOperation(
                            Collections.singletonList(identifier), methodName,
                            method.file, lineNo, line).withIncomplete("HEAP_ESCAPE_UNKNOWN");
                }
                for (String target : targets) {
                    MapState state = method.mapHeap.get(target);
                    if (state == null) {
                        state = new MapState();
                        method.mapHeap.put(target, state);
                    }
                    state.markEscaped(upstream);
                }
            }
        }
    }

    private void updateListPointsToAssignment(SemanticIndex index,
                                              MethodFrame method,
                                              String lhs,
                                              String assignedValue,
                                              int lineNo,
                                              String line) {
        if (method == null || !StringUtils.hasText(lhs) || !StringUtils.hasText(assignedValue)) {
            return;
        }
        String newType = inferNewExpressionType(assignedValue);
        if (StringUtils.hasText(newType) && isListType(newType)) {
            if (!method.listPointsTo.containsKey(lhs)) {
                bindListAllocation(method, lhs, lineNo);
            }
            return;
        }

        Set<String> targets = listTargetsInExpression(method, assignedValue);
        boolean invocationExpression = looksLikeMethodInvocation(assignedValue);
        boolean listAssignment = isListReceiver(method, lhs)
                || (!targets.isEmpty() && !invocationExpression);
        if (!listAssignment) {
            return;
        }
        if (invocationExpression) {
            String invokedName = extractInvocationMethodName(assignedValue);
            boolean known = method.controlFlow != null
                    && isKnownMethodInvocation(index, method, assignedValue, lineNo);
            if (!known && !isModeledListOperation(invokedName)) {
                String unknownReturn = listAllocationSite(method, lineNo) + ":unknown-return";
                targets.add(unknownReturn);
                ListState state = method.listHeap.get(unknownReturn);
                if (state == null) {
                    state = new ListState();
                    method.listHeap.put(unknownReturn, state);
                }
                state.markUnknownStructure("HEAP_ESCAPE_UNKNOWN");
            }
        }
        if (targets.isEmpty()) {
            method.listPointsTo.remove(lhs);
            return;
        }
        method.listPointsTo.put(lhs, targets);
    }

    private Set<String> listTargetsInExpression(MethodFrame method, String expression) {
        Set<String> targets = new java.util.LinkedHashSet<String>();
        if (method == null || !StringUtils.hasText(expression)) {
            return targets;
        }
        for (String identifier : extractIdentifiers(expression)) {
            Set<String> referenced = method.listPointsTo.get(identifier);
            if (referenced != null) {
                targets.addAll(referenced);
            }
        }
        return targets;
    }

    private String listAllocationSite(MethodFrame method, int lineNo) {
        String owner = method != null && StringUtils.hasText(method.ownerName)
                ? method.ownerName : method != null ? method.className : "unknown";
        String name = method != null && StringUtils.hasText(method.methodName)
                ? method.methodName : "unknown";
        return owner + "#" + name + "@" + lineNo;
    }

    private boolean isModeledListOperation(String methodName) {
        return "add".equals(methodName) || "offer".equals(methodName)
                || "set".equals(methodName) || "remove".equals(methodName)
                || "clear".equals(methodName) || "get".equals(methodName)
                || "subList".equals(methodName) || "iterator".equals(methodName)
                || "toArray".equals(methodName);
    }

    private boolean isModeledMapOperation(String methodName) {
        return "put".equals(methodName) || "get".equals(methodName)
                || "remove".equals(methodName) || "clear".equals(methodName)
                || "containsKey".equals(methodName);
    }

    private boolean bindListViewAssignment(SemanticIndex index,
                                           MethodFrame method,
                                           String lhs,
                                           String assignedValue,
                                           int lineNo,
                                           String line) {
        if (method == null || !StringUtils.hasText(lhs) || !StringUtils.hasText(assignedValue)) {
            return false;
        }
        String operation = extractInvocationMethodName(assignedValue);
        if (!"subList".equals(operation)) {
            return false;
        }
        String receiver = extractReceiverForInvocation(assignedValue, operation);
        List<String> args = extractInvocationArgs(assignedValue, operation);
        Set<String> targets = receiver != null ? method.listPointsTo.get(receiver) : null;
        if (targets == null || targets.isEmpty() || args == null || args.size() < 2) {
            return false;
        }
        method.listPointsTo.put(lhs, new java.util.LinkedHashSet<String>(targets));
        Integer from = parseConstantInteger(args.get(0));
        Integer to = parseConstantInteger(args.get(1));
        Integer parentOffset = method.listViewOffsets.get(receiver);
        Integer parentLength = method.listViewLengths.get(receiver);
        if (from != null && to != null && from.intValue() >= 0 && to.intValue() >= from.intValue()
                && (parentLength == null || parentLength.intValue() < 0 || to.intValue() <= parentLength.intValue())
                && (parentOffset == null || parentOffset.intValue() >= 0)) {
            method.listViewOffsets.put(lhs, (parentOffset != null ? parentOffset.intValue() : 0) + from.intValue());
            method.listViewLengths.put(lhs, to.intValue() - from.intValue());
        } else {
            method.listViewOffsets.put(lhs, Integer.valueOf(-1));
            method.listViewLengths.put(lhs, Integer.valueOf(-1));
        }
        return true;
    }

    private boolean bindIteratorAssignment(MethodFrame method,
                                           String lhs,
                                           String assignedValue) {
        if (method == null || !StringUtils.hasText(lhs) || !StringUtils.hasText(assignedValue)
                || !"iterator".equals(extractInvocationMethodName(assignedValue))) {
            return false;
        }
        String receiver = extractReceiverForInvocation(assignedValue, "iterator");
        Set<String> targets = receiver != null ? method.listPointsTo.get(receiver) : null;
        if (targets == null || targets.isEmpty()) {
            return false;
        }
        IteratorState state = new IteratorState(targets);
        if (targets.size() > 1) {
            state.incomplete = true;
        }
        method.iteratorStates.put(lhs, state);
        return true;
    }

    private boolean bindArrayFromList(SemanticIndex index,
                                      MethodFrame method,
                                      String lhs,
                                      String assignedValue,
                                      int lineNo,
                                      String line) {
        if (method == null || !StringUtils.hasText(lhs) || !StringUtils.hasText(assignedValue)
                || !"toArray".equals(extractInvocationMethodName(assignedValue))) {
            return false;
        }
        String receiver = extractReceiverForInvocation(assignedValue, "toArray");
        Set<String> targets = receiver != null ? method.listPointsTo.get(receiver) : null;
        if (targets == null || targets.isEmpty()) {
            return false;
        }
        String allocation = arrayAllocationSite(method, lineNo) + ":from-list";
        Set<String> arrayTargets = new java.util.LinkedHashSet<String>();
        arrayTargets.add(allocation);
        method.arrayPointsTo.put(lhs, arrayTargets);
        ListState result = new ListState();
        for (String target : targets) {
            ListState state = method.listHeap.get(target);
            if (state == null) {
                result.markUnknownStructure("HEAP_POINTS_TO_INCOMPLETE");
            } else {
                result = result.cells.isEmpty() && !result.unknownStructure
                        ? state.copy() : result.merge(state);
            }
        }
        if (targets.size() > 1) {
            result.markUnknownStructure("HEAP_POINTS_TO_INCOMPLETE");
        }
        method.arrayHeap.put(allocation, result);
        return true;
    }

    private void applyUnknownListEscape(SemanticIndex index,
                                        MethodFrame method,
                                        int lineNo,
                                        String line) {
        if (index == null || method == null || method.controlFlow == null || !StringUtils.hasText(line)
                || looksLikeMethodDeclaration(stripJavaNoise(line).trim())) {
            return;
        }
        String methodName = extractInvocationMethodName(line);
        if (!StringUtils.hasText(methodName) || isModeledListOperation(methodName)
                || isKnownMethodInvocation(index, method, line, lineNo)) {
            return;
        }
        List<String> args = extractInvocationArgs(line, methodName);
        if (args == null) {
            return;
        }
        Set<String> escapedTargets = new java.util.LinkedHashSet<String>();
        List<String> escapedVariables = new ArrayList<String>();
        for (String argument : args) {
            for (String identifier : extractIdentifiers(argument)) {
                Set<String> targets = method.listPointsTo.get(identifier);
                if (targets != null && !targets.isEmpty()) {
                    escapedTargets.addAll(targets);
                    if (!escapedVariables.contains(identifier)) {
                        escapedVariables.add(identifier);
                    }
                }
            }
        }
        String lhs = extractAssignedVariable(line);
        String concreteAssignedType = inferNewExpressionType(line);
        if (StringUtils.hasText(lhs) && method.listPointsTo.containsKey(lhs)
                && !(StringUtils.hasText(concreteAssignedType) && isListType(concreteAssignedType))) {
            escapedTargets.addAll(method.listPointsTo.get(lhs));
            if (!escapedVariables.contains(lhs)) {
                escapedVariables.add(lhs);
            }
        }
        if (escapedTargets.isEmpty()) {
            return;
        }
        TaintEvidence upstream = firstTaintedEvidence(index, method, joinArguments(args, 0), lineNo);
        if (upstream == null && StringUtils.hasText(lhs)) {
            upstream = method.tainted.get(lhs);
        }
        if (upstream != null) {
            upstream = upstream.propagate(
                    "escaped list content", method.file, lineNo,
                    "unknown call may mutate list " + trimSnippet(line))
                    .withHeapOperation(escapedVariables, methodName, method.file, lineNo, line)
                    .withIncomplete("HEAP_ESCAPE_UNKNOWN");
        }
        for (String target : escapedTargets) {
            ListState state = method.listHeap.get(target);
            if (state == null) {
                state = new ListState();
                method.listHeap.put(target, state);
            }
            state.markEscaped(upstream, escapedVariables, methodName, method.file, lineNo, line);
        }
    }

    private void applyListMutation(SemanticIndex index,
                                   MethodFrame method,
                                   String receiver,
                                   String methodName,
                                   List<String> args,
                                   int lineNo,
                                   String line) {
        if (method == null || !StringUtils.hasText(receiver)) {
            return;
        }
        Set<String> targets = method.listPointsTo.get(receiver);
        if (targets == null || targets.isEmpty()) {
            String allocation = listAllocationSite(method, lineNo) + ":implicit";
            targets = new java.util.LinkedHashSet<String>();
            targets.add(allocation);
            method.listPointsTo.put(receiver, targets);
            method.listHeap.put(allocation, new ListState());
        }
        boolean weakUpdate = targets.size() > 1;
        Integer viewOffset = method.listViewOffsets.get(receiver);
        Integer viewLength = method.listViewLengths.get(receiver);
        if ("clear".equals(methodName) && viewOffset != null) {
            for (String target : new java.util.LinkedHashSet<String>(targets)) {
                ListState state = method.listHeap.get(target);
                if (state == null || viewOffset.intValue() < 0 || viewLength == null
                        || viewLength.intValue() < 0) {
                    if (state != null) {
                        state.markUnknownStructure("COLLECTION_VIEW_INCOMPLETE");
                    }
                    continue;
                }
                state.removeRange(viewOffset.intValue(), viewLength.intValue());
            }
            return;
        }
        List<String> effectiveArgs = mapListViewMutationArguments(method, receiver, methodName, args);
        for (String target : new java.util.LinkedHashSet<String>(targets)) {
            ListState state = method.listHeap.get(target);
            if (state == null) {
                state = new ListState();
                method.listHeap.put(target, state);
            }
            ListState before = state.copy();
            applyListMutationToState(index, method, receiver, methodName,
                    effectiveArgs, lineNo, line, state);
            if (weakUpdate) {
                method.listHeap.put(target, before.merge(state));
            }
        }
    }

    private List<String> mapListViewMutationArguments(MethodFrame method,
                                                      String receiver,
                                                      String operation,
                                                      List<String> arguments) {
        if (method == null || !StringUtils.hasText(receiver)
                || !method.listViewOffsets.containsKey(receiver)) {
            return arguments;
        }
        Integer offset = method.listViewOffsets.get(receiver);
        if (offset == null || offset.intValue() < 0) {
            return Collections.emptyList();
        }
        List<String> mapped = arguments != null
                ? new ArrayList<String>(arguments) : new ArrayList<String>();
        if (("set".equals(operation) || "remove".equals(operation)) && !mapped.isEmpty()) {
            Integer index = parseConstantInteger(mapped.get(0));
            if (index == null) {
                return Collections.emptyList();
            }
            mapped.set(0, String.valueOf(offset.intValue() + index.intValue()));
        } else if (("add".equals(operation) || "offer".equals(operation)) && mapped.size() > 1) {
            Integer index = parseConstantInteger(mapped.get(0));
            if (index == null) {
                return Collections.emptyList();
            }
            mapped.set(0, String.valueOf(offset.intValue() + index.intValue()));
        }
        return mapped;
    }

    private void applyListMutationToTargets(SemanticIndex index,
                                            MethodFrame method,
                                            String receiver,
                                            String methodName,
                                            List<String> args,
                                            int lineNo,
                                            String line) {
        if (method == null || !StringUtils.hasText(receiver)) {
            return;
        }
        Set<String> targets = method.listPointsTo.get(receiver);
        if (targets == null || targets.isEmpty()) {
            return;
        }
        boolean weakUpdate = targets.size() > 1;
        for (String target : new java.util.LinkedHashSet<String>(targets)) {
            ListState state = method.listHeap.get(target);
            if (state == null) {
                state = new ListState();
                method.listHeap.put(target, state);
            }
            ListState before = state.copy();
            applyListMutationToState(index, method, receiver, methodName, args, lineNo, line, state);
            if (weakUpdate) {
                method.listHeap.put(target, before.merge(state));
            }
        }
    }

    private void applyListMutationToState(SemanticIndex index,
                                          MethodFrame method,
                                          String receiver,
                                          String methodName,
                                          List<String> args,
                                          int lineNo,
                                          String line,
                                          ListState state) {
        if (state == null) {
            return;
        }
        if ("clear".equals(methodName)) {
            state.clear();
            return;
        }
        if ("remove".equals(methodName)) {
            if (args == null || args.isEmpty()) {
                state.markUnknownStructure("COLLECTION_INDEX_INCOMPLETE");
                return;
            }
            Integer indexValue = parseConstantInteger(args.get(0));
            if (indexValue == null) {
                state.markUnknownStructure("COLLECTION_INDEX_INCOMPLETE");
                return;
            }
            state.remove(indexValue.intValue());
            state.annotateTaintedCells(receiver, methodName, args.get(0), method.file, lineNo, line);
            return;
        }
        if ("set".equals(methodName)) {
            if (args.size() < 2) {
                state.markUnknownStructure("COLLECTION_INDEX_INCOMPLETE");
                return;
            }
            Integer indexValue = parseConstantInteger(args.get(0));
            ListCell cell = listCellForExpression(index, method, args.get(1), lineNo, line);
            if (indexValue == null) {
                state.markUnknownStructure("COLLECTION_INDEX_INCOMPLETE");
            } else {
                state.set(indexValue.intValue(), cell != null
                        ? cell.withOperation(receiver, methodName, args.get(0), method.file, lineNo, line)
                        : null);
            }
            if (cell != null && cell.evidence != null) {
                index.recordCollectionPropagation(method.file, lineNo, receiver + "[set]");
            }
            return;
        }
        ListCell cell = listCellForExpression(index, method, collectionPayloadExpression(methodName, args), lineNo, line);
        if ("add".equals(methodName) || "offer".equals(methodName)) {
            state.add(cell != null
                    ? cell.withOperation(receiver, methodName, String.valueOf(state.cells.size()),
                    method.file, lineNo, line)
                    : ListCell.unknown());
            if (cell != null && cell.evidence != null) {
                index.recordCollectionPropagation(method.file, lineNo, receiver + "[append]");
            }
        }
    }

    private ListCell listCellForExpression(SemanticIndex index,
                                           MethodFrame method,
                                           String expression,
                                           int lineNo,
                                           String line) {
        if (!StringUtils.hasText(expression)) {
            return ListCell.unknown();
        }
        TaintEvidence evidence = firstTaintedEvidence(index, method, expression, lineNo);
        if (evidence != null) {
            return ListCell.tainted(evidence.propagate(
                    "list element",
                    method.file,
                    lineNo,
                    "list write " + trimSnippet(line)));
        }
        String normalized = stripOuterParentheses(expression.trim());
        if ((normalized.startsWith("\"") && normalized.endsWith("\""))
                || (normalized.startsWith("'") && normalized.endsWith("'"))
                || normalized.matches("-?\\d+(?:\\.\\d+)?[fFdDlL]?")) {
            return ListCell.clean();
        }
        return ListCell.clean();
    }

    private Integer parseConstantInteger(String expression) {
        if (!StringUtils.hasText(expression)) {
            return null;
        }
        String value = stripOuterParentheses(expression.trim());
        if (!value.matches("-?\\d+")) {
            return null;
        }
        try {
            return Integer.valueOf(value);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private String collectionPayloadExpression(String methodName, List<String> args) {
        if (args == null || args.isEmpty()) {
            return null;
        }
        if (("put".equals(methodName) || "set".equals(methodName)) && args.size() > 1) {
            return joinArguments(args, 1);
        }
        return joinArguments(args, 0);
    }

    private String normalizeCollectionKey(String expression) {
        if (!StringUtils.hasText(expression)) {
            return null;
        }
        String trimmed = stripOuterParentheses(expression.trim());
        if (trimmed.startsWith("\"") && trimmed.endsWith("\"") && trimmed.length() >= 2) {
            return trimmed.substring(1, trimmed.length() - 1);
        }
        if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length() >= 2) {
            return trimmed.substring(1, trimmed.length() - 1);
        }
        return null;
    }

    private String collectionKey(MethodFrame method, String receiver, String key) {
        String owner = method != null && StringUtils.hasText(method.className) ? method.className : method.file;
        return owner + "#" + receiver + "[" + key + "]";
    }

    private String joinArguments(List<String> args, int start) {
        if (args == null || start >= args.size()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = Math.max(0, start); i < args.size(); i++) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(args.get(i));
        }
        return sb.toString();
    }

    private TaintEvidence resolveTaintEvidence(SemanticIndex index,
                                               MethodFrame method,
                                               String variable,
                                               String line,
                                               int lineNo) {
        if (method == null || !StringUtils.hasText(variable)) {
            return null;
        }
        TaintEvidence array = resolveArrayAccessTaint(method, variable, line, lineNo);
        if (array != null) {
            return array;
        }
        TaintEvidence collection = resolveCollectionAccessTaint(method, variable, line, lineNo);
        if (collection != null) {
            return collection;
        }
        TaintEvidence optional = resolveOptionalAccessTaint(
                method, variable, line, method.optionalPointsTo, method.optionalHeap, lineNo);
        if (optional != null) {
            return optional;
        }
        TaintEvidence local = method.tainted.get(variable);
        if (local != null) {
            return local;
        }
        if (index == null) {
            return null;
        }
        boolean explicitFieldAccess = line != null && line.contains("this." + variable);
        boolean knownField = method.fieldTypes.containsKey(variable) && !isLocalDeclaredAtOrBefore(method, variable, lineNo);
        if (!explicitFieldAccess && !knownField) {
            return null;
        }
        TaintEvidence field = index.fieldTaints.get(fieldKey(method, variable));
        return index.ambiguousFieldKeys.contains(fieldKey(method, variable)) && field != null
                ? field.withIncomplete("HEAP_POINTS_TO_INCOMPLETE") : field;
    }

    private boolean evidenceAvailableAt(TaintEvidence evidence, MethodFrame method, int lineNo) {
        if (evidence == null) {
            return false;
        }
        if (method.file.equals(evidence.sourceFile)
                && evidence.sourceLine >= method.startLine
                && evidence.sourceLine <= method.endLine
                && evidence.sourceLine > lineNo) {
            return false;
        }
        for (Map<String, Object> step : evidence.propagationSteps) {
            int stepLine = number(step.get("line"), 0);
            if (method.file.equals(text(step.get("file")))
                    && stepLine >= method.startLine
                    && stepLine <= method.endLine
                    && stepLine > lineNo) {
                return false;
            }
        }
        return true;
    }

    private TaintEvidence resolveTaintEvidenceAt(SemanticIndex index,
                                                 MethodFrame method,
                                                 String variable,
                                                 String line,
                                                 int lineNo) {
        if (method == null || !StringUtils.hasText(variable)) {
            return null;
        }
        Map<String, TaintEvidence> taints = method.taintSnapshots.get(lineNo);
        Map<String, TaintEvidence> collectionTaints = method.collectionTaintSnapshots.get(lineNo);
        Map<String, Set<String>> listPointsTo = method.listPointsToSnapshots.get(lineNo);
        Map<String, ListState> listHeap = method.listHeapSnapshots.get(lineNo);
        Map<String, Set<String>> arrayPointsTo = method.arrayPointsToSnapshots.get(lineNo);
        Map<String, ListState> arrayHeap = method.arrayHeapSnapshots.get(lineNo);
        Map<String, Map<String, ListState>> arrayNestedHeap = method.arrayNestedHeapSnapshots.get(lineNo);
        Map<String, Set<String>> mapPointsTo = method.mapPointsToSnapshots.get(lineNo);
        Map<String, MapState> mapHeap = method.mapHeapSnapshots.get(lineNo);
        Map<String, Set<String>> optionalPointsTo = method.optionalPointsToSnapshots.get(lineNo);
        Map<String, OptionalState> optionalHeap = method.optionalHeapSnapshots.get(lineNo);
        TaintEvidence array = resolveArrayAccessTaint(
                method, variable, line, arrayPointsTo, arrayHeap, arrayNestedHeap, lineNo);
        if (array != null) {
            return array;
        }
        TaintEvidence collection = resolveCollectionAccessTaint(
                method, variable, line, collectionTaints, taints, listPointsTo, listHeap,
                mapPointsTo, mapHeap, lineNo);
        if (collection != null) {
            return collection;
        }
        TaintEvidence optional = resolveOptionalAccessTaint(
                method, variable, line, optionalPointsTo, optionalHeap, lineNo);
        if (optional != null) {
            return optional;
        }
        TaintEvidence local = taints != null ? taints.get(variable) : null;
        if (local != null) {
            return local;
        }
        if (index == null) {
            return null;
        }
        boolean explicitFieldAccess = line != null && line.contains("this." + variable);
        boolean knownField = method.fieldTypes.containsKey(variable) && !isLocalDeclaredAtOrBefore(method, variable, lineNo);
        if (!explicitFieldAccess && !knownField) {
            return null;
        }
        String key = fieldKey(method, variable);
        TaintEvidence field = index.fieldTaints.get(key);
        if (field != null && index.ambiguousFieldKeys.contains(key)) {
            field = field.withIncomplete("HEAP_POINTS_TO_INCOMPLETE");
        }
        return evidenceAvailableAt(field, method, lineNo) ? field : null;
    }

    private TaintEvidence resolveArrayAccessTaint(MethodFrame method,
                                                  String variable,
                                                  String line,
                                                  int lineNo) {
        return resolveArrayAccessTaint(method, variable, line,
                method != null ? method.arrayPointsTo : null,
                method != null ? method.arrayHeap : null,
                method != null ? method.arrayNestedHeap : null, lineNo);
    }

    private TaintEvidence resolveArrayAccessTaint(MethodFrame method,
                                                  String variable,
                                                  String line,
                                                  Map<String, Set<String>> pointsTo,
                                                  Map<String, ListState> heap,
                                                  Map<String, Map<String, ListState>> nestedHeap,
                                                  int lineNo) {
        if (method == null || !StringUtils.hasText(variable) || !StringUtils.hasText(line)
                || !isArrayReceiver(method, variable)) {
            return null;
        }
        List<String> indices = extractArrayIndices(line, variable);
        if (indices.isEmpty()) {
            return null;
        }
        String indexExpression = String.join(",", indices);
        Integer indexValue = parseConstantInteger(indices.get(0));
        Integer nestedIndex = indices.size() > 1 ? parseConstantInteger(indices.get(1)) : null;
        Set<String> targets = pointsTo != null ? pointsTo.get(variable) : null;
        if (targets == null || targets.isEmpty()) {
            return null;
        }
        TaintEvidence evidence = null;
        String incompleteReason = targets.size() > 1 ? "HEAP_POINTS_TO_INCOMPLETE" : null;
        for (String target : targets) {
            Integer readIndex = indexValue;
            ListState state = heap != null ? heap.get(target) : null;
            if (nestedIndex != null && indices.size() > 1 && nestedHeap != null) {
                Map<String, ListState> rows = nestedHeap.get(target);
                state = rows != null ? rows.get(String.valueOf(indexValue)) : null;
                readIndex = nestedIndex;
            }
            ListRead read = state != null
                    ? state.read(readIndex)
                    : ListRead.unknown("HEAP_POINTS_TO_INCOMPLETE");
            if (evidence == null && read.evidence != null) {
                evidence = read.evidence;
            }
            if (StringUtils.hasText(read.incompleteReason)) {
                incompleteReason = "COLLECTION_INDEX_INCOMPLETE".equals(read.incompleteReason)
                        ? "ARRAY_INDEX_INCOMPLETE"
                        : "ARRAY_INDEX_INCOMPLETE".equals(read.incompleteReason)
                        ? read.incompleteReason
                        : StringUtils.hasText(incompleteReason) ? incompleteReason : read.incompleteReason;
            }
        }
        if (evidence == null) {
            return null;
        }
        TaintEvidence access = evidence.withOperation(
                variable, "array_read", indexExpression, method.file, lineNo, line);
        return StringUtils.hasText(incompleteReason)
                ? access.withIncomplete(incompleteReason) : access;
    }

    private TaintEvidence resolveCollectionAccessTaint(MethodFrame method,
                                                       String variable,
                                                       String line,
                                                       int lineNo) {
        return resolveCollectionAccessTaint(method, variable, line, method.collectionKeyTaints, method.tainted,
                method.listPointsTo, method.listHeap, method.mapPointsTo, method.mapHeap, lineNo);
    }

    private TaintEvidence resolveCollectionAccessTaint(MethodFrame method,
                                                       String variable,
                                                       String line,
                                                       Map<String, TaintEvidence> collectionTaints,
                                                       Map<String, TaintEvidence> taints) {
        return resolveCollectionAccessTaint(method, variable, line, collectionTaints, taints,
                method != null ? method.listPointsTo : null,
                method != null ? method.listHeap : null,
                method != null ? method.mapPointsTo : null,
                method != null ? method.mapHeap : null, 0);
    }

    private TaintEvidence resolveCollectionAccessTaint(MethodFrame method,
                                                       String variable,
                                                       String line,
                                                       Map<String, TaintEvidence> collectionTaints,
                                                       Map<String, TaintEvidence> taints,
                                                       Map<String, Set<String>> listPointsTo,
                                                       Map<String, ListState> listHeap,
                                                       Map<String, Set<String>> mapPointsTo,
                                                       Map<String, MapState> mapHeap,
                                                       int lineNo) {
        if (method == null || !StringUtils.hasText(variable) || !StringUtils.hasText(line)) {
            return null;
        }
        String receiver = extractReceiverForInvocation(line, "get");
        if (!StringUtils.hasText(receiver) || !receiver.equals(variable)) {
            return null;
        }
        List<String> args = extractInvocationArgs(line, "get");
        if (args == null || args.isEmpty()) {
            return null;
        }
        Set<String> targets = listPointsTo != null ? listPointsTo.get(receiver) : null;
        if ((targets != null && !targets.isEmpty()) || isListReceiver(method, receiver)) {
            TaintEvidence evidence = null;
            String incompleteReason = targets != null && targets.size() > 1
                    ? "HEAP_POINTS_TO_INCOMPLETE" : null;
            Integer viewOffset = method.listViewOffsets.get(receiver);
            Integer viewLength = method.listViewLengths.get(receiver);
            Integer requestedIndex = parseConstantInteger(args.get(0));
            Integer effectiveIndex = requestedIndex;
            if (viewOffset != null) {
                if (viewOffset.intValue() < 0 || requestedIndex == null
                        || (viewLength != null && viewLength.intValue() >= 0
                        && requestedIndex.intValue() >= viewLength.intValue())) {
                    effectiveIndex = null;
                    incompleteReason = "COLLECTION_VIEW_INCOMPLETE";
                } else {
                    effectiveIndex = Integer.valueOf(viewOffset.intValue() + requestedIndex.intValue());
                }
            }
            if (targets != null) {
                for (String target : targets) {
                    ListState listState = listHeap != null ? listHeap.get(target) : null;
                    ListRead read = listState != null
                            ? listState.read(effectiveIndex)
                            : ListRead.unknown("HEAP_POINTS_TO_INCOMPLETE");
                    if (evidence == null && read.evidence != null) {
                        evidence = read.evidence;
                    }
                    if (!StringUtils.hasText(incompleteReason) && StringUtils.hasText(read.incompleteReason)) {
                        incompleteReason = read.incompleteReason;
                    }
                }
            }
            if (evidence != null) {
                TaintEvidence access = evidence.withOperation(
                        receiver, "get", args.get(0), method.file, lineNo, line);
                return StringUtils.hasText(incompleteReason)
                        ? access.withIncomplete(incompleteReason) : access;
            }
            return null;
        }
        Set<String> mapTargets = mapPointsTo != null ? mapPointsTo.get(receiver) : null;
        if ((mapTargets != null && !mapTargets.isEmpty()) || isMapReceiver(method, receiver)) {
            String key = normalizeCollectionKey(args.get(0));
            TaintEvidence evidence = null;
            String incompleteReason = mapTargets != null && mapTargets.size() > 1
                    ? "HEAP_POINTS_TO_INCOMPLETE" : null;
            if (mapTargets != null) {
                for (String target : mapTargets) {
                    MapState state = mapHeap != null ? mapHeap.get(target) : null;
                    MapRead read = state != null ? state.read(key)
                            : MapRead.unknown("HEAP_POINTS_TO_INCOMPLETE");
                    if (evidence == null && read.evidence != null) {
                        evidence = read.evidence;
                    }
                    if (!StringUtils.hasText(incompleteReason)
                            && StringUtils.hasText(read.incompleteReason)) {
                        incompleteReason = read.incompleteReason;
                    }
                }
            }
            if (evidence == null) {
                return null;
            }
            TaintEvidence access = evidence.withOperation(
                    receiver, "map_get", args.get(0), method.file, lineNo, line);
            return StringUtils.hasText(incompleteReason)
                    ? access.withIncomplete(incompleteReason) : access;
        }
        String key = normalizeCollectionKey(args.get(0));
        if (StringUtils.hasText(key)) {
            TaintEvidence keyed = collectionTaints != null
                    ? collectionTaints.get(collectionKey(method, receiver, key))
                    : null;
            if (keyed != null) {
                return keyed;
            }
        }
        return taints != null ? taints.get(variable) : null;
    }

    private void setFieldTaint(SemanticIndex index,
                               MethodFrame method,
                               String fieldName,
                               TaintEvidence evidence) {
        if (index == null || method == null || !StringUtils.hasText(fieldName) || evidence == null) {
            return;
        }
        String key = fieldKey(method, fieldName);
        if (!index.fieldTaints.containsKey(key)) {
            index.fieldTaintPropagationCount++;
        }
        index.fieldTaints.put(key, evidence);
    }

    private void clearFieldTaint(SemanticIndex index, MethodFrame method, String fieldName) {
        if (index == null || method == null || !StringUtils.hasText(fieldName)) {
            return;
        }
        index.fieldTaints.remove(fieldKey(method, fieldName));
    }

    private void applyExternalTaintSeed(MethodFrame method, int lineNo, boolean sanitized) {
        if (method == null || sanitized) {
            return;
        }
        Map<String, TaintEvidence> seeds = method.externalTaintsByLine.get(lineNo);
        if (seeds != null) {
            method.tainted.putAll(seeds);
        }
    }

    private String fieldKey(MethodFrame method, String fieldName) {
        String owner = method != null && StringUtils.hasText(method.className) ? method.className : method.file;
        return owner + "#" + fieldName;
    }

    private String objectFieldKey(String allocationSite, String fieldName) {
        return allocationSite + "#field:" + fieldName;
    }

    private Set<String> objectTargetsAt(MethodFrame method, int lineNo, String receiver) {
        if (method == null || !StringUtils.hasText(receiver)) {
            return Collections.emptySet();
        }
        Map<String, Set<String>> snapshot = method.objectPointsToSnapshots.get(lineNo);
        Set<String> targets = snapshot != null ? snapshot.get(receiver) : null;
        if (targets == null) {
            targets = method.objectPointsTo.get(receiver);
        }
        return targets != null
                ? new java.util.LinkedHashSet<String>(targets)
                : Collections.<String>emptySet();
    }

    private boolean isLocalDeclaredAtOrBefore(MethodFrame method, String variable, int lineNo) {
        if (method == null || !StringUtils.hasText(variable)) {
            return false;
        }
        Integer declaredLine = method.variableDeclarationLines.get(variable);
        return declaredLine != null && declaredLine.intValue() <= lineNo;
    }

    private boolean propagateSetterAccessor(SemanticIndex index,
                                            MethodFrame caller,
                                            MethodFrame callee,
                                            int callLine,
                                            String callSnippet,
                                            List<PatternMatcher> sanitizerMatchers,
                                            CallSiteBinding binding) {
        String codeSnippet = stripJavaNoise(callSnippet);
        if (index == null || caller == null || callee == null || containsAny(codeSnippet, sanitizerMatchers)) {
            return false;
        }
        String fieldName = resolveFluentSetterField(callee);
        if (!StringUtils.hasText(fieldName) || !callee.fieldTypes.containsKey(fieldName)) {
            return false;
        }
        List<String> args = binding != null ? binding.arguments : extractInvocationArgs(codeSnippet, callee.methodName);
        if (!argumentsCompatible(index, caller, callee, args) || args.isEmpty()) {
            return false;
        }
        TaintEvidence upstream = firstTaintedEvidence(index, caller, args.get(0), callLine);
        String key = fieldKey(callee, fieldName);
        String receiver = extractReceiverForInvocation(codeSnippet, callee.methodName);
        Set<String> receiverTargets = objectTargetsAt(caller, callLine, receiver);
        if (!receiverTargets.isEmpty()) {
            boolean changed = propagateObjectFieldWrite(
                    index, caller, callee, callLine, fieldName, receiverTargets, upstream, binding);
            if (upstream != null && !index.fieldTaints.containsKey(key)) {
                setFieldTaint(index, callee, fieldName, upstream.propagate(
                        "this." + fieldName,
                        callee.file,
                        callee.startLine,
                        "receiver context required for field " + fieldName)
                        .withCallBinding(binding, caller, callee, callLine)
                        .withIncomplete("HEAP_POINTS_TO_INCOMPLETE"));
            }
            return changed;
        }
        if (upstream == null) {
            return false;
        }
        if (hasAmbiguousObjectReceiver(caller, callee, receiver)) {
            index.ambiguousFieldKeys.add(key);
        }
        if (index.fieldTaints.containsKey(key)) {
            return false;
        }
        TaintEvidence fieldEvidence = upstream.propagate(
                "this." + fieldName,
                callee.file,
                callee.startLine,
                "JavaBean setter " + callee.methodName + " at " + caller.file + ":" + callLine)
                .withCallBinding(binding, caller, callee, callLine);
        if (index.ambiguousFieldKeys.contains(key)) {
            fieldEvidence = fieldEvidence.withIncomplete("HEAP_POINTS_TO_INCOMPLETE");
        }
        setFieldTaint(index, callee, fieldName, fieldEvidence);
        index.accessorTaintPropagationCount++;
        return true;
    }

    /**
     * Recognizes only setter-shaped methods whose body writes a declared field and
     * whose fluent return contract is visible. This prevents arbitrary unknown
     * methods named like a builder operation from becoming implicit taint edges.
     */
    private String resolveFluentSetterField(MethodFrame callee) {
        if (callee == null || callee.parameterNames.size() != 1
                || !StringUtils.hasText(callee.methodName)) {
            return null;
        }
        String methodName = callee.methodName;
        String candidate = accessorFieldName(methodName, "set");
        if (!StringUtils.hasText(candidate)) {
            candidate = accessorFieldName(methodName, "with");
        }
        if (!StringUtils.hasText(candidate)) {
            candidate = methodName;
        }
        if (!StringUtils.hasText(candidate) || !callee.fieldTypes.containsKey(candidate)) {
            return null;
        }
        String parameter = callee.parameterNames.get(0);
        boolean writesParameter = false;
        Pattern fieldWrite = Pattern.compile("(?:this\\.)?" + Pattern.quote(candidate)
                + "\\s*=\\s*\\b" + Pattern.quote(parameter) + "\\b");
        for (String raw : callee.lines.values()) {
            String line = stripJavaNoise(raw);
            if (StringUtils.hasText(line) && fieldWrite.matcher(line).find()) {
                writesParameter = true;
                break;
            }
        }
        boolean conventionalSetter = methodName.startsWith("set");
        if (!writesParameter || (!conventionalSetter && !fluentReturnContract(callee))) {
            return null;
        }
        return candidate;
    }

    private boolean fluentReturnContract(MethodFrame callee) {
        if (callee == null) {
            return false;
        }
        String returnType = simpleTypeName(callee.returnType);
        if (StringUtils.hasText(returnType) && returnType.equals(simpleTypeName(callee.className))) {
            return true;
        }
        for (String raw : callee.lines.values()) {
            String line = raw != null ? raw.trim() : "";
            if (Pattern.compile("\\breturn\\s+this\\s*;").matcher(line).find()) {
                return true;
            }
        }
        return false;
    }

    private boolean propagateObjectFieldWrite(SemanticIndex index,
                                              MethodFrame caller,
                                              MethodFrame callee,
                                              int callLine,
                                              String fieldName,
                                              Set<String> receiverTargets,
                                              TaintEvidence upstream,
                                              CallSiteBinding binding) {
        if (index == null || caller == null || callee == null || receiverTargets == null
                || receiverTargets.isEmpty()) {
            return false;
        }
        boolean weakUpdate = receiverTargets.size() > 1;
        boolean changed = false;
        for (String allocationSite : receiverTargets) {
            String key = objectFieldKey(allocationSite, fieldName);
            TaintEvidence existing = index.objectFieldTaints.get(key);
            if (upstream == null) {
                if (!weakUpdate && existing != null) {
                    index.objectFieldTaints.remove(key);
                    changed = true;
                }
                continue;
            }
            if (existing != null) {
                continue;
            }
            TaintEvidence evidence = upstream.propagate(
                    "this." + fieldName,
                    callee.file,
                    callee.startLine,
                    "receiver-sensitive setter " + callee.methodName
                            + " at " + caller.file + ":" + callLine)
                    .withCallBinding(binding, caller, callee, callLine)
                    .withObjectFieldOperation(
                            new ArrayList<String>(receiverTargets), fieldName,
                            weakUpdate ? "WEAK_FIELD_WRITE" : "STRONG_FIELD_WRITE",
                            caller.file, callLine);
            if (weakUpdate) {
                evidence = evidence.withIncomplete("HEAP_POINTS_TO_INCOMPLETE");
            }
            index.objectFieldTaints.put(key, evidence);
            changed = true;
        }
        if (changed) {
            index.fieldTaintPropagationCount++;
            index.accessorTaintPropagationCount++;
        }
        return changed;
    }

    private boolean hasAmbiguousObjectReceiver(MethodFrame caller,
                                                MethodFrame callee,
                                                String receiver) {
        if (caller == null || callee == null || !StringUtils.hasText(receiver)) {
            return false;
        }
        String type = resolveReceiverType(caller, callee.methodName, receiver + "." + callee.methodName + "()");
        if (!StringUtils.hasText(type)) {
            type = callee.className;
        }
        Set<String> sites = caller.objectAllocationSites.get(simpleTypeName(type));
        return sites != null && sites.size() > 1;
    }

    private String accessorFieldName(String methodName, String prefix) {
        if (!StringUtils.hasText(methodName) || !StringUtils.hasText(prefix) || !methodName.startsWith(prefix)) {
            return null;
        }
        String tail = methodName.substring(prefix.length());
        if (!StringUtils.hasText(tail)) {
            return null;
        }
        return Character.toLowerCase(tail.charAt(0)) + tail.substring(1);
    }

    private boolean propagateReturnValue(SemanticIndex index,
                                         MethodFrame caller,
                                         MethodFrame callee,
                                         int callLine,
                                         String callSnippet,
                                         List<PatternMatcher> sanitizerMatchers,
                                         boolean sameFile,
                                         CallSiteBinding binding) {
        String codeSnippet = stripJavaNoise(callSnippet);
        if (index == null || caller == null || callee == null || containsAny(codeSnippet, sanitizerMatchers)) {
            return false;
        }
        String lhs = extractAssignedVariable(codeSnippet);
        String lhsField = extractAssignedFieldName(caller, codeSnippet, callLine);
        if (!StringUtils.hasText(lhs) && !StringUtils.hasText(lhsField)) {
            return false;
        }
        List<String> args = binding != null ? binding.arguments : extractInvocationArgs(codeSnippet, callee.methodName);
        if (!argumentsCompatible(index, caller, callee, args)) {
            return false;
        }
        TaintEvidence returnEvidence = resolveReturnTaint(
                index, caller, callee, callLine, codeSnippet, sanitizerMatchers);
        if (returnEvidence == null) {
            return false;
        }
        String target = StringUtils.hasText(lhsField) ? "this." + lhsField : lhs;
        TaintEvidence propagated = returnEvidence.propagate(
                target,
                caller.file,
                callLine,
                (sameFile ? "return propagation from " : "cross-file return propagation from ")
                        + callee.methodName
                        + " at "
                        + callee.file
                        + ":"
                        + callLine)
                .withCallBinding(binding, caller, callee, callLine);
        if (isRecursiveMethod(index, callee)) {
            propagated = propagated.withIncomplete("RECURSIVE_SUMMARY_INCOMPLETE");
        }
        if (StringUtils.hasText(lhsField)) {
            String key = fieldKey(caller, lhsField);
            TaintEvidence existing = index.fieldTaints.get(key);
            if (existing != null) {
                return false;
            }
            setFieldTaint(index, caller, lhsField, propagated);
            index.returnTaintPropagationCount++;
            if (isGetterAccessor(callee.methodName)) {
                index.accessorTaintPropagationCount++;
            }
            return true;
        }
        Map<String, TaintEvidence> lineSeeds = caller.externalTaintsByLine.get(callLine);
        if (lineSeeds != null && lineSeeds.containsKey(lhs)) {
            return false;
        }
        if (lineSeeds == null) {
            lineSeeds = new LinkedHashMap<String, TaintEvidence>();
            caller.externalTaintsByLine.put(callLine, lineSeeds);
        }
        lineSeeds.put(lhs, propagated);
        caller.tainted.put(lhs, propagated);
        index.returnTaintPropagationCount++;
        if (isGetterAccessor(callee.methodName)) {
            index.accessorTaintPropagationCount++;
        }
        return true;
    }

    private boolean isGetterAccessor(String methodName) {
        return StringUtils.hasText(methodName)
                && (methodName.startsWith("get") || methodName.startsWith("is"));
    }

    private TaintEvidence resolveReturnTaint(SemanticIndex index,
                                            MethodFrame caller,
                                            MethodFrame callee,
                                            int callLine,
                                            String callSnippet,
                                            List<PatternMatcher> sanitizerMatchers) {
        if (callee == null || callee.lines.isEmpty()) {
            return null;
        }
        TaintEvidence getterEvidence = resolveGetterAccessorTaint(
                index, caller, callee, callLine, callSnippet);
        if (getterEvidence != null) {
            return getterEvidence;
        }
        TaintEvidence objectFieldEvidence = resolveObjectFieldReturnTaint(
                index, caller, callee, callLine, callSnippet);
        if (objectFieldEvidence != null) {
            return objectFieldEvidence;
        }
        for (Map.Entry<Integer, String> line : callee.lines.entrySet()) {
            String raw = line.getValue();
            String trimmed = raw != null ? raw.trim() : "";
            if (!trimmed.startsWith("return ")) {
                continue;
            }
            if (containsAny(raw, sanitizerMatchers)) {
                continue;
            }
            String expr = trimmed.substring("return".length()).trim();
            if (expr.endsWith(";")) {
                expr = expr.substring(0, expr.length() - 1).trim();
            }
            TaintEvidence evidence = firstTaintedEvidence(index, callee, expr, line.getKey());
            if (evidence != null) {
                TaintEvidence contextual = contextualizeParameterReturn(
                        index, caller, callee, callLine, callSnippet, evidence);
                if (contextual == null) {
                    return null;
                }
                return contextual.propagate(
                        "return",
                        callee.file,
                        line.getKey(),
                        trimSnippet(raw));
            }
        }
        return null;
    }

    private TaintEvidence contextualizeParameterReturn(SemanticIndex index,
                                                       MethodFrame caller,
                                                       MethodFrame callee,
                                                       int callLine,
                                                       String callSnippet,
                                                       TaintEvidence evidence) {
        int parameterIndex = parameterDependencyIndex(callee, evidence);
        if (parameterIndex < 0) {
            return evidence;
        }
        List<String> arguments = extractInvocationArgs(callSnippet, callee.methodName);
        if (arguments == null || parameterIndex >= arguments.size()) {
            return evidence.withIncomplete("CALL_ARGUMENT_BINDING_INCOMPLETE");
        }
        TaintEvidence callerEvidence = firstTaintedEvidence(
                index, caller, arguments.get(parameterIndex), callLine);
        if (callerEvidence == null) {
            return null;
        }
        TaintEvidence contextual = callerEvidence.propagate(
                callee.parameterNames.get(parameterIndex),
                callee.file,
                callee.startLine,
                "context-sensitive parameter binding at "
                        + (caller != null ? caller.file : callee.file) + ":" + callLine);
        return StringUtils.hasText(evidence.incompleteReason)
                ? contextual.withIncomplete(evidence.incompleteReason) : contextual;
    }

    private int parameterDependencyIndex(MethodFrame callee, TaintEvidence evidence) {
        if (callee == null || evidence == null || callee.parameterNames.isEmpty()) {
            return -1;
        }
        for (int i = 0; i < callee.parameterNames.size(); i++) {
            String parameter = callee.parameterNames.get(i);
            if (parameter.equals(evidence.variable)
                    && callee.file.equals(evidence.sourceFile)) {
                return i;
            }
            for (Map<String, Object> step : evidence.propagationSteps) {
                if (parameter.equals(text(step.get("variable")))
                        && callee.file.equals(text(step.get("file")))) {
                    return i;
                }
            }
        }
        return -1;
    }

    private TaintEvidence resolveObjectFieldReturnTaint(SemanticIndex index,
                                                        MethodFrame caller,
                                                        MethodFrame callee,
                                                        int callLine,
                                                        String callSnippet) {
        if (index == null || callee == null || callee.lines.isEmpty()) {
            return null;
        }
        String fieldName = null;
        int returnLine = callee.startLine;
        for (Map.Entry<Integer, String> entry : callee.lines.entrySet()) {
            String line = entry.getValue() != null ? entry.getValue() : "";
            java.util.regex.Matcher returnMatcher = Pattern.compile(
                    "\\breturn\\s+(?:this\\.)?([A-Za-z_$][A-Za-z0-9_$]*)\\s*;").matcher(line);
            if (!returnMatcher.find()) {
                continue;
            }
            fieldName = returnMatcher.group(1);
            if (StringUtils.hasText(fieldName) && callee.fieldTypes.containsKey(fieldName)) {
                returnLine = entry.getKey();
                break;
            }
            fieldName = null;
        }
        if (!StringUtils.hasText(fieldName)) {
            return null;
        }
        String receiver = extractReceiverForInvocation(callSnippet, callee.methodName);
        Set<String> receiverTargets = objectTargetsAt(caller, callLine, receiver);
        if (receiverTargets.isEmpty()) {
            return null;
        }
        TaintEvidence receiverEvidence = null;
        for (String allocationSite : receiverTargets) {
            TaintEvidence fieldEvidence = index.objectFieldTaints.get(
                    objectFieldKey(allocationSite, fieldName));
            if (fieldEvidence != null && receiverEvidence == null) {
                receiverEvidence = fieldEvidence;
            }
        }
        if (receiverEvidence == null) {
            return null;
        }
        TaintEvidence read = receiverEvidence.withObjectFieldOperation(
                new ArrayList<String>(receiverTargets), fieldName, "FIELD_READ",
                callee.file, returnLine);
        return receiverTargets.size() > 1
                ? read.withIncomplete("HEAP_POINTS_TO_INCOMPLETE") : read;
    }

    private TaintEvidence resolveGetterAccessorTaint(SemanticIndex index,
                                                     MethodFrame caller,
                                                     MethodFrame callee,
                                                     int callLine,
                                                     String callSnippet) {
        if (index == null || callee == null || !StringUtils.hasText(callee.methodName)) {
            return null;
        }
        String fieldName = accessorFieldName(callee.methodName, "get");
        if (!StringUtils.hasText(fieldName) && callee.methodName.startsWith("is")) {
            fieldName = accessorFieldName(callee.methodName, "is");
        }
        if (!StringUtils.hasText(fieldName) || !callee.fieldTypes.containsKey(fieldName)) {
            return null;
        }
        String receiver = extractReceiverForInvocation(callSnippet, callee.methodName);
        Set<String> receiverTargets = objectTargetsAt(caller, callLine, receiver);
        if (!receiverTargets.isEmpty()) {
            TaintEvidence receiverEvidence = null;
            boolean incomplete = receiverTargets.size() > 1;
            for (String allocationSite : receiverTargets) {
                TaintEvidence fieldEvidence = index.objectFieldTaints.get(
                        objectFieldKey(allocationSite, fieldName));
                if (fieldEvidence == null) {
                    continue;
                }
                if (receiverEvidence == null) {
                    receiverEvidence = fieldEvidence;
                }
            }
            if (receiverEvidence == null) {
                return null;
            }
            TaintEvidence read = receiverEvidence.withObjectFieldOperation(
                    new ArrayList<String>(receiverTargets), fieldName, "FIELD_READ",
                    caller != null ? caller.file : callee.file, callLine);
            return incomplete ? read.withIncomplete("HEAP_POINTS_TO_INCOMPLETE") : read;
        }
        String key = fieldKey(callee, fieldName);
        TaintEvidence evidence = index.fieldTaints.get(key);
        if (evidence == null) {
            return null;
        }
        TaintEvidence propagated = evidence.propagate(
                "return",
                callee.file,
                callee.startLine,
                "JavaBean getter " + callee.methodName);
        return index.ambiguousFieldKeys.contains(key)
                ? propagated.withIncomplete("HEAP_POINTS_TO_INCOMPLETE") : propagated;
    }

    private boolean isReceiverCompatible(SemanticIndex index,
                                         MethodFrame caller,
                                         MethodFrame callee,
                                         String line) {
        String type = resolveReceiverType(caller, callee.methodName, stripJavaNoise(line));
        if (!StringUtils.hasText(type)) {
            return true;
        }
        return typeMatches(index, type, callee);
    }

    private boolean isTypedReceiverCompatible(SemanticIndex index,
                                              MethodFrame caller,
                                              MethodFrame callee,
                                              String line) {
        String type = resolveReceiverType(caller, callee.methodName, stripJavaNoise(line));
        return StringUtils.hasText(type) && typeMatches(index, type, callee);
    }

    private boolean typeMatches(SemanticIndex index, String type, MethodFrame callee) {
        if (!StringUtils.hasText(type) || callee == null) {
            return false;
        }
        String simple = simpleTypeName(type);
        if (simple.equals(callee.className)) {
            return true;
        }
        return hasTypeRelation(index, callee.className, simple)
                || hasTypeRelation(index, simple, callee.className);
    }

    private String resolveReceiverType(MethodFrame caller, String methodName, String line) {
        String receiver = extractReceiverForInvocation(line, methodName);
        if (!StringUtils.hasText(receiver) || caller == null) {
            return null;
        }
        String type = caller.variableConcreteTypes.get(receiver);
        if (!StringUtils.hasText(type)) {
            type = caller.fieldConcreteTypes.get(receiver);
        }
        if (StringUtils.hasText(type)) {
            return type;
        }
        type = caller.variableTypes.get(receiver);
        if (!StringUtils.hasText(type)) {
            type = caller.fieldTypes.get(receiver);
        }
        return type;
    }

    private List<SourceHit> discoverSources(List<TextArtifact> artifacts, CancellationSignal cancellationSignal) {
        return discoverSources(artifacts, compilePatterns(defaultSourcePatterns()), cancellationSignal);
    }

    private List<SourceHit> discoverSources(List<TextArtifact> artifacts,
                                            List<PatternMatcher> sourceMatchers,
                                            CancellationSignal cancellationSignal) {
        List<SourceHit> hits = new ArrayList<SourceHit>();
        if (artifacts == null) {
            return hits;
        }
        for (TextArtifact artifact : artifacts) {
            ensureNotCancelled(cancellationSignal);
            if (artifact == null || artifact.getLines() == null) {
                continue;
            }
            List<String> codeLines = stripJavaNoise(artifact.getLines());
            for (int i = 0; i < codeLines.size(); i++) {
                ensureNotCancelled(cancellationSignal);
                String line = normalize(codeLines.get(i));
                if (containsAny(codeLines.get(i), sourceMatchers)
                        || line.contains("getparameter(")
                        || line.contains("getheader(")
                        || line.contains("getinputstream(")
                        || line.contains("@requestmapping")
                        || line.contains("@getmapping")
                        || line.contains("@postmapping")
                        || line.contains("@restcontroller")) {
                    hits.add(new SourceHit(artifact.getPath(), i + 1, trimSnippet(artifact.getLines().get(i))));
                }
            }
        }
        return hits;
    }

    private void ensureNotCancelled(CancellationSignal cancellationSignal) {
        if (cancellationSignal != null && cancellationSignal.isCancelled()) {
            throw new AnalysisCancelledException();
        }
    }

    private String nearestSource(List<SourceHit> sourceHits, String file, int line) {
        if (sourceHits == null || sourceHits.isEmpty()) {
            return null;
        }
        for (SourceHit hit : sourceHits) {
            if (hit.file.equals(file)) {
                return hit.file + ":" + hit.line + " " + hit.snippet;
            }
        }
        return sourceHits.get(0).file + ":" + sourceHits.get(0).line;
    }

    private Map<String, Object> buildLegacyNodes(String file,
                                                 int line,
                                                 String methodName,
                                                 SinkAssessment assessment) {
        Map<String, Object> nodes = new LinkedHashMap<String, Object>();
        int index = 0;
        if (assessment != null && assessment.evidence != null) {
            for (Map<String, Object> step : assessment.evidence) {
                if (step == null) {
                    continue;
                }
                String kind = text(step.get("kind"));
                if (!StringUtils.hasText(kind)
                        || !kind.startsWith("dataflow_")
                        || "dataflow_sink".equals(kind)) {
                    continue;
                }
                String key = "n" + index++;
                nodes.put(key, buildLegacyNode(
                        defaultText(text(step.get("file")), file),
                        number(step.get("line"), line),
                        defaultText(text(step.get("methodName")), methodName),
                        kind));
            }
        }
        nodes.put("x", buildLegacyNode(file, line, methodName, "sink_match"));
        return nodes;
    }

    private Map<String, Object> buildLegacyNode(String file, int line, String methodName, String kind) {
        Map<String, Object> properties = new LinkedHashMap<String, Object>();
        properties.put("className", file);
        properties.put("line", line);
        properties.put("name", methodName);
        properties.put("kind", kind);
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("properties", properties);
        return node;
    }

    private String buildRelationship(RuleSpec rule, SinkAssessment assessment) {
        if (assessment == null || assessment.evidence == null || assessment.evidence.isEmpty()) {
            return "source->" + defaultText(rule != null ? rule.getRuleCode() : null, "sink");
        }
        List<String> keys = new ArrayList<String>();
        int index = 0;
        for (int i = 0; i < assessment.evidence.size(); i++) {
            Object step = assessment.evidence.get(i);
            if (step instanceof Map
                    && "dataflow_sink".equals(text(((Map<?, ?>) step).get("kind")))) {
                continue;
            }
            keys.add("n" + index++);
        }
        keys.add("x");
        return String.join("->", keys);
    }

    private String stableFindingKey(Long ruleId, Map<String, Object> row) {
        return String.valueOf(ruleId)
                + ":"
                + String.valueOf(row.get("file"))
                + ":"
                + String.valueOf(row.get("line"))
                + ":"
                + String.valueOf(row.get("methodName"));
    }

    private String buildMessage(RuleSpec rule, String line) {
        String ruleName = rule != null && StringUtils.hasText(rule.getName()) ? rule.getName() : "JavaDeep";
        return ruleName + " matched: " + trimSnippet(line);
    }

    private int resolveMaxHits(RuleSpec rule) {
        if (rule == null || rule.getOptions() == null) {
            return 50;
        }
        Object limit = rule.getOptions().get("maxHits");
        if (limit instanceof Number) {
            return Math.max(1, ((Number) limit).intValue());
        }
        return 50;
    }

    private List<PatternMatcher> compilePatterns(List<String> patterns) {
        List<PatternMatcher> matchers = new ArrayList<PatternMatcher>();
        if (patterns == null) {
            return matchers;
        }
        for (String pattern : patterns) {
            if (!StringUtils.hasText(pattern)) {
                continue;
            }
            String trimmed = pattern.trim();
            if (looksLikePlainLiteral(trimmed)) {
                matchers.add(PatternMatcher.literal(trimmed.toLowerCase(Locale.ROOT)));
                continue;
            }
            try {
                matchers.add(PatternMatcher.regex(Pattern.compile(trimmed, Pattern.CASE_INSENSITIVE)));
            } catch (PatternSyntaxException ex) {
                // Invalid rules are skipped and surfaced through INVALID_RULE_PATTERN warnings.
            }
        }
        return matchers;
    }

    private boolean containsAny(String line, List<PatternMatcher> matchers) {
        if (line == null || matchers == null || matchers.isEmpty()) {
            return false;
        }
        String code = stripJavaNoise(line);
        String normalized = code.toLowerCase(Locale.ROOT);
        for (PatternMatcher matcher : matchers) {
            if (matcher.matches(code, normalized)) {
                return true;
            }
        }
        return false;
    }

    private boolean looksLikePlainLiteral(String value) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        return value.matches("[A-Za-z_$][A-Za-z0-9_$]*");
    }

    private String stripJavaNoise(String line) {
        return stripJavaNoise(Collections.singletonList(line)).get(0);
    }

    private List<String> stripJavaNoise(List<String> lines) {
        List<String> result = new ArrayList<String>();
        boolean inBlockComment = false;
        if (lines == null) {
            return result;
        }
        for (String value : lines) {
            String line = value != null ? value : "";
            StringBuilder out = new StringBuilder(line.length());
            boolean inString = false;
            boolean inChar = false;
            boolean escaped = false;
            for (int i = 0; i < line.length(); i++) {
                char ch = line.charAt(i);
                char next = i + 1 < line.length() ? line.charAt(i + 1) : 0;
                if (inBlockComment) {
                    if (ch == '*' && next == '/') {
                        inBlockComment = false;
                        i++;
                        out.append(' ');
                    }
                    continue;
                }
                if (!inString && !inChar && ch == '/' && next == '/') {
                    break;
                }
                if (!inString && !inChar && ch == '/' && next == '*') {
                    inBlockComment = true;
                    i++;
                    out.append(' ');
                    continue;
                }
                if (escaped) {
                    escaped = false;
                    out.append(inString || inChar ? ' ' : ch);
                    continue;
                }
                if (ch == '\\') {
                    escaped = true;
                    out.append(inString || inChar ? ' ' : ch);
                    continue;
                }
                if (!inChar && ch == '"') {
                    inString = !inString;
                    out.append('"');
                    continue;
                }
                if (!inString && ch == '\'') {
                    inChar = !inChar;
                    out.append('\'');
                    continue;
                }
                out.append(inString || inChar ? ' ' : ch);
            }
            result.add(out.toString());
        }
        return result;
    }

    private List<String> stripJavaComments(List<String> lines) {
        List<String> result = new ArrayList<String>();
        boolean inBlockComment = false;
        if (lines == null) {
            return result;
        }
        for (String value : lines) {
            String line = value != null ? value : "";
            StringBuilder out = new StringBuilder(line.length());
            boolean inString = false;
            boolean inChar = false;
            boolean escaped = false;
            for (int i = 0; i < line.length(); i++) {
                char ch = line.charAt(i);
                char next = i + 1 < line.length() ? line.charAt(i + 1) : 0;
                if (inBlockComment) {
                    if (ch == '*' && next == '/') {
                        inBlockComment = false;
                        i++;
                        out.append(' ');
                    }
                    continue;
                }
                if (!inString && !inChar && ch == '/' && next == '/') {
                    break;
                }
                if (!inString && !inChar && ch == '/' && next == '*') {
                    inBlockComment = true;
                    i++;
                    out.append(' ');
                    continue;
                }
                out.append(ch);
                if (escaped) {
                    escaped = false;
                    continue;
                }
                if (ch == '\\') {
                    escaped = inString || inChar;
                } else if (!inChar && ch == '"') {
                    inString = !inString;
                } else if (!inString && ch == '\'') {
                    inChar = !inChar;
                }
            }
            result.add(out.toString());
        }
        return result;
    }

    private CodeStatement assembleCodeStatement(List<String> codeLines, List<String> rawLines, int startIndex) {
        String code = codeLines.get(startIndex) != null ? codeLines.get(startIndex).trim() : "";
        String raw = rawLines.get(startIndex) != null ? rawLines.get(startIndex).trim() : "";
        int endIndex = startIndex;
        while (endIndex + 1 < codeLines.size() && shouldContinueStatement(code, codeLines.get(endIndex + 1))) {
            endIndex++;
            code += codeLines.get(endIndex) != null ? codeLines.get(endIndex).trim() : "";
            raw += rawLines.get(endIndex) != null ? " " + rawLines.get(endIndex).trim() : "";
        }
        return new CodeStatement(code, raw, endIndex + 1);
    }

    private boolean shouldContinueStatement(String current, String nextLine) {
        if (!StringUtils.hasText(current) || current.contains(";")) {
            return false;
        }
        String next = nextLine != null ? nextLine.trim() : "";
        int parenBalance = count(current, '(') - count(current, ')');
        return parenBalance > 0 || current.trim().endsWith(".") || next.startsWith(".");
    }

    private String inferMethodName(List<String> lines, int index) {
        if (lines == null || index < 0 || index >= lines.size()) {
            return null;
        }
        for (int i = index; i >= 0 && i >= index - 20; i--) {
            String line = lines.get(i);
            if (line != null && line.contains("(") && line.contains(")") && line.contains("{")) {
                String trimmed = line.trim();
                int paren = trimmed.indexOf('(');
                if (paren > 0) {
                    int space = trimmed.lastIndexOf(' ', paren);
                    if (space >= 0 && space < paren) {
                        return trimmed.substring(space + 1, paren).trim();
                    }
                }
            }
        }
        return null;
    }

    private String inferPackageName(List<String> lines) {
        if (lines == null) {
            return null;
        }
        for (String line : lines) {
            if (line == null) {
                continue;
            }
            java.util.regex.Matcher matcher = Pattern.compile("^\\s*package\\s+([A-Za-z_$][A-Za-z0-9_$.]*)\\s*;")
                    .matcher(line);
            if (matcher.find()) {
                return matcher.group(1);
            }
        }
        return null;
    }

    private String qualifiedOwner(String packageName, String className) {
        if (!StringUtils.hasText(className)) {
            return className;
        }
        return StringUtils.hasText(packageName) ? packageName + "." + className : className;
    }

    private String inferMethodReturnType(String declaration, String methodName, String className) {
        if (!StringUtils.hasText(declaration) || !StringUtils.hasText(methodName)) {
            return "void";
        }
        int open = declaration.indexOf('(');
        if (open < 0) {
            return "void";
        }
        String prefix = stripModifiers(declaration.substring(0, open).trim());
        String beforeName = prefix;
        int nameIndex = prefix.lastIndexOf(methodName);
        if (nameIndex >= 0) {
            beforeName = prefix.substring(0, nameIndex).trim();
        }
        if (!StringUtils.hasText(beforeName) || beforeName.equals(className)) {
            return "void";
        }
        String type = simpleTypeName(beforeName);
        return StringUtils.hasText(type) ? normalizeDeclaredType(type) : "void";
    }

    private boolean looksLikeMethodDeclaration(String line) {
        if (!StringUtils.hasText(line) || !line.contains("(") || !line.contains(")") || !line.contains("{")) {
            return false;
        }
        String normalized = line.trim();
        String control = normalized.replaceFirst("^}\\s*", "");
        int paren = control.indexOf('(');
        String signature = paren > 0 ? control.substring(0, paren) : control;
        return !control.startsWith("if ") && !control.startsWith("if(")
                && !control.startsWith("else ")
                && !control.startsWith("for ") && !control.startsWith("for(")
                && !control.startsWith("while ") && !control.startsWith("while(")
                && !control.startsWith("switch ") && !control.startsWith("switch(")
                && !control.startsWith("catch ") && !control.startsWith("catch(")
                && !control.startsWith("try ") && !control.startsWith("try(")
                && !control.startsWith("synchronized ") && !control.startsWith("synchronized(")
                && !signature.contains("=");
    }

    private boolean isMappingAnnotation(String line) {
        if (!StringUtils.hasText(line)) {
            return false;
        }
        String normalized = line.toLowerCase(Locale.ROOT);
        return normalized.contains("@requestmapping")
                || normalized.contains("@getmapping")
                || normalized.contains("@postmapping")
                || normalized.contains("@putmapping")
                || normalized.contains("@deletemapping")
                || normalized.contains("@patchmapping")
                || normalized.contains("requestmapping")
                || normalized.contains("getmapping")
                || normalized.contains("postmapping")
                || normalized.contains("putmapping")
                || normalized.contains("deletemapping")
                || normalized.contains("patchmapping");
    }

    /**
     * TODO-175/J04-1：方法级 Web 入口注解（JAX-RS 动词/@Path、Servlet @WebServlet/@WebFilter、Struts2 @Action）
     * 与网络框架入口信号（Netty ChannelHandlerContext / Vert.x RoutingContext 形参行）。
     * Solon @Mapping 与 MapStruct @Mapping 同名，仅在 import org.noear.solon 的文件内生效。
     * JAX-RS 动词是裸词（@GET/@POST），按大小写敏感匹配避免与普通标识符混淆。
     */
    private boolean isWebEntryAnnotation(String line, boolean solonArtifact) {
        if (!StringUtils.hasText(line)) {
            return false;
        }
        if (line.contains("@Request")) {
            return true;
        }
        if (line.contains("@Path") || line.contains("@WebServlet") || line.contains("@WebFilter")
                || line.contains("@Action")) {
            return true;
        }
        // Netty / Vert.x 入口载体出现在签名行（channelRead(ctx,...)/handle(RoutingContext)）
        if (line.contains("ChannelHandlerContext") || line.contains("RoutingContext")) {
            return true;
        }
        if (solonArtifact && line.contains("@Mapping")) {
            return true;
        }
        return line.contains("@GET") || line.contains("@POST") || line.contains("@PUT")
                || line.contains("@DELETE") || line.contains("@PATCH") || line.contains("@HEAD")
                || line.contains("@OPTIONS");
    }

    /** 文件级 marker 探测（J04-1）：任一行包含目标串即命中（行数上限保护，避免大文件全扫）。 */
    private static boolean joinContains(List<String> lines, String marker) {
        int limit = Math.min(lines.size(), 200);
        for (int i = 0; i < limit; i++) {
            String line = lines.get(i);
            if (line != null && line.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    /**
     * TODO-176：Struts2 动作类入口方法（execute / 参数绑定 setter）。
     * 动作类判定：类名 *Action 约定、父类 *ActionSupport、实现 Action/ServletRequestAware/
     * SessionAware/ParameterAware（与 backend-scan-orch 行级检测器 frameworkActionClass 口径一致）。
     */
    private boolean isStrutsActionEntryMethod(String className, SemanticIndex index, String methodName) {
        if (!StringUtils.hasText(methodName) || !isStrutsEntryMethodName(methodName)) {
            return false;
        }
        if (StringUtils.hasText(className) && className.endsWith("Action")) {
            return true;
        }
        Set<String> supers = index.classSuperTypes.get(className);
        if (supers != null) {
            for (String parent : supers) {
                if (parent != null && parent.endsWith("ActionSupport")) {
                    return true;
                }
            }
        }
        Set<String> faces = index.classInterfaces.get(className);
        if (faces != null) {
            for (String face : faces) {
                String simple = face != null && face.contains(".")
                        ? face.substring(face.lastIndexOf('.') + 1) : face;
                if ("Action".equals(simple) || "ServletRequestAware".equals(simple)
                        || "SessionAware".equals(simple) || "ParameterAware".equals(simple)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** execute 或 setXxx 形态的 Struts 入口方法名。 */
    private boolean isStrutsEntryMethodName(String methodName) {
        if ("execute".equals(methodName)) {
            return true;
        }
        return methodName.length() > 3 && methodName.startsWith("set")
                && Character.isUpperCase(methodName.charAt(3));
    }

    private String inferDeclaredName(String line, String token) {
        String marker = token + " ";
        int idx = line.indexOf(marker);
        if (idx < 0) {
            return null;
        }
        String tail = line.substring(idx + marker.length()).trim();
        return firstIdentifier(tail);
    }

    private Set<String> inferImplementedTypes(String line) {
        Set<String> result = new HashSet<String>();
        if (!StringUtils.hasText(line) || !line.contains("implements")) {
            return result;
        }
        String tail = line.substring(line.indexOf("implements") + "implements".length())
                .replace("{", " ")
                .trim();
        for (String part : tail.split(",")) {
            String name = firstIdentifier(part.trim());
            if (StringUtils.hasText(name)) {
                result.add(simpleTypeName(name));
            }
        }
        return result;
    }

    private Set<String> inferExtendedTypes(String line) {
        Set<String> result = new HashSet<String>();
        if (!StringUtils.hasText(line) || !line.contains("extends")) {
            return result;
        }
        String tail = line.substring(line.indexOf("extends") + "extends".length())
                .replace("{", " ")
                .trim();
        int implementsIndex = tail.indexOf("implements");
        if (implementsIndex >= 0) {
            tail = tail.substring(0, implementsIndex).trim();
        }
        for (String part : tail.split(",")) {
            String name = firstIdentifier(part.trim());
            if (StringUtils.hasText(name)) {
                result.add(simpleTypeName(name));
            }
        }
        return result;
    }

    private String extractAssignedVariable(String line) {
        int equals = findAssignmentOperator(line);
        if (equals < 0) {
            return null;
        }
        String left = line.substring(0, equals).trim();
        if (!StringUtils.hasText(left) || left.contains("(")) {
            return null;
        }
        return lastIdentifier(left);
    }

    private String extractAssignedValue(String line) {
        int equals = findAssignmentOperator(line);
        if (equals < 0) {
            return null;
        }
        String left = line.substring(0, equals).trim();
        if (!StringUtils.hasText(left) || left.contains("(")) {
            return null;
        }
        return line.substring(equals + 1);
    }

    private int findAssignmentOperator(String line) {
        if (!StringUtils.hasText(line)) {
            return -1;
        }
        for (int i = 0; i < line.length(); i++) {
            if (line.charAt(i) != '=') {
                continue;
            }
            char previous = i > 0 ? line.charAt(i - 1) : 0;
            char next = i + 1 < line.length() ? line.charAt(i + 1) : 0;
            if (previous != '=' && previous != '!' && previous != '<' && previous != '>' && next != '=') {
                return i;
            }
        }
        return -1;
    }

    private boolean isCompoundAssignment(String line) {
        int equals = findAssignmentOperator(line);
        if (equals <= 0) {
            return false;
        }
        char previous = line.charAt(equals - 1);
        return previous == '+' || previous == '-' || previous == '*' || previous == '/'
                || previous == '%' || previous == '&' || previous == '|' || previous == '^';
    }

    private boolean looksLikeMethodInvocation(String expression) {
        return StringUtils.hasText(expression)
                && Pattern.compile("\\b[A-Za-z_$][A-Za-z0-9_$]*\\s*\\(").matcher(expression).find();
    }

    private boolean isModeledCollectionRead(SemanticIndex index,
                                            MethodFrame method,
                                            String expression,
                                            int lineNo) {
        if (method == null || !StringUtils.hasText(expression)) {
            return false;
        }
        String receiver = extractReceiverForInvocation(expression, "get");
        if (!StringUtils.hasText(receiver)) {
            return false;
        }
        if (isListReceiver(method, receiver)) {
            return true;
        }
        if (isMapReceiver(method, receiver)) {
            return true;
        }
        List<String> args = extractInvocationArgs(expression, "get");
        if (args == null || args.isEmpty()) {
            return false;
        }
        String key = normalizeCollectionKey(args.get(0));
        return StringUtils.hasText(key)
                && method.collectionKeyTaints.containsKey(collectionKey(method, receiver, key));
    }

    private boolean isKnownMethodInvocation(SemanticIndex index,
                                            MethodFrame method,
                                            String expression,
                                            int lineNo) {
        if (index == null || method == null || !StringUtils.hasText(expression)) {
            return false;
        }
        String methodName = extractInvocationMethodName(expression);
        if (!StringUtils.hasText(methodName)) {
            return false;
        }
        List<MethodFrame> localCandidates = index.findCallableMethods(method.file);
        int localMatches = 0;
        for (MethodFrame candidate : localCandidates) {
            if (candidate != null && candidate != method
                    && methodName.equals(candidate.methodName)
                    && method.file.equals(candidate.file)) {
                localMatches++;
            }
        }
        if (localMatches == 1) {
            return true;
        }
        CallSiteBinding binding = resolveCallSite(index, method, lineNo, expression, methodName);
        if (binding == null || binding.targets.isEmpty()) {
            return false;
        }
        if (binding.targetSetComplete) {
            return true;
        }
        return binding.targets.size() == 1 && method.file.equals(binding.targets.get(0).file);
    }

    private String extractInvocationMethodName(String expression) {
        if (!StringUtils.hasText(expression)) {
            return null;
        }
        java.util.regex.Matcher matcher = Pattern.compile(
                "\\b([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(").matcher(expression);
        String result = null;
        while (matcher.find()) {
            result = matcher.group(1);
        }
        return result;
    }

    private static boolean isListType(String type) {
        String simple = simpleTypeName(type);
        return "List".equals(simple) || "ArrayList".equals(simple) || "LinkedList".equals(simple);
    }

    private static boolean isMapType(String type) {
        String simple = simpleTypeName(type);
        return "Map".equals(simple) || "HashMap".equals(simple)
                || "LinkedHashMap".equals(simple) || "TreeMap".equals(simple)
                || "ConcurrentHashMap".equals(simple) || "Hashtable".equals(simple);
    }

    private static boolean isOptionalType(String type) {
        return "Optional".equals(simpleTypeName(type));
    }

    private static boolean isObjectStateType(String type) {
        if (!StringUtils.hasText(type) || isListType(type) || isMapType(type) || isArrayType(type)) {
            return false;
        }
        String simple = simpleTypeName(type);
        return !("void".equals(simple) || "boolean".equals(simple) || "byte".equals(simple)
                || "char".equals(simple) || "short".equals(simple) || "int".equals(simple)
                || "long".equals(simple) || "float".equals(simple) || "double".equals(simple)
                || "String".equals(simple) || "Integer".equals(simple) || "Long".equals(simple)
                || "Boolean".equals(simple) || "Double".equals(simple) || "Float".equals(simple)
                || "Short".equals(simple) || "Byte".equals(simple) || "Character".equals(simple));
    }

    private static boolean isArrayType(String type) {
        return StringUtils.hasText(type) && type.contains("[");
    }

    private String extractAssignedFieldName(MethodFrame method, String line, int lineNo) {
        int equals = findAssignmentOperator(line);
        if (method == null || equals < 0) {
            return null;
        }
        String left = line.substring(0, equals).trim();
        if (!StringUtils.hasText(left) || left.contains("(")) {
            return null;
        }
        String field = lastIdentifier(left);
        if (!StringUtils.hasText(field)) {
            return null;
        }
        if (left.contains("this." + field)) {
            return field;
        }
        if (left.contains(".")) {
            return null;
        }
        if (!method.fieldTypes.containsKey(field) || isLocalDeclaredAtOrBefore(method, field, lineNo)) {
            return null;
        }
        VariableDeclaration declaration = parseVariableDeclaration(line);
        if (declaration != null && field.equals(declaration.name)) {
            return null;
        }
        return field;
    }

    private VariableDeclaration parseVariableDeclaration(String line) {
        if (!StringUtils.hasText(line) || !line.contains(";")) {
            return null;
        }
        String left = line;
        int equals = left.indexOf('=');
        if (equals >= 0) {
            left = left.substring(0, equals);
        }
        if (left.contains("(")) {
            return null;
        }
        left = left.replace(";", " ").trim();
        while (left.startsWith("@")) {
            int space = left.indexOf(' ');
            if (space < 0) {
                return null;
            }
            left = left.substring(space + 1).trim();
        }
        left = stripModifiers(left);
        String name = lastIdentifier(left);
        if (!StringUtils.hasText(name)) {
            return null;
        }
        String beforeName = left.substring(0, Math.max(0, left.lastIndexOf(name))).trim();
        String type = lastTypeToken(beforeName.replaceAll("<[^>]*>", ""));
        if (!StringUtils.hasText(type)) {
            return null;
        }
        return new VariableDeclaration(simpleTypeName(type), name);
    }

    private String inferParameterType(String param, String name) {
        if (!StringUtils.hasText(param) || !StringUtils.hasText(name)) {
            return null;
        }
        String cleaned = stripModifiers(param.replace("@RequestParam", " ")
                .replace("@RequestBody", " ")
                .replace("@PathVariable", " "));
        int idx = cleaned.lastIndexOf(name);
        if (idx <= 0) {
            return null;
        }
        return simpleTypeName(lastTypeToken(cleaned.substring(0, idx).trim()));
    }

    private String inferDeclaredParameterType(String param, String name) {
        if (!StringUtils.hasText(param) || !StringUtils.hasText(name)) {
            return null;
        }
        String cleaned = stripModifiers(param.replace("@RequestParam", " ")
                .replace("@RequestBody", " ")
                .replace("@PathVariable", " ")
                .replace("@RequestHeader", " ")
                .replace("@RequestPart", " "));
        int idx = cleaned.lastIndexOf(name);
        if (idx <= 0) {
            return null;
        }
        String type = lastTypeToken(cleaned.substring(0, idx).trim());
        return StringUtils.hasText(type) ? normalizeDeclaredType(type) : null;
    }

    private String normalizeDeclaredType(String type) {
        if (!StringUtils.hasText(type)) {
            return null;
        }
        String cleaned = type.trim().replace("...", "[]");
        int generic = cleaned.indexOf('<');
        if (generic >= 0) {
            cleaned = cleaned.substring(0, generic);
        }
        return cleaned;
    }

    private String inferNewExpressionType(String line) {
        if (!StringUtils.hasText(line)) {
            return null;
        }
        java.util.regex.Matcher matcher = Pattern.compile(
                "\\bnew\\s+([A-Za-z_$][A-Za-z0-9_$.]*)(?:\\s*<[^;(){}]*>)?\\s*\\(")
                .matcher(line);
        if (!matcher.find()) {
            return null;
        }
        return simpleTypeName(matcher.group(1));
    }

    private String stripModifiers(String value) {
        if (value == null) {
            return null;
        }
        return value.replaceAll("\\b(public|private|protected|static|final|volatile|transient|@Autowired|@Resource)\\b", " ")
                .replaceAll("\\s+", " ")
                .trim();
    }

    private String lastTypeToken(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        String[] parts = value.trim().split("\\s+");
        if (parts.length == 0) {
            return null;
        }
        return parts[parts.length - 1];
    }

    private static String simpleTypeName(String type) {
        if (!StringUtils.hasText(type)) {
            return null;
        }
        String cleaned = type.trim();
        int generic = cleaned.indexOf('<');
        if (generic >= 0) {
            cleaned = cleaned.substring(0, generic);
        }
        int array = cleaned.indexOf('[');
        if (array >= 0) {
            cleaned = cleaned.substring(0, array);
        }
        int dot = cleaned.lastIndexOf('.');
        return dot >= 0 ? cleaned.substring(dot + 1) : cleaned;
    }

    private Set<String> extractIdentifiers(String value) {
        Set<String> ids = new HashSet<String>();
        if (value == null) {
            return ids;
        }
        java.util.regex.Matcher matcher = Pattern.compile("\\b[A-Za-z_$][A-Za-z0-9_$]*\\b").matcher(value);
        while (matcher.find()) {
            String id = matcher.group();
            if (!isJavaKeyword(id)) {
                ids.add(id);
            }
        }
        return ids;
    }

    private Set<String> extractSinkArgumentIdentifiers(String line,
                                                       List<PatternMatcher> sinkMatchers,
                                                       List<PatternMatcher> sanitizerMatchers,
                                                       RuleSpec rule) {
        List<String> arguments = extractMatchedSinkArguments(line, sinkMatchers);
        if (arguments == null) {
            return hasExplicitSinkSlotModel(rule)
                    ? Collections.<String>emptySet()
                    : extractIdentifiers(line);
        }
        Set<String> ids = new HashSet<String>();
        List<Integer> selectedIndices = sinkArgumentIndices(rule, arguments.size());
        if (!hasExplicitSinkSlotModel(rule)) {
            for (int i = 0; i < arguments.size(); i++) {
                selectedIndices.add(Integer.valueOf(i));
            }
        }
        for (Integer selectedIndex : selectedIndices) {
            if (selectedIndex == null || selectedIndex.intValue() < 0
                    || selectedIndex.intValue() >= arguments.size()) {
                continue;
            }
            String argument = arguments.get(selectedIndex.intValue());
            if (containsAny(argument, sanitizerMatchers)) {
                continue;
            }
            ids.addAll(extractIdentifiers(argument));
        }
        if (booleanOption(rule, "sinkReceiver")) {
            String methodName = firstTextOption(rule, "expectedSinkMethod", "sinkMethod");
            String receiver = extractReceiverForInvocation(line, methodName);
            if (StringUtils.hasText(receiver)) {
                ids.add(receiver);
            }
        }
        return ids;
    }

    private boolean hasExplicitSinkSlotModel(RuleSpec rule) {
        if (rule == null || rule.getOptions() == null) {
            return false;
        }
        return rule.getOptions().containsKey("sinkArgumentIndices")
                || rule.getOptions().containsKey("sinkReceiver")
                || rule.getOptions().containsKey("sinkVarargStart");
    }

    private List<Integer> sinkArgumentIndices(RuleSpec rule, int argumentCount) {
        List<Integer> selected = new ArrayList<Integer>();
        if (rule == null || rule.getOptions() == null) {
            return selected;
        }
        Object configured = rule.getOptions().get("sinkArgumentIndices");
        if (configured instanceof Iterable) {
            for (Object value : (Iterable<?>) configured) {
                addSinkArgumentIndex(selected, value, argumentCount);
            }
        } else if (configured != null) {
            String[] values = String.valueOf(configured).split("[,\\s]+");
            for (String value : values) {
                addSinkArgumentIndex(selected, value, argumentCount);
            }
        }
        if (rule.getOptions().containsKey("sinkVarargStart")) {
            int start = number(rule.getOptions().get("sinkVarargStart"), -1);
            for (int i = Math.max(0, start); start >= 0 && i < argumentCount; i++) {
                if (!selected.contains(Integer.valueOf(i))) {
                    selected.add(Integer.valueOf(i));
                }
            }
        }
        return selected;
    }

    private void addSinkArgumentIndex(List<Integer> selected, Object value, int argumentCount) {
        int index = number(value, -1);
        if (index >= 0 && index < argumentCount && !selected.contains(Integer.valueOf(index))) {
            selected.add(Integer.valueOf(index));
        }
    }

    private List<String> describeSinkCriticalSlots(RuleSpec rule) {
        List<String> slots = new ArrayList<String>();
        if (!hasExplicitSinkSlotModel(rule)) {
            slots.add("arguments:any");
            return slots;
        }
        if (rule != null && rule.getOptions() != null) {
            Object indices = rule.getOptions().get("sinkArgumentIndices");
            if (indices instanceof Iterable) {
                for (Object index : (Iterable<?>) indices) {
                    int parsed = number(index, -1);
                    if (parsed >= 0) {
                        slots.add("argument:" + parsed);
                    }
                }
            } else if (indices != null) {
                for (String index : String.valueOf(indices).split("[,\\s]+")) {
                    int parsed = number(index, -1);
                    if (parsed >= 0) {
                        slots.add("argument:" + parsed);
                    }
                }
            }
            if (rule.getOptions().containsKey("sinkVarargStart")) {
                int start = number(rule.getOptions().get("sinkVarargStart"), -1);
                if (start >= 0) {
                    slots.add("vararg:" + start + "+");
                }
            }
        }
        if (booleanOption(rule, "sinkReceiver")) {
            slots.add("receiver");
        }
        return slots;
    }

    private List<String> extractMatchedSinkArguments(String line, List<PatternMatcher> sinkMatchers) {
        if (!StringUtils.hasText(line) || sinkMatchers == null || sinkMatchers.isEmpty()) {
            return null;
        }
        List<String> matchedArgs = new ArrayList<String>();
        boolean parsedAnySinkCall = false;
        for (int open = 0; open < line.length(); open++) {
            if (line.charAt(open) != '(') {
                continue;
            }
            int close = findMatchingParen(line, open);
            if (close <= open) {
                continue;
            }
            String callText = line.substring(invocationStart(line, open), close + 1);
            if (!containsAny(callText, sinkMatchers)) {
                continue;
            }
            parsedAnySinkCall = true;
            matchedArgs.addAll(splitArguments(line.substring(open + 1, close)));
        }
        return parsedAnySinkCall ? matchedArgs : null;
    }

    private int invocationStart(String line, int open) {
        int start = open - 1;
        while (start >= 0) {
            char ch = line.charAt(start);
            if (Character.isJavaIdentifierPart(ch) || ch == '.' || ch == '(' || ch == ')' || ch == ']' || ch == '>'
                    || Character.isWhitespace(ch)) {
                start--;
                continue;
            }
            break;
        }
        return start + 1;
    }

    private int findMatchingParen(String line, int open) {
        int depth = 0;
        boolean inString = false;
        boolean inChar = false;
        boolean escaped = false;
        for (int i = open; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (escaped) {
                escaped = false;
                continue;
            }
            if (ch == '\\') {
                escaped = true;
                continue;
            }
            if (!inChar && ch == '"') {
                inString = !inString;
                continue;
            }
            if (!inString && ch == '\'') {
                inChar = !inChar;
                continue;
            }
            if (inString || inChar) {
                continue;
            }
            if (ch == '(') {
                depth++;
            } else if (ch == ')') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    private String firstIdentifier(String value) {
        if (value == null) {
            return null;
        }
        java.util.regex.Matcher matcher = Pattern.compile("\\b[A-Za-z_$][A-Za-z0-9_$]*\\b").matcher(value);
        return matcher.find() ? matcher.group() : null;
    }

    private String lastIdentifier(String value) {
        if (value == null) {
            return null;
        }
        java.util.regex.Matcher matcher = Pattern.compile("\\b[A-Za-z_$][A-Za-z0-9_$]*\\b").matcher(value);
        String last = null;
        while (matcher.find()) {
            last = matcher.group();
        }
        return last;
    }

    private String extractBetween(String value, char open, char close) {
        if (value == null) {
            return null;
        }
        int start = value.indexOf(open);
        int end = value.lastIndexOf(close);
        return start >= 0 && end > start ? value.substring(start + 1, end) : null;
    }

    private List<String> extractInvocationArgs(String line, String methodName) {
        if (!StringUtils.hasText(line) || !StringUtils.hasText(methodName)) {
            return null;
        }
        int nameStart = line.indexOf(methodName + "(");
        if (nameStart < 0) {
            nameStart = line.indexOf("." + methodName + "(");
            if (nameStart >= 0) {
                nameStart++;
            }
        }
        if (nameStart < 0) {
            return null;
        }
        int open = line.indexOf('(', nameStart + methodName.length());
        if (open < 0) {
            return null;
        }
        int depth = 0;
        for (int i = open; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (ch == '(') {
                depth++;
            } else if (ch == ')') {
                depth--;
                if (depth == 0) {
                    return splitArguments(line.substring(open + 1, i));
                }
            }
        }
        return null;
    }

    private CallSiteBinding resolveCallSite(SemanticIndex index,
                                            MethodFrame caller,
                                            int lineNo,
                                            String line,
                                            String methodName) {
        if (index == null || caller == null || !StringUtils.hasText(methodName)) {
            return CallSiteBinding.unresolved(methodName, Collections.<String>emptyList(), "CALLER_OR_NAME_MISSING");
        }
        String cacheKey = caller.file + ":" + lineNo + ":" + methodName;
        CallSiteBinding cached = index.callBindings.get(cacheKey);
        if (cached != null) {
            return cached;
        }
        List<String> arguments = extractInvocationArgs(line, methodName);
        if (arguments == null) {
            CallSiteBinding unresolved = CallSiteBinding.unresolved(methodName,
                    Collections.<String>emptyList(), "INVOCATION_ARGUMENTS_UNRESOLVED");
            index.callBindings.put(cacheKey, unresolved);
            index.incompleteCallSiteCount++;
            return unresolved;
        }
        JvmInvocationSite bytecode = findJvmInvocation(index, caller, lineNo, methodName);
        String receiver = extractReceiverForInvocation(line, methodName);
        String concreteReceiver = receiverTypeFromConcreteState(caller, receiver);
        String declaredReceiver = receiverTypeFromState(caller, receiver);
        if (!StringUtils.hasText(declaredReceiver) && StringUtils.hasText(receiver)
                && Character.isUpperCase(receiver.charAt(0))) {
            declaredReceiver = receiver;
        }

        List<MethodFrame> candidates = new ArrayList<MethodFrame>();
        String descriptor = null;
        String owner = StringUtils.hasText(concreteReceiver) ? simpleTypeName(concreteReceiver)
                : StringUtils.hasText(declaredReceiver) ? simpleTypeName(declaredReceiver) : caller.className;
        if (bytecode != null) {
            owner = bytecode.getTargetOwner();
            descriptor = bytecode.getTargetDescriptor();
            for (MethodFrame method : index.methods) {
                if (!methodName.equals(method.methodName)
                        || !descriptorMatches(index, method, descriptor)
                        || !dispatchCompatible(index, caller, method, receiver, concreteReceiver, bytecode)) {
                    continue;
                }
                candidates.add(method);
            }
        } else {
            int bestScore = Integer.MIN_VALUE;
            for (MethodFrame method : index.methods) {
                if (!methodName.equals(method.methodName)
                        || !dispatchCompatible(index, caller, method, receiver, concreteReceiver, null)
                        || !argumentsCompatible(index, caller, method, arguments)) {
                    continue;
                }
                int score = overloadScore(index, caller, method, arguments);
                if (score > bestScore) {
                    candidates.clear();
                    bestScore = score;
                }
                if (score == bestScore) {
                    candidates.add(method);
                }
            }
            if (candidates.size() == 1) {
                descriptor = methodDescriptor(index, candidates.get(0));
                owner = candidates.get(0).ownerName;
            } else if (!candidates.isEmpty()) {
                Set<String> descriptors = new HashSet<String>();
                for (MethodFrame candidate : candidates) {
                    descriptors.add(methodDescriptor(index, candidate));
                }
                descriptor = descriptors.size() == 1 ? descriptors.iterator().next() : null;
            }
        }

        List<String> targetIds = new ArrayList<String>();
        for (MethodFrame target : candidates) {
            targetIds.add(methodBindingId(index, target));
        }
        boolean concrete = StringUtils.hasText(concreteReceiver);
        boolean qualifiedUnknown = StringUtils.hasText(receiver) && !concrete
                && !StringUtils.hasText(declaredReceiver);
        boolean complete = !candidates.isEmpty()
                && !qualifiedUnknown
                && (bytecode != null
                    ? (concrete || isDirectInvocation(bytecode)
                        || (!bytecode.isInterfaceCall() && index.classpathResolutionComplete
                            && candidates.size() == 1))
                    : (candidates.size() == 1
                        && allArgumentsPreciselyBound(index, caller, candidates.get(0), arguments)
                        && (!index.hasBytecodeIndex || index.classpathResolutionComplete)
                        && (!StringUtils.hasText(receiver) || concrete || isStaticallyNamedType(receiver))));
        String reason;
        if (complete) {
            reason = bytecode != null ? "JVM_OWNER_NAME_DESCRIPTOR" : "SOURCE_OWNER_NAME_DESCRIPTOR";
            index.exactCallBindingCount++;
        } else if (candidates.size() > 1) {
            reason = "MULTIPLE_DISPATCH_TARGETS";
            index.multiTargetCallSiteCount++;
            index.incompleteCallSiteCount++;
        } else if (candidates.isEmpty()) {
            reason = bytecode != null ? "TARGET_NOT_INDEXED" : "NO_UNIQUE_TARGET";
            index.incompleteCallSiteCount++;
        } else {
            reason = "TARGET_SET_INCOMPLETE";
            index.incompleteCallSiteCount++;
        }
        CallSiteBinding binding = new CallSiteBinding(owner, methodName, descriptor, arguments,
                candidates, targetIds, complete, reason);
        index.callBindings.put(cacheKey, binding);
        return binding;
    }

    private JvmInvocationSite findJvmInvocation(SemanticIndex index,
                                                MethodFrame caller,
                                                int lineNo,
                                                String methodName) {
        JvmInvocationSite fallback = null;
        String callerDescriptor = methodDescriptor(index, caller);
        for (JvmInvocationSite site : index.jvmInvocationSites) {
            if (!caller.ownerName.equals(site.getCallerOwner())
                    || !caller.methodName.equals(site.getCallerName())
                    || !methodName.equals(site.getTargetName())) {
                continue;
            }
            if (site.getLine() == lineNo) {
                return site;
            }
            if (site.getLine() < 0 && callerDescriptor.equals(site.getCallerDescriptor())) {
                fallback = site;
            }
        }
        return fallback;
    }

    private boolean dispatchCompatible(SemanticIndex index,
                                        MethodFrame caller,
                                        MethodFrame target,
                                        String receiver,
                                        String concreteReceiver,
                                        JvmInvocationSite bytecode) {
        if (target == null) {
            return false;
        }
        if (bytecode != null && StringUtils.hasText(bytecode.getTargetOwner())
                && !bytecode.getTargetOwner().equals(target.ownerName)
                && !typeMatches(index, bytecode.getTargetOwner(), target)
                && !simpleTypeName(bytecode.getTargetOwner()).equals(target.className)) {
            return false;
        }
        if (StringUtils.hasText(concreteReceiver)) {
            String concrete = simpleTypeName(concreteReceiver);
            return concrete.equals(target.className) || hasTypeRelation(index, concrete, target.className);
        }
        if (!StringUtils.hasText(receiver) || "this".equals(receiver)) {
            return caller.className.equals(target.className)
                    || hasTypeRelation(index, caller.className, target.className);
        }
        String declared = receiverTypeFromState(caller, receiver);
        if (!StringUtils.hasText(declared) && isStaticallyNamedType(receiver)) {
            declared = receiver;
        }
        if (!StringUtils.hasText(declared)) {
            return false;
        }
        String simple = simpleTypeName(declared);
        return simple.equals(target.className)
                || hasTypeRelation(index, target.className, simple)
                || hasTypeRelation(index, simple, target.className);
    }

    private String receiverTypeFromConcreteState(MethodFrame caller, String receiver) {
        if (caller == null || !StringUtils.hasText(receiver)) {
            return null;
        }
        String type = caller.variableConcreteTypes.get(receiver);
        if (!StringUtils.hasText(type)) {
            type = caller.fieldConcreteTypes.get(receiver);
        }
        return type;
    }

    private String receiverTypeFromState(MethodFrame caller, String receiver) {
        if (caller == null || !StringUtils.hasText(receiver)) {
            return null;
        }
        String type = receiverTypeFromConcreteState(caller, receiver);
        if (!StringUtils.hasText(type)) {
            type = caller.variableTypes.get(receiver);
        }
        if (!StringUtils.hasText(type)) {
            type = caller.fieldTypes.get(receiver);
        }
        return type;
    }

    private boolean isStaticallyNamedType(String receiver) {
        return StringUtils.hasText(receiver) && Character.isUpperCase(receiver.charAt(0));
    }

    private boolean isDirectInvocation(JvmInvocationSite site) {
        return site != null && (site.getOpcode() == org.objectweb.asm.Opcodes.INVOKESPECIAL
                || site.getOpcode() == org.objectweb.asm.Opcodes.INVOKESTATIC);
    }

    private int overloadScore(SemanticIndex index, MethodFrame caller, MethodFrame method, List<String> arguments) {
        int score = 0;
        for (int i = 0; i < arguments.size() && i < method.parameterTypes.size(); i++) {
            String actual = inferArgumentType(index, caller, arguments.get(i));
            String expected = method.parameterTypes.get(i);
            if (StringUtils.hasText(actual) && StringUtils.hasText(expected)
                    && boxedType(simpleTypeName(actual)).equals(boxedType(simpleTypeName(expected)))) {
                score += 4;
            } else if (StringUtils.hasText(actual)) {
                score += 1;
            }
        }
        return score;
    }

    private boolean allArgumentsPreciselyBound(SemanticIndex index,
                                               MethodFrame caller,
                                               MethodFrame target,
                                               List<String> arguments) {
        if (arguments == null || target == null || arguments.size() != target.parameterTypes.size()) {
            return false;
        }
        for (int i = 0; i < arguments.size(); i++) {
            String actual = inferArgumentType(index, caller, arguments.get(i));
            String expected = target.parameterTypes.get(i);
            if (!StringUtils.hasText(actual) || !StringUtils.hasText(expected)) {
                return false;
            }
            String boxedActual = boxedType(simpleTypeName(actual));
            String boxedExpected = boxedType(simpleTypeName(expected));
            boolean precise = boxedExpected.equals(boxedActual)
                    || "Object".equals(boxedExpected)
                    || hasTypeRelation(index, boxedActual, boxedExpected)
                    || isCommonCollectionAssignable(boxedExpected, boxedActual)
                    || ("CharSequence".equals(boxedExpected)
                        && ("String".equals(boxedActual) || "StringBuilder".equals(boxedActual)
                            || "StringBuffer".equals(boxedActual)));
            if (!precise) {
                return false;
            }
        }
        return true;
    }

    private boolean descriptorMatches(SemanticIndex index, MethodFrame method, String descriptor) {
        return StringUtils.hasText(descriptor)
                && normalizeDescriptor(methodDescriptor(index, method)).equals(normalizeDescriptor(descriptor));
    }

    private String methodBindingId(SemanticIndex index, MethodFrame method) {
        return method.ownerName + "." + method.methodName + methodDescriptor(index, method);
    }

    private String methodDescriptor(SemanticIndex index, MethodFrame method) {
        if (method == null) {
            return "()V";
        }
        StringBuilder descriptor = new StringBuilder("(");
        for (String type : method.parameterDescriptorTypes) {
            descriptor.append(jvmTypeDescriptor(index, type));
        }
        descriptor.append(')').append(jvmTypeDescriptor(index, method.returnType));
        return descriptor.toString();
    }

    private String jvmTypeDescriptor(SemanticIndex index, String type) {
        if (!StringUtils.hasText(type)) {
            return "Ljava/lang/Object;";
        }
        String normalized = type.trim().replace('.', '/');
        if (normalized.endsWith("...")) {
            normalized = normalized.substring(0, normalized.length() - 3) + "[]";
        }
        if (normalized.endsWith("[]")) {
            return "[" + jvmTypeDescriptor(index, normalized.substring(0, normalized.length() - 2));
        }
        if ("void".equals(normalized)) return "V";
        if ("boolean".equals(normalized)) return "Z";
        if ("byte".equals(normalized)) return "B";
        if ("char".equals(normalized)) return "C";
        if ("short".equals(normalized)) return "S";
        if ("int".equals(normalized)) return "I";
        if ("long".equals(normalized)) return "J";
        if ("float".equals(normalized)) return "F";
        if ("double".equals(normalized)) return "D";
        return "L" + resolveJvmObjectType(index, normalized) + ";";
    }

    private String resolveJvmObjectType(SemanticIndex index, String type) {
        if (!StringUtils.hasText(type) || type.indexOf('/') >= 0) {
            return type;
        }
        if (index != null) {
            String match = null;
            for (MethodFrame method : index.methods) {
                if (type.equals(method.className)) {
                    if (match != null && !match.equals(method.ownerName)) {
                        return type;
                    }
                    match = method.ownerName;
                }
            }
            if (StringUtils.hasText(match)) {
                return match.replace('.', '/');
            }
            for (String known : index.knownClasspathTypes) {
                if (type.equals(simpleTypeName(known)) && known.indexOf('.') >= 0) {
                    if (match != null && !match.equals(known)) {
                        return type;
                    }
                    match = known;
                }
            }
            if (StringUtils.hasText(match)) {
                return match.replace('.', '/');
            }
        }
        if ("String".equals(type) || "Object".equals(type) || "Boolean".equals(type)
                || "Character".equals(type) || "Byte".equals(type) || "Short".equals(type)
                || "Integer".equals(type) || "Long".equals(type) || "Float".equals(type)
                || "Double".equals(type) || "Throwable".equals(type) || "Exception".equals(type)) {
            return "java/lang/" + type;
        }
        if ("File".equals(type)) return "java/io/File";
        if ("Path".equals(type)) return "java/nio/file/Path";
        if ("List".equals(type) || "Map".equals(type) || "Set".equals(type)
                || "Collection".equals(type) || "Optional".equals(type)) {
            return "java/util/" + type;
        }
        return type;
    }

    private String normalizeDescriptor(String descriptor) {
        if (!StringUtils.hasText(descriptor)) {
            return "";
        }
        return descriptor.replace('.', '/');
    }

    private boolean argumentsCompatible(SemanticIndex index,
                                        MethodFrame caller,
                                        MethodFrame callee,
                                        List<String> args) {
        if (callee == null || args == null || args.size() != callee.parameterNames.size()) {
            return false;
        }
        for (int i = 0; i < args.size(); i++) {
            String expectedType = i < callee.parameterTypes.size() ? callee.parameterTypes.get(i) : null;
            String actualType = inferArgumentType(index, caller, args.get(i));
            if (!typesCompatible(index, expectedType, actualType)) {
                return false;
            }
        }
        return true;
    }

    private String inferArgumentType(SemanticIndex index, MethodFrame caller, String argument) {
        if (!StringUtils.hasText(argument)) {
            return null;
        }
        String expr = stripOuterParentheses(argument.trim());
        String castType = extractLeadingCastType(expr);
        if (StringUtils.hasText(castType)) {
            return castType;
        }
        java.util.regex.Matcher newMatcher = Pattern.compile("\\bnew\\s+([A-Za-z_$][A-Za-z0-9_$.<>\\[\\]]*)")
                .matcher(expr);
        if (newMatcher.find()) {
            return simpleTypeName(newMatcher.group(1));
        }
        if (expr.startsWith("\"")) {
            return "String";
        }
        if (expr.startsWith("'")) {
            return "char";
        }
        if ("true".equals(expr) || "false".equals(expr)) {
            return "boolean";
        }
        if ("null".equals(expr)) {
            return null;
        }
        if (expr.matches("[-+]?\\d+[lL]")) {
            return "long";
        }
        if (expr.matches("[-+]?\\d+\\.\\d+[fF]")) {
            return "float";
        }
        if (expr.matches("[-+]?\\d+\\.\\d+([dD])?")) {
            return "double";
        }
        if (expr.matches("[-+]?\\d+")) {
            return "int";
        }
        String id = lastIdentifier(expr);
        if (!StringUtils.hasText(id) || caller == null) {
            return null;
        }
        String type = caller.variableTypes.get(id);
        if (!StringUtils.hasText(type)) {
            type = caller.fieldTypes.get(id);
        }
        return StringUtils.hasText(type) ? simpleTypeName(type) : null;
    }

    private String stripOuterParentheses(String value) {
        String result = value;
        while (StringUtils.hasText(result) && result.startsWith("(") && result.endsWith(")")
                && findMatchingParen(result, 0) == result.length() - 1) {
            result = result.substring(1, result.length() - 1).trim();
        }
        return result;
    }

    private String extractLeadingCastType(String expr) {
        if (!StringUtils.hasText(expr) || !expr.startsWith("(")) {
            return null;
        }
        int close = findMatchingParen(expr, 0);
        if (close <= 1 || close >= expr.length() - 1) {
            return null;
        }
        String inside = expr.substring(1, close).trim();
        if (!inside.matches("[A-Za-z_$][A-Za-z0-9_$.<>\\[\\]]*")) {
            return null;
        }
        return simpleTypeName(inside);
    }

    private boolean typesCompatible(SemanticIndex index, String expectedType, String actualType) {
        if (!StringUtils.hasText(expectedType) || !StringUtils.hasText(actualType)) {
            return true;
        }
        String expected = boxedType(simpleTypeName(expectedType));
        String actual = boxedType(simpleTypeName(actualType));
        if (!StringUtils.hasText(expected) || !StringUtils.hasText(actual)) {
            return true;
        }
        if (expected.equals(actual) || "Object".equals(expected)) {
            return true;
        }
        if ("CharSequence".equals(expected)
                && ("String".equals(actual) || "StringBuilder".equals(actual) || "StringBuffer".equals(actual))) {
            return true;
        }
        if (isNumericType(expected) && isNumericType(actual)) {
            return true;
        }
        if (isCommonCollectionAssignable(expected, actual)) {
            return true;
        }
        if (hasTypeRelation(index, actual, expected)) {
            return true;
        }
        if (isKnownProjectType(index, expected) && isKnownProjectType(index, actual)) {
            return false;
        }
        return !isStrictType(expected) && !isStrictType(actual);
    }

    private boolean isKnownProjectType(SemanticIndex index, String type) {
        if (index == null || !StringUtils.hasText(type)) {
            return false;
        }
        String simple = simpleTypeName(type);
        if (index.knownClasspathTypes.contains(type) || index.knownClasspathTypes.contains(simple)) {
            return true;
        }
        if (index.classSuperTypes.containsKey(simple) || index.classInterfaces.containsKey(simple)) {
            return true;
        }
        for (Set<String> values : index.classSuperTypes.values()) {
            if (values != null && values.contains(simple)) {
                return true;
            }
        }
        for (Set<String> values : index.classInterfaces.values()) {
            if (values != null && values.contains(simple)) {
                return true;
            }
        }
        return false;
    }

    private boolean hasTypeRelation(SemanticIndex index, String actualType, String expectedType) {
        if (index == null || !StringUtils.hasText(actualType) || !StringUtils.hasText(expectedType)) {
            return false;
        }
        String actual = simpleTypeName(actualType);
        String expected = simpleTypeName(expectedType);
        if (actual.equals(expected)) {
            return true;
        }
        java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<String>();
        java.util.HashSet<String> visited = new java.util.HashSet<String>();
        queue.add(actual);
        while (!queue.isEmpty()) {
            String current = queue.removeFirst();
            if (!visited.add(current)) {
                continue;
            }
            if (expected.equals(current)) {
                return true;
            }
            Set<String> parents = index.classSuperTypes.get(current);
            if (parents != null) {
                queue.addAll(parents);
            }
            Set<String> interfaces = index.classInterfaces.get(current);
            if (interfaces != null) {
                queue.addAll(interfaces);
            }
        }
        return false;
    }

    private String boxedType(String type) {
        if (!StringUtils.hasText(type)) {
            return type;
        }
        if ("int".equals(type)) {
            return "Integer";
        }
        if ("long".equals(type)) {
            return "Long";
        }
        if ("double".equals(type)) {
            return "Double";
        }
        if ("float".equals(type)) {
            return "Float";
        }
        if ("boolean".equals(type)) {
            return "Boolean";
        }
        if ("char".equals(type)) {
            return "Character";
        }
        if ("byte".equals(type)) {
            return "Byte";
        }
        if ("short".equals(type)) {
            return "Short";
        }
        return type;
    }

    private boolean isNumericType(String type) {
        return "Integer".equals(type)
                || "Long".equals(type)
                || "Double".equals(type)
                || "Float".equals(type)
                || "Byte".equals(type)
                || "Short".equals(type);
    }

    private boolean isCommonCollectionAssignable(String expected, String actual) {
        if ("Collection".equals(expected)) {
            return "List".equals(actual) || "ArrayList".equals(actual) || "LinkedList".equals(actual)
                    || "Set".equals(actual) || "HashSet".equals(actual) || "Queue".equals(actual);
        }
        if ("List".equals(expected)) {
            return "ArrayList".equals(actual) || "LinkedList".equals(actual);
        }
        if ("Set".equals(expected)) {
            return "HashSet".equals(actual) || "LinkedHashSet".equals(actual) || "TreeSet".equals(actual);
        }
        if ("Map".equals(expected)) {
            return "HashMap".equals(actual) || "LinkedHashMap".equals(actual) || "TreeMap".equals(actual);
        }
        return false;
    }

    private boolean isStrictType(String type) {
        return "String".equals(type)
                || "File".equals(type)
                || "Path".equals(type)
                || "Boolean".equals(type)
                || "Character".equals(type)
                || isNumericType(type);
    }

    private String extractReceiverForInvocation(String line, String methodName) {
        if (!StringUtils.hasText(line) || !StringUtils.hasText(methodName)) {
            return null;
        }
        int idx = line.indexOf("." + methodName + "(");
        if (idx < 0) {
            return null;
        }
        String prefix = line.substring(0, idx);
        return lastIdentifier(prefix);
    }

    private List<String> splitArguments(String raw) {
        List<String> args = new ArrayList<String>();
        if (!StringUtils.hasText(raw)) {
            return args;
        }
        int depth = 0;
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (ch == '(' || ch == '[' || ch == '{') {
                depth++;
            } else if (ch == ')' || ch == ']' || ch == '}') {
                depth--;
            }
            if (ch == ',' && depth == 0) {
                args.add(current.toString().trim());
                current.setLength(0);
                continue;
            }
            current.append(ch);
        }
        if (current.length() > 0) {
            args.add(current.toString().trim());
        }
        return args;
    }

    private int count(String value, char target) {
        if (value == null) {
            return 0;
        }
        int total = 0;
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) == target) {
                total++;
            }
        }
        return total;
    }

    private boolean isJavaKeyword(String id) {
        return "class".equals(id)
                || "public".equals(id)
                || "private".equals(id)
                || "protected".equals(id)
                || "static".equals(id)
                || "final".equals(id)
                || "return".equals(id)
                || "new".equals(id)
                || "null".equals(id)
                || "true".equals(id)
                || "false".equals(id)
                || "String".equals(id)
                || "void".equals(id);
    }

    private String trimSnippet(String line) {
        if (line == null) {
            return null;
        }
        String trimmed = line.trim();
        return trimmed.length() > 220 ? trimmed.substring(0, 220) : trimmed;
    }

    private String normalize(String value) {
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }

    private String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }

    static boolean hasDataflowSource(List<Map<String, Object>> evidence) {
        if (evidence == null) {
            return false;
        }
        for (Map<String, Object> step : evidence) {
            if (step != null && "dataflow_source".equals(step.get("kind"))) {
                return true;
            }
        }
        return false;
    }

    static double tracedOrStatic(String proofStatus, List<Map<String, Object>> evidence) {
        if ("PROVEN".equals(proofStatus) && hasDataflowSource(evidence)) {
            return 1.0d;
        }
        return staticVerdictConfidence(proofStatus);
    }

    /** contracts/worker-v1/confidence-scale-v1.json staticVerdict (no chain formula). */
    static double staticVerdictConfidence(String proofStatus) {
        if ("PROVEN".equals(proofStatus)) {
            return 0.95d;
        }
        if ("INCONCLUSIVE".equals(proofStatus)) {
            return 0.30d;
        }
        if ("SANITIZED".equals(proofStatus) || "NOT_REACHABLE".equals(proofStatus)) {
            return 0.40d;
        }
        return 0.45d;
    }

    private boolean booleanOption(RuleSpec rule, String key) {
        if (rule == null || rule.getOptions() == null || !StringUtils.hasText(key)) {
            return false;
        }
        Object value = rule.getOptions().get(key);
        return Boolean.TRUE.equals(value) || "true".equalsIgnoreCase(String.valueOf(value));
    }

    private String textOption(RuleSpec rule, String key) {
        if (rule == null || rule.getOptions() == null || !StringUtils.hasText(key)) {
            return null;
        }
        return text(rule.getOptions().get(key));
    }

    private String firstTextOption(RuleSpec rule, String... keys) {
        if (keys == null) {
            return null;
        }
        for (String key : keys) {
            String value = textOption(rule, key);
            if (StringUtils.hasText(value)) {
                return value;
            }
        }
        return null;
    }

    private int number(Object value, int fallback) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        if (value != null) {
            try {
                return Integer.parseInt(String.valueOf(value));
            } catch (NumberFormatException ignored) {
            }
        }
        return fallback;
    }

    private String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private List<String> mergePatterns(List<String> base, List<String> extra) {
        List<String> result = new ArrayList<String>();
        if (base != null) {
            result.addAll(base);
        }
        if (extra != null) {
            result.addAll(extra);
        }
        return result;
    }

    private List<String> defaultSourcePatterns() {
        List<String> patterns = new ArrayList<String>();
        patterns.add("\\.getParameter\\s*\\(");
        patterns.add("\\.getHeader\\s*\\(");
        patterns.add("\\.getInputStream\\s*\\(");
        patterns.add("\\.getReader\\s*\\(");
        patterns.add("@RequestParam\\b");
        patterns.add("@RequestBody\\b");
        patterns.add("@PathVariable\\b");
        patterns.add("@RequestHeader\\b");
        patterns.add("@CookieValue\\b");
        patterns.add("@RequestPart\\b");
        patterns.add("@MatrixVariable\\b");
        patterns.add("@ModelAttribute\\b");
        // JAX-RS / Servlet 注解入口（TODO-175）
        patterns.add("@QueryParam\\b");
        patterns.add("@FormParam\\b");
        patterns.add("@HeaderParam\\b");
        patterns.add("@CookieParam\\b");
        patterns.add("@PathParam\\b");
        patterns.add("@BeanParam\\b");
        patterns.add("@WebServlet\\b");
        patterns.add("@WebFilter\\b");
        // JFinal / Vert.x 读取方法（J04-1；@Mapping/@Param 与 MapStruct/MyBatis 同名，走 Solon 文件级判定不进默认表）
        patterns.add("\\.getPara\\s*\\(");
        patterns.add("\\.getParaMap\\s*\\(");
        patterns.add("\\.getParaValues\\s*\\(");
        patterns.add("\\.getParam\\s*\\(");
        patterns.add("\\.getFormAttribute\\s*\\(");
        return patterns;
    }

    private List<String> defaultSanitizerPatterns() {
        List<String> patterns = new ArrayList<String>();
        patterns.add("escapeHtml");
        patterns.add("StringEscapeUtils");
        patterns.add("URLEncoder\\.encode");
        patterns.add("HtmlUtils\\.htmlEscape");
        return patterns;
    }

    private long parseRuleKey(RuleSpec rule) {
        if (rule != null && StringUtils.hasText(rule.getRuleCode())) {
            String code = rule.getRuleCode().trim();
            int idx = code.lastIndexOf(':');
            if (idx >= 0 && idx + 1 < code.length()) {
                try {
                    return Long.parseLong(code.substring(idx + 1));
                } catch (NumberFormatException ignored) {
                }
            }
            return Math.abs((long) code.hashCode());
        }
        return 0L;
    }

    /**
     * 每条规则一个结果键，包内唯一。ruleCode 形如 sast:&lt;id&gt; 时键就是平台规则 id；没有 id 的规则包
     * （CLI 默认包、自定义包）按编码取哈希，而编码本身可能重复——CLI 默认包的编码由规则名转写而来，
     * 同字数的中文名是同一个编码。键重复时后一条规则的结果会覆盖前一条，所以重复的键按出现次序换键。
     */
    private List<Long> distinctRuleKeys(List<RuleSpec> rules) {
        List<Long> keys = new ArrayList<Long>(rules.size());
        Set<Long> taken = new HashSet<Long>();
        for (RuleSpec rule : rules) {
            long key = parseRuleKey(rule);
            String code = rule == null ? null : rule.getRuleCode();
            for (int ordinal = 1; !taken.add(key); ordinal++) {
                key = Math.abs((long) (code + "#" + ordinal).hashCode());
            }
            keys.add(key);
        }
        return keys;
    }

    private static final class PatternMatcher {
        private final Pattern regex;
        private final String literal;
        private final boolean wordLikeLiteral;

        private PatternMatcher(Pattern regex, String literal, boolean wordLikeLiteral) {
            this.regex = regex;
            this.literal = literal;
            this.wordLikeLiteral = wordLikeLiteral;
        }

        static PatternMatcher regex(Pattern regex) {
            return new PatternMatcher(regex, null, false);
        }

        static PatternMatcher literal(String literal) {
            return new PatternMatcher(null, literal, isWordLikeLiteral(literal));
        }

        boolean matches(String line, String normalized) {
            if (regex != null) {
                return regex.matcher(line).find();
            }
            if (literal == null) {
                return false;
            }
            if (!wordLikeLiteral) {
                return normalized.contains(literal);
            }
            int index = normalized.indexOf(literal);
            while (index >= 0) {
                boolean leftOk = index == 0 || !isWordChar(normalized.charAt(index - 1));
                int end = index + literal.length();
                boolean rightOk = end >= normalized.length() || !isWordChar(normalized.charAt(end));
                if (leftOk && rightOk) {
                    return true;
                }
                index = normalized.indexOf(literal, index + 1);
            }
            return false;
        }

        private static boolean isWordLikeLiteral(String value) {
            return StringUtils.hasText(value) && value.matches("[A-Za-z_$][A-Za-z0-9_$]*");
        }

        private static boolean isWordChar(char ch) {
            return Character.isLetterOrDigit(ch) || ch == '_' || ch == '$';
        }
    }

    private static final class SourceHit {
        private final String file;
        private final int line;
        private final String snippet;

        private SourceHit(String file, int line, String snippet) {
            this.file = file;
            this.line = line;
            this.snippet = snippet;
        }
    }

    private static final class CodeStatement {
        private final String code;
        private final String raw;
        private final int endLine;

        private CodeStatement(String code, String raw, int endLine) {
            this.code = code;
            this.raw = raw;
            this.endLine = endLine;
        }
    }

    private static final class TypeScope {
        private final String className;
        private final String ownerName;
        private final Set<String> implementedTypes;
        private final Map<String, String> fieldTypes;
        private final Map<String, String> fieldConcreteTypes;
        private final int bodyDepth;

        private TypeScope(String className,
                          String ownerName,
                          Set<String> implementedTypes,
                          Map<String, String> fieldTypes,
                          Map<String, String> fieldConcreteTypes,
                          int bodyDepth) {
            this.className = className;
            this.ownerName = ownerName;
            this.implementedTypes = implementedTypes;
            this.fieldTypes = fieldTypes;
            this.fieldConcreteTypes = fieldConcreteTypes;
            this.bodyDepth = bodyDepth;
        }
    }

    private static final class SemanticIndex {
        private final List<MethodFrame> methods = new ArrayList<MethodFrame>();
        private final List<SourceHit> sourceHits = new ArrayList<SourceHit>();
        private final List<JvmInvocationSite> jvmInvocationSites = new ArrayList<JvmInvocationSite>();
        private final Map<String, CallSiteBinding> callBindings = new LinkedHashMap<String, CallSiteBinding>();
        private final Map<String, Set<String>> classInterfaces = new LinkedHashMap<String, Set<String>>();
        private final Map<String, Set<String>> classSuperTypes = new LinkedHashMap<String, Set<String>>();
        private final Set<String> knownClasspathTypes = new HashSet<String>();
        private final Map<String, TaintEvidence> fieldTaints = new LinkedHashMap<String, TaintEvidence>();
        private final Map<String, TaintEvidence> objectFieldTaints =
                new LinkedHashMap<String, TaintEvidence>();
        private final Set<String> ambiguousFieldKeys = new java.util.LinkedHashSet<String>();
        private final Set<String> collectionPropagationEvents = new HashSet<String>();
        private int interproceduralPropagationCount;
        private int crossFilePropagationCount;
        private int typedReceiverPropagationCount;
        private int fieldTaintPropagationCount;
        private int returnTaintPropagationCount;
        private int collectionTaintPropagationCount;
        private int accessorTaintPropagationCount;
        private int methodSummaryCount;
        private int recursiveSccCount;
        private int recursiveSccIterationCount;
        private boolean recursiveSummaryBudgetExceeded;
        private final Set<MethodFrame> recursiveMethods = new java.util.LinkedHashSet<MethodFrame>();
        private int exactCallBindingCount;
        private int multiTargetCallSiteCount;
        private int incompleteCallSiteCount;
        private boolean classpathResolutionComplete;
        private boolean hasBytecodeIndex;

        void addMethod(MethodFrame method) {
            methods.add(method);
        }

        MethodFrame findMethod(String file, int line) {
            for (MethodFrame method : methods) {
                if (method.file.equals(file) && line >= method.startLine && line <= method.endLine) {
                    return method;
                }
            }
            return null;
        }

        List<MethodFrame> findCallableMethods(String file) {
            List<MethodFrame> result = new ArrayList<MethodFrame>();
            for (MethodFrame method : methods) {
                if (method.file.equals(file) || !method.parameterNames.isEmpty()) {
                    result.add(method);
                }
            }
            return result;
        }

        void recordCollectionPropagation(String file, int line, String target) {
            if (collectionPropagationEvents.add(file + ":" + line + ":" + target)) {
                collectionTaintPropagationCount++;
            }
        }
    }

    private static final class CallSiteBinding {
        private final String owner;
        private final String methodName;
        private final String descriptor;
        private final List<String> arguments;
        private final List<MethodFrame> targets;
        private final List<String> resolvedTargetIds;
        private final boolean targetSetComplete;
        private final String reason;

        private CallSiteBinding(String owner,
                                String methodName,
                                String descriptor,
                                List<String> arguments,
                                List<MethodFrame> targets,
                                List<String> resolvedTargetIds,
                                boolean targetSetComplete,
                                String reason) {
            this.owner = owner;
            this.methodName = methodName;
            this.descriptor = descriptor;
            this.arguments = arguments != null ? arguments : Collections.<String>emptyList();
            this.targets = targets != null ? targets : Collections.<MethodFrame>emptyList();
            this.resolvedTargetIds = resolvedTargetIds != null
                    ? resolvedTargetIds : Collections.<String>emptyList();
            this.targetSetComplete = targetSetComplete;
            this.reason = reason;
        }

        static CallSiteBinding unresolved(String methodName, List<String> arguments, String reason) {
            return new CallSiteBinding(null, methodName, null, arguments,
                    Collections.<MethodFrame>emptyList(), Collections.<String>emptyList(), false, reason);
        }
    }

    private static final class MethodFrame {
        private final String file;
        private final String className;
        private final String ownerName;
        private final Set<String> implementedTypes;
        private final Map<String, String> fieldTypes;
        private final Map<String, String> fieldConcreteTypes;
        private final String methodName;
        private final String returnType;
        private final int startLine;
        private int endLine;
        private int braceDepth = 0;
        private boolean requestEntry;
        private String annotation;
        private final List<String> parameterNames = new ArrayList<String>();
        private final List<String> parameterTypes = new ArrayList<String>();
        private final List<String> parameterDescriptorTypes = new ArrayList<String>();
        private final Map<String, String> variableTypes = new LinkedHashMap<String, String>();
        private final Map<String, String> variableConcreteTypes = new LinkedHashMap<String, String>();
        private final Map<String, Integer> variableDeclarationLines = new LinkedHashMap<String, Integer>();
        private final Map<Integer, String> lines = new LinkedHashMap<Integer, String>();
        private final Map<String, TaintEvidence> entryTaints = new LinkedHashMap<String, TaintEvidence>();
        private final Map<Integer, Map<String, TaintEvidence>> externalTaintsByLine =
                new LinkedHashMap<Integer, Map<String, TaintEvidence>>();
        private final Map<String, TaintEvidence> tainted = new LinkedHashMap<String, TaintEvidence>();
        private final Map<String, TaintEvidence> collectionKeyTaints = new LinkedHashMap<String, TaintEvidence>();
        private final Map<String, Set<String>> listPointsTo =
                new LinkedHashMap<String, Set<String>>();
        private final Map<String, ListState> listHeap = new LinkedHashMap<String, ListState>();
        private final Map<String, Integer> listViewOffsets = new LinkedHashMap<String, Integer>();
        private final Map<String, Integer> listViewLengths = new LinkedHashMap<String, Integer>();
        private final Map<String, IteratorState> iteratorStates =
                new LinkedHashMap<String, IteratorState>();
        private final Set<String> arrayVariables = new java.util.LinkedHashSet<String>();
        private final Map<String, Set<String>> arrayPointsTo =
                new LinkedHashMap<String, Set<String>>();
        private final Map<String, ListState> arrayHeap = new LinkedHashMap<String, ListState>();
        private final Map<String, Map<String, ListState>> arrayNestedHeap =
                new LinkedHashMap<String, Map<String, ListState>>();
        private final Map<String, Set<String>> mapPointsTo = new LinkedHashMap<String, Set<String>>();
        private final Map<String, MapState> mapHeap = new LinkedHashMap<String, MapState>();
        private final Map<String, Set<String>> optionalPointsTo = new LinkedHashMap<String, Set<String>>();
        private final Map<String, OptionalState> optionalHeap = new LinkedHashMap<String, OptionalState>();
        private final Map<String, Set<String>> objectPointsTo = new LinkedHashMap<String, Set<String>>();
        private final Map<String, Set<String>> objectParameterPointsTo =
                new LinkedHashMap<String, Set<String>>();
        private final Map<String, Set<String>> objectAllocationSites =
                new LinkedHashMap<String, Set<String>>();
        private final Map<Integer, Map<String, TaintEvidence>> taintSnapshots =
                new LinkedHashMap<Integer, Map<String, TaintEvidence>>();
        private final Map<Integer, Map<String, TaintEvidence>> collectionTaintSnapshots =
                new LinkedHashMap<Integer, Map<String, TaintEvidence>>();
        private final Map<Integer, Map<String, Set<String>>> listPointsToSnapshots =
                new LinkedHashMap<Integer, Map<String, Set<String>>>();
        private final Map<Integer, Map<String, ListState>> listHeapSnapshots =
                new LinkedHashMap<Integer, Map<String, ListState>>();
        private final Map<Integer, Map<String, Set<String>>> arrayPointsToSnapshots =
                new LinkedHashMap<Integer, Map<String, Set<String>>>();
        private final Map<Integer, Map<String, ListState>> arrayHeapSnapshots =
                new LinkedHashMap<Integer, Map<String, ListState>>();
        private final Map<Integer, Map<String, Map<String, ListState>>> arrayNestedHeapSnapshots =
                new LinkedHashMap<Integer, Map<String, Map<String, ListState>>>();
        private final Map<Integer, Map<String, Set<String>>> mapPointsToSnapshots =
                new LinkedHashMap<Integer, Map<String, Set<String>>>();
        private final Map<Integer, Map<String, MapState>> mapHeapSnapshots =
                new LinkedHashMap<Integer, Map<String, MapState>>();
        private final Map<Integer, Map<String, Set<String>>> optionalPointsToSnapshots =
                new LinkedHashMap<Integer, Map<String, Set<String>>>();
        private final Map<Integer, Map<String, OptionalState>> optionalHeapSnapshots =
                new LinkedHashMap<Integer, Map<String, OptionalState>>();
        private final Map<Integer, Map<String, Set<String>>> objectPointsToSnapshots =
                new LinkedHashMap<Integer, Map<String, Set<String>>>();
        private MethodControlFlow controlFlow;
        private MethodFlowAnalysis flowAnalysis;

        private MethodFrame(String file,
                            String className,
                            String ownerName,
                            Set<String> implementedTypes,
                            Map<String, String> fieldTypes,
                            Map<String, String> fieldConcreteTypes,
                            String methodName,
                            String returnType,
                            int startLine) {
            this.file = file;
            this.className = className;
            this.ownerName = ownerName;
            this.implementedTypes = implementedTypes != null
                    ? new HashSet<String>(implementedTypes)
                    : new HashSet<String>();
            this.fieldTypes = fieldTypes != null
                    ? new LinkedHashMap<String, String>(fieldTypes)
                    : new LinkedHashMap<String, String>();
            this.fieldConcreteTypes = fieldConcreteTypes != null
                    ? new LinkedHashMap<String, String>(fieldConcreteTypes)
                    : new LinkedHashMap<String, String>();
            this.methodName = methodName;
            this.returnType = returnType;
            this.startLine = startLine;
            this.endLine = startLine;
        }

        private MethodFrame copyWithoutTaint() {
            MethodFrame copy = new MethodFrame(
                    file, className, ownerName, implementedTypes, fieldTypes, fieldConcreteTypes,
                    methodName, returnType, startLine);
            copy.endLine = endLine;
            copy.requestEntry = requestEntry;
            copy.annotation = annotation;
            copy.parameterNames.addAll(parameterNames);
            copy.parameterTypes.addAll(parameterTypes);
            copy.parameterDescriptorTypes.addAll(parameterDescriptorTypes);
            copy.variableTypes.putAll(variableTypes);
            copy.variableConcreteTypes.putAll(variableConcreteTypes);
            copy.variableDeclarationLines.putAll(variableDeclarationLines);
            copy.lines.putAll(lines);
            copy.arrayVariables.addAll(arrayVariables);
            copy.controlFlow = controlFlow;
            copy.flowAnalysis = controlFlow != null ? new MethodFlowAnalysis(controlFlow) : null;
            return copy;
        }

        private void resetFlowState() {
            tainted.clear();
            tainted.putAll(entryTaints);
            collectionKeyTaints.clear();
            listPointsTo.clear();
            listHeap.clear();
            listViewOffsets.clear();
            listViewLengths.clear();
            iteratorStates.clear();
            arrayPointsTo.clear();
            arrayHeap.clear();
            arrayNestedHeap.clear();
            mapPointsTo.clear();
            mapHeap.clear();
            optionalPointsTo.clear();
            optionalHeap.clear();
            objectPointsTo.clear();
            objectAllocationSites.clear();
            taintSnapshots.clear();
            collectionTaintSnapshots.clear();
            listPointsToSnapshots.clear();
            listHeapSnapshots.clear();
            arrayPointsToSnapshots.clear();
            arrayHeapSnapshots.clear();
            arrayNestedHeapSnapshots.clear();
            mapPointsToSnapshots.clear();
            mapHeapSnapshots.clear();
            optionalPointsToSnapshots.clear();
            optionalHeapSnapshots.clear();
            objectPointsToSnapshots.clear();
        }

        private void captureFlowSnapshot(int lineNo) {
            taintSnapshots.put(lineNo, new LinkedHashMap<String, TaintEvidence>(tainted));
            collectionTaintSnapshots.put(
                    lineNo,
                    new LinkedHashMap<String, TaintEvidence>(collectionKeyTaints));
            Map<String, Set<String>> pointsToSnapshot = new LinkedHashMap<String, Set<String>>();
            for (Map.Entry<String, Set<String>> entry : listPointsTo.entrySet()) {
                pointsToSnapshot.put(entry.getKey(), new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            listPointsToSnapshots.put(lineNo, pointsToSnapshot);
            Map<String, ListState> heapSnapshot = new LinkedHashMap<String, ListState>();
            for (Map.Entry<String, ListState> entry : listHeap.entrySet()) {
                heapSnapshot.put(entry.getKey(), entry.getValue().copy());
            }
            listHeapSnapshots.put(lineNo, heapSnapshot);
            Map<String, Set<String>> arrayPointsToSnapshot = new LinkedHashMap<String, Set<String>>();
            for (Map.Entry<String, Set<String>> entry : arrayPointsTo.entrySet()) {
                arrayPointsToSnapshot.put(entry.getKey(), new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            arrayPointsToSnapshots.put(lineNo, arrayPointsToSnapshot);
            Map<String, ListState> arrayHeapSnapshot = new LinkedHashMap<String, ListState>();
            for (Map.Entry<String, ListState> entry : arrayHeap.entrySet()) {
                arrayHeapSnapshot.put(entry.getKey(), entry.getValue().copy());
            }
            arrayHeapSnapshots.put(lineNo, arrayHeapSnapshot);
            Map<String, Map<String, ListState>> nestedSnapshot = new LinkedHashMap<String, Map<String, ListState>>();
            for (Map.Entry<String, Map<String, ListState>> entry : arrayNestedHeap.entrySet()) {
                Map<String, ListState> rows = new LinkedHashMap<String, ListState>();
                for (Map.Entry<String, ListState> row : entry.getValue().entrySet()) {
                    rows.put(row.getKey(), row.getValue().copy());
                }
                nestedSnapshot.put(entry.getKey(), rows);
            }
            arrayNestedHeapSnapshots.put(lineNo, nestedSnapshot);
            Map<String, Set<String>> mapPointsToSnapshot = new LinkedHashMap<String, Set<String>>();
            for (Map.Entry<String, Set<String>> entry : mapPointsTo.entrySet()) {
                mapPointsToSnapshot.put(entry.getKey(), new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            mapPointsToSnapshots.put(lineNo, mapPointsToSnapshot);
            Map<String, MapState> mapHeapSnapshot = new LinkedHashMap<String, MapState>();
            for (Map.Entry<String, MapState> entry : mapHeap.entrySet()) {
                mapHeapSnapshot.put(entry.getKey(), entry.getValue().copy());
            }
            mapHeapSnapshots.put(lineNo, mapHeapSnapshot);
            Map<String, Set<String>> optionalPointsToSnapshot = new LinkedHashMap<String, Set<String>>();
            for (Map.Entry<String, Set<String>> entry : optionalPointsTo.entrySet()) {
                optionalPointsToSnapshot.put(entry.getKey(),
                        new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            optionalPointsToSnapshots.put(lineNo, optionalPointsToSnapshot);
            Map<String, OptionalState> optionalHeapSnapshot = new LinkedHashMap<String, OptionalState>();
            for (Map.Entry<String, OptionalState> entry : optionalHeap.entrySet()) {
                optionalHeapSnapshot.put(entry.getKey(), entry.getValue().copy());
            }
            optionalHeapSnapshots.put(lineNo, optionalHeapSnapshot);
            Map<String, Set<String>> objectPointsToSnapshot = new LinkedHashMap<String, Set<String>>();
            for (Map.Entry<String, Set<String>> entry : objectPointsTo.entrySet()) {
                objectPointsToSnapshot.put(entry.getKey(),
                        new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            objectPointsToSnapshots.put(lineNo, objectPointsToSnapshot);
        }
    }

    private static final class MethodControlFlow {
        private static final int EXIT_NODE = -1;

        private final Map<Integer, Set<Integer>> successors = new LinkedHashMap<Integer, Set<Integer>>();
        private final Map<Integer, Set<Integer>> predecessors = new LinkedHashMap<Integer, Set<Integer>>();
        private final Set<Integer> nodes = new java.util.LinkedHashSet<Integer>();
        private final Set<String> exceptionalEdges = new java.util.LinkedHashSet<String>();
        private final List<String> degradationReasons = new ArrayList<String>();
        private final Map<Integer, Set<Integer>> dominators = new LinkedHashMap<Integer, Set<Integer>>();

        private MethodControlFlow(MethodFrame method) {
        }

        private void addNode(Integer node) {
            if (node == null) {
                return;
            }
            nodes.add(node);
            if (!successors.containsKey(node)) {
                successors.put(node, new java.util.LinkedHashSet<Integer>());
            }
            if (!predecessors.containsKey(node)) {
                predecessors.put(node, new java.util.LinkedHashSet<Integer>());
            }
        }

        private void addEdge(int from, int to) {
            addNode(from);
            if (to != EXIT_NODE) {
                addNode(to);
            }
            Set<Integer> next = successors.get(from);
            if (next.add(to) && to != EXIT_NODE) {
                predecessors.get(to).add(from);
            }
        }

        private void addExceptionalEdge(int from, int to) {
            addEdge(from, to);
            exceptionalEdges.add(from + ":" + to);
        }

        private void setSuccessors(int from, int... targets) {
            addNode(from);
            Set<Integer> current = successors.get(from);
            for (Integer target : new ArrayList<Integer>(current)) {
                if (target != EXIT_NODE) {
                    predecessors.get(target).remove(from);
                }
            }
            current.clear();
            if (targets == null || targets.length == 0) {
                current.add(EXIT_NODE);
                return;
            }
            for (int target : targets) {
                addEdge(from, target);
            }
        }

        private Set<Integer> successors(int node) {
            Set<Integer> next = successors.get(node);
            return next != null ? next : Collections.<Integer>emptySet();
        }

        private int entryNode() {
            return nodes.isEmpty() ? EXIT_NODE : nodes.iterator().next();
        }

        private int edgeCount() {
            int count = 0;
            for (Set<Integer> next : successors.values()) {
                count += next.size();
            }
            return count;
        }

        private void degrade(String reason) {
            if (StringUtils.hasText(reason) && !degradationReasons.contains(reason)) {
                degradationReasons.add(reason);
            }
        }

        private boolean isComplete() {
            return degradationReasons.isEmpty();
        }

        private void calculateDominators() {
            dominators.clear();
            int entry = entryNode();
            if (entry == EXIT_NODE) {
                return;
            }
            Set<Integer> reachable = reachableNodes(entry);
            for (Integer node : reachable) {
                Set<Integer> initial = new java.util.LinkedHashSet<Integer>();
                if (node.intValue() == entry) {
                    initial.add(entry);
                } else {
                    initial.addAll(reachable);
                }
                dominators.put(node, initial);
            }
            boolean changed;
            do {
                changed = false;
                for (Integer node : reachable) {
                    if (node.intValue() == entry) {
                        continue;
                    }
                    Set<Integer> intersection = null;
                    Set<Integer> incoming = predecessors.get(node);
                    if (incoming != null) {
                        for (Integer predecessor : incoming) {
                            Set<Integer> predecessorDom = dominators.get(predecessor);
                            if (predecessorDom == null) {
                                continue;
                            }
                            if (intersection == null) {
                                intersection = new java.util.LinkedHashSet<Integer>(predecessorDom);
                            } else {
                                intersection.retainAll(predecessorDom);
                            }
                        }
                    }
                    if (intersection == null) {
                        intersection = new java.util.LinkedHashSet<Integer>();
                    }
                    intersection.add(node);
                    if (!intersection.equals(dominators.get(node))) {
                        dominators.put(node, intersection);
                        changed = true;
                    }
                }
            } while (changed);
        }

        private Set<Integer> reachableNodes(int entry) {
            Set<Integer> reachable = new java.util.LinkedHashSet<Integer>();
            java.util.ArrayDeque<Integer> queue = new java.util.ArrayDeque<Integer>();
            queue.add(entry);
            while (!queue.isEmpty()) {
                Integer node = queue.removeFirst();
                if (!reachable.add(node)) {
                    continue;
                }
                for (Integer next : successors(node)) {
                    if (next != null && next.intValue() != EXIT_NODE) {
                        queue.addLast(next);
                    }
                }
            }
            return reachable;
        }

        private boolean dominates(int dominator, int node) {
            Set<Integer> values = dominators.get(node);
            return values != null && values.contains(dominator);
        }
    }

    private static final class ListCell {
        private static final int CLEAN = 0;
        private static final int TAINTED = 1;
        private static final int UNKNOWN = 2;

        private final int kind;
        private final TaintEvidence evidence;

        private ListCell(int kind, TaintEvidence evidence) {
            this.kind = kind;
            this.evidence = evidence;
        }

        private static ListCell clean() {
            return new ListCell(CLEAN, null);
        }

        private static ListCell tainted(TaintEvidence evidence) {
            return evidence != null ? new ListCell(TAINTED, evidence) : unknown();
        }

        private static ListCell unknown() {
            return new ListCell(UNKNOWN, null);
        }

        private ListCell copy() {
            return new ListCell(kind, evidence);
        }

        private ListCell withOperation(String receiver,
                                       String operation,
                                       String index,
                                       String file,
                                       int line,
                                       String snippet) {
            return kind == TAINTED && evidence != null
                    ? new ListCell(TAINTED, evidence.withOperation(
                    receiver, operation, index, file, line, snippet))
                    : this;
        }

        private ListCell merge(ListCell other) {
            if (other == null) {
                return unknown();
            }
            if (kind == TAINTED || other.kind == TAINTED) {
                return kind == TAINTED ? this : other;
            }
            if (kind == CLEAN && other.kind == CLEAN) {
                return clean();
            }
            return unknown();
        }
    }

    private static final class ListRead {
        private final TaintEvidence evidence;
        private final String incompleteReason;

        private ListRead(TaintEvidence evidence, String incompleteReason) {
            this.evidence = evidence;
            this.incompleteReason = incompleteReason;
        }

        private static ListRead unknown(String reason) {
            return new ListRead(null, reason);
        }
    }

    private static final class ListState {
        private final List<ListCell> cells = new ArrayList<ListCell>();
        private int lengthMin;
        private int lengthMax = -1;
        private boolean unknownStructure;
        private String uncertaintyReason;
        private TaintEvidence unknownEvidence;

        private ListState copy() {
            ListState copy = new ListState();
            copy.lengthMin = lengthMin;
            copy.lengthMax = lengthMax;
            copy.unknownStructure = unknownStructure;
            copy.uncertaintyReason = uncertaintyReason;
            copy.unknownEvidence = unknownEvidence;
            for (ListCell cell : cells) {
                copy.cells.add(cell != null ? cell.copy() : ListCell.unknown());
            }
            return copy;
        }

        private void add(ListCell cell) {
            cells.add(cell != null ? cell : ListCell.unknown());
            if (lengthMax >= 0) {
                lengthMin = cells.size();
                lengthMax = cells.size();
            } else {
                lengthMin = Math.min(lengthMin, cells.size());
            }
        }

        private void setLengthRange(int min, int max) {
            lengthMin = Math.max(0, min);
            lengthMax = max < 0 ? -1 : Math.max(lengthMin, max);
        }

        private void set(int index, ListCell cell) {
            if (index < 0 || index >= cells.size()) {
                unknownStructure = true;
                return;
            }
            cells.set(index, cell != null ? cell : ListCell.unknown());
        }

        private void remove(int index) {
            if (index < 0 || index >= cells.size()) {
                unknownStructure = true;
                return;
            }
            cells.remove(index);
            if (lengthMax >= 0) {
                lengthMin = cells.size();
                lengthMax = cells.size();
            }
        }

        private void removeRange(int from, int length) {
            if (from < 0 || length < 0 || from > cells.size() || from + length > cells.size()) {
                markUnknownStructure("COLLECTION_VIEW_INCOMPLETE");
                return;
            }
            for (int i = 0; i < length; i++) {
                cells.remove(from);
            }
        }

        private void clear() {
            cells.clear();
            lengthMin = 0;
            lengthMax = 0;
        }

        private void markUnknownStructure(String reason) {
            unknownStructure = true;
            if (!StringUtils.hasText(uncertaintyReason) && StringUtils.hasText(reason)) {
                uncertaintyReason = reason;
            }
            for (int i = 0; i < cells.size(); i++) {
                ListCell cell = cells.get(i);
                if (cell == null || cell.kind != ListCell.TAINTED) {
                    cells.set(i, ListCell.unknown());
                }
            }
        }

        private void markEscaped(TaintEvidence evidence,
                                 List<String> variables,
                                 String operation,
                                 String file,
                                 int line,
                                 String snippet) {
            markUnknownStructure("HEAP_ESCAPE_UNKNOWN");
            for (int i = 0; i < cells.size(); i++) {
                ListCell cell = cells.get(i);
                if (cell != null && cell.kind == ListCell.TAINTED && cell.evidence != null) {
                    cells.set(i, ListCell.tainted(cell.evidence
                            .withHeapOperation(variables, operation, file, line, snippet)
                            .withIncomplete("HEAP_ESCAPE_UNKNOWN")));
                }
            }
            if (unknownEvidence != null) {
                unknownEvidence = unknownEvidence
                        .withHeapOperation(variables, operation, file, line, snippet)
                        .withIncomplete("HEAP_ESCAPE_UNKNOWN");
            }
            if (evidence != null) {
                unknownEvidence = evidence;
            }
        }

        private void annotateTaintedCells(String receiver,
                                          String operation,
                                          String index,
                                          String file,
                                          int line,
                                          String snippet) {
            for (int i = 0; i < cells.size(); i++) {
                ListCell cell = cells.get(i);
                if (cell != null && cell.kind == ListCell.TAINTED) {
                    cells.set(i, cell.withOperation(receiver, operation, index, file, line, snippet));
                }
            }
        }

        private ListRead read(Integer index) {
            if (index != null && index.intValue() >= 0 && index.intValue() < cells.size()) {
                ListCell cell = cells.get(index.intValue());
                if (cell != null && cell.kind == ListCell.TAINTED) {
                    return new ListRead(cell.evidence,
                            unknownStructure ? defaultReason() : null);
                }
                if (unknownStructure) {
                    for (ListCell possible : cells) {
                        if (possible != null && possible.kind == ListCell.TAINTED) {
                            return new ListRead(possible.evidence, defaultReason());
                        }
                    }
                    if (unknownEvidence != null) {
                        return new ListRead(unknownEvidence, defaultReason());
                    }
                }
                return new ListRead(null, unknownStructure || (cell != null && cell.kind == ListCell.UNKNOWN)
                        ? defaultReason() : null);
            }
            TaintEvidence taint = unknownEvidence;
            for (ListCell cell : cells) {
                if (cell != null && cell.kind == ListCell.TAINTED) {
                    taint = cell.evidence;
                    break;
                }
            }
            String reason = StringUtils.hasText(uncertaintyReason)
                    ? uncertaintyReason : "COLLECTION_INDEX_INCOMPLETE";
            return taint != null ? new ListRead(taint, reason) : ListRead.unknown(reason);
        }

        private String defaultReason() {
            return StringUtils.hasText(uncertaintyReason)
                    ? uncertaintyReason : "COLLECTION_INDEX_INCOMPLETE";
        }

        private ListState merge(ListState other) {
            ListState merged = new ListState();
            if (other == null) {
                merged.markUnknownStructure("HEAP_POINTS_TO_INCOMPLETE");
                return merged;
            }
            int max = Math.max(cells.size(), other.cells.size());
            for (int i = 0; i < max; i++) {
                ListCell left = i < cells.size() ? cells.get(i) : ListCell.unknown();
                ListCell right = i < other.cells.size() ? other.cells.get(i) : ListCell.unknown();
                merged.cells.add(left.merge(right));
            }
            merged.unknownStructure = unknownStructure || other.unknownStructure
                    || cells.size() != other.cells.size();
            merged.lengthMin = Math.min(lengthMin, other.lengthMin);
            if (lengthMax < 0 || other.lengthMax < 0) {
                merged.lengthMax = -1;
            } else {
                merged.lengthMax = Math.max(lengthMax, other.lengthMax);
            }
            merged.uncertaintyReason = StringUtils.hasText(uncertaintyReason)
                    ? uncertaintyReason : other.uncertaintyReason;
            if (!StringUtils.hasText(merged.uncertaintyReason) && cells.size() != other.cells.size()) {
                merged.uncertaintyReason = "HEAP_POINTS_TO_INCOMPLETE";
            }
            merged.unknownEvidence = unknownEvidence != null ? unknownEvidence : other.unknownEvidence;
            return merged;
        }

        @Override
        public boolean equals(Object value) {
            if (this == value) {
                return true;
            }
            if (!(value instanceof ListState)) {
                return false;
            }
            ListState other = (ListState) value;
            if (unknownStructure != other.unknownStructure || cells.size() != other.cells.size()
                    || lengthMin != other.lengthMin || lengthMax != other.lengthMax
                    || !java.util.Objects.equals(uncertaintyReason, other.uncertaintyReason)
                    || (unknownEvidence == null) != (other.unknownEvidence == null)) {
                return false;
            }
            for (int i = 0; i < cells.size(); i++) {
                int left = cells.get(i) != null ? cells.get(i).kind : ListCell.UNKNOWN;
                int right = other.cells.get(i) != null ? other.cells.get(i).kind : ListCell.UNKNOWN;
                if (left != right) {
                    return false;
                }
            }
            return true;
        }

        @Override
        public int hashCode() {
            int result = unknownStructure ? 1 : 0;
            result = 31 * result + lengthMin;
            result = 31 * result + lengthMax;
            result = 31 * result + (uncertaintyReason != null ? uncertaintyReason.hashCode() : 0);
            result = 31 * result + (unknownEvidence != null ? 1 : 0);
            for (ListCell cell : cells) {
                result = 31 * result + (cell != null ? cell.kind : ListCell.UNKNOWN);
            }
            return result;
        }
    }

    private static final class MapRead {
        private final TaintEvidence evidence;
        private final String incompleteReason;

        private MapRead(TaintEvidence evidence, String incompleteReason) {
            this.evidence = evidence;
            this.incompleteReason = incompleteReason;
        }

        private static MapRead unknown(String reason) {
            return new MapRead(null, reason);
        }
    }

    private static final class OptionalRead {
        private final TaintEvidence evidence;
        private final String incompleteReason;

        private OptionalRead(TaintEvidence evidence, String incompleteReason) {
            this.evidence = evidence;
            this.incompleteReason = incompleteReason;
        }

        private static OptionalRead unknown(String reason) {
            return new OptionalRead(null, reason);
        }
    }

    private static final class OptionalState {
        private static final int PRESENT = 1;
        private static final int EMPTY = 2;
        private static final int UNKNOWN = 3;

        private int presence = UNKNOWN;
        private ListCell cell = ListCell.unknown();
        private boolean unknownStructure;
        private String uncertaintyReason;
        private TaintEvidence unknownEvidence;

        private OptionalState copy() {
            OptionalState copy = new OptionalState();
            copy.presence = presence;
            copy.cell = cell != null ? cell.copy() : ListCell.unknown();
            copy.unknownStructure = unknownStructure;
            copy.uncertaintyReason = uncertaintyReason;
            copy.unknownEvidence = unknownEvidence;
            return copy;
        }

        private void markUnknown(String reason, TaintEvidence evidence) {
            presence = UNKNOWN;
            unknownStructure = true;
            if (!StringUtils.hasText(uncertaintyReason) && StringUtils.hasText(reason)) {
                uncertaintyReason = reason;
            }
            if (evidence != null) {
                unknownEvidence = evidence.withIncomplete(
                        StringUtils.hasText(reason) ? reason : "OPTIONAL_STATE_INCOMPLETE");
            }
        }

        private OptionalRead read(String operation,
                                  List<String> args,
                                  MethodFrame method,
                                  JavaDeepAnalyzer analyzer,
                                  int lineNo,
                                  String line) {
            TaintEvidence evidence = null;
            String reason = unknownStructure ? uncertaintyReason : null;
            if (presence == PRESENT || presence == UNKNOWN) {
                if (cell != null && cell.kind == ListCell.TAINTED) {
                    evidence = cell.evidence;
                } else if (unknownEvidence != null) {
                    evidence = unknownEvidence;
                }
            }
            if ("orElse".equals(operation) && (presence == EMPTY || presence == UNKNOWN)) {
                String fallback = args != null && !args.isEmpty() ? args.get(0) : null;
                TaintEvidence fallbackEvidence = analyzer.firstTaintedEvidence(
                        null, method, fallback, lineNo);
                if (evidence == null) {
                    evidence = fallbackEvidence;
                }
                if (presence == UNKNOWN && StringUtils.hasText(reason)) {
                    reason = "OPTIONAL_STATE_INCOMPLETE";
                }
            }
            if (presence == EMPTY && "get".equals(operation)) {
                return OptionalRead.unknown(null);
            }
            if (evidence == null) {
                return new OptionalRead(null, reason);
            }
            return new OptionalRead(evidence, reason);
        }

        private OptionalState merge(OptionalState other) {
            if (other == null) {
                OptionalState merged = copy();
                merged.markUnknown("OPTIONAL_STATE_INCOMPLETE", null);
                return merged;
            }
            OptionalState merged = new OptionalState();
            merged.presence = presence == other.presence ? presence : UNKNOWN;
            merged.cell = cell != null ? cell.merge(other.cell) : ListCell.unknown();
            merged.unknownStructure = unknownStructure || other.unknownStructure
                    || presence != other.presence;
            merged.uncertaintyReason = StringUtils.hasText(uncertaintyReason)
                    ? uncertaintyReason : other.uncertaintyReason;
            if (!StringUtils.hasText(merged.uncertaintyReason) && presence != other.presence) {
                merged.uncertaintyReason = "OPTIONAL_STATE_INCOMPLETE";
            }
            merged.unknownEvidence = unknownEvidence != null ? unknownEvidence : other.unknownEvidence;
            return merged;
        }

        @Override
        public boolean equals(Object value) {
            if (!(value instanceof OptionalState)) {
                return false;
            }
            OptionalState other = (OptionalState) value;
            return presence == other.presence
                    && unknownStructure == other.unknownStructure
                    && java.util.Objects.equals(uncertaintyReason, other.uncertaintyReason)
                    && (unknownEvidence == null) == (other.unknownEvidence == null)
                    && (cell == null ? other.cell == null
                    : other.cell != null && cell.kind == other.cell.kind);
        }

        @Override
        public int hashCode() {
            int result = presence;
            result = 31 * result + (unknownStructure ? 1 : 0);
            result = 31 * result + (uncertaintyReason != null ? uncertaintyReason.hashCode() : 0);
            result = 31 * result + (unknownEvidence != null ? 1 : 0);
            result = 31 * result + (cell != null ? cell.kind : ListCell.UNKNOWN);
            return result;
        }
    }

    private static final class MapState {
        private final Map<String, ListCell> entries = new LinkedHashMap<String, ListCell>();
        private boolean unknownStructure;
        private String uncertaintyReason;
        private TaintEvidence unknownEvidence;

        private MapState copy() {
            MapState copy = new MapState();
            copy.unknownStructure = unknownStructure;
            copy.uncertaintyReason = uncertaintyReason;
            copy.unknownEvidence = unknownEvidence;
            for (Map.Entry<String, ListCell> entry : entries.entrySet()) {
                copy.entries.put(entry.getKey(), entry.getValue() != null
                        ? entry.getValue().copy() : ListCell.unknown());
            }
            return copy;
        }

        private void put(String key, ListCell value) {
            if (!StringUtils.hasText(key)) {
                markUnknownKey(value != null ? value.evidence : null);
                return;
            }
            entries.put(key, value != null ? value : ListCell.unknown());
        }

        private void remove(String key) {
            if (!StringUtils.hasText(key)) {
                markUnknownKey(null);
                return;
            }
            entries.remove(key);
        }

        private void clear() {
            entries.clear();
            unknownStructure = false;
            uncertaintyReason = null;
            unknownEvidence = null;
        }

        private void markUnknownKey(TaintEvidence evidence) {
            markUnknownStructure("MAP_KEY_INCOMPLETE");
            if (evidence != null) {
                unknownEvidence = evidence.withIncomplete("MAP_KEY_INCOMPLETE");
            }
        }

        private void markUnknownStructure(String reason) {
            unknownStructure = true;
            if (!StringUtils.hasText(uncertaintyReason) && StringUtils.hasText(reason)) {
                uncertaintyReason = reason;
            }
        }

        private void markEscaped(TaintEvidence evidence) {
            markUnknownStructure("HEAP_ESCAPE_UNKNOWN");
            if (evidence != null) {
                unknownEvidence = evidence.withIncomplete("HEAP_ESCAPE_UNKNOWN");
            }
        }

        private MapRead read(String key) {
            if (!StringUtils.hasText(key)) {
                TaintEvidence evidence = unknownEvidence;
                for (ListCell cell : entries.values()) {
                    if (evidence == null && cell != null && cell.kind == ListCell.TAINTED) {
                        evidence = cell.evidence;
                    }
                }
                return new MapRead(evidence, "MAP_KEY_INCOMPLETE");
            }
            ListCell cell = entries.get(key);
            if (cell != null && cell.kind == ListCell.TAINTED && cell.evidence != null) {
                return new MapRead(cell.evidence, unknownStructure ? uncertaintyReason : null);
            }
            if (unknownEvidence != null) {
                return new MapRead(unknownEvidence, uncertaintyReason);
            }
            return new MapRead(null, unknownStructure ? uncertaintyReason : null);
        }

        private MapState merge(MapState other) {
            if (other == null) {
                MapState merged = copy();
                merged.markUnknownStructure("HEAP_POINTS_TO_INCOMPLETE");
                return merged;
            }
            MapState merged = copy();
            merged.unknownStructure = unknownStructure || other.unknownStructure;
            if (!StringUtils.hasText(merged.uncertaintyReason)) {
                merged.uncertaintyReason = other.uncertaintyReason;
            }
            if (merged.unknownEvidence == null) {
                merged.unknownEvidence = other.unknownEvidence;
            }
            for (Map.Entry<String, ListCell> entry : other.entries.entrySet()) {
                ListCell current = merged.entries.get(entry.getKey());
                if (current == null) {
                    merged.entries.put(entry.getKey(), entry.getValue() != null
                            ? entry.getValue().copy() : ListCell.unknown());
                } else {
                    merged.entries.put(entry.getKey(), current.merge(entry.getValue()));
                }
            }
            return merged;
        }

        @Override
        public boolean equals(Object value) {
            if (!(value instanceof MapState)) {
                return false;
            }
            MapState other = (MapState) value;
            return unknownStructure == other.unknownStructure
                    && java.util.Objects.equals(uncertaintyReason, other.uncertaintyReason)
                    && (unknownEvidence == null) == (other.unknownEvidence == null)
                    && entriesEqual(other.entries);
        }

        private boolean entriesEqual(Map<String, ListCell> other) {
            if (!entries.keySet().equals(other.keySet())) {
                return false;
            }
            for (String key : entries.keySet()) {
                ListCell left = entries.get(key);
                ListCell right = other.get(key);
                if (left == null ? right != null : left.kind != right.kind) {
                    return false;
                }
            }
            return true;
        }

        @Override
        public int hashCode() {
            int result = unknownStructure ? 1 : 0;
            result = 31 * result + (uncertaintyReason != null ? uncertaintyReason.hashCode() : 0);
            result = 31 * result + (unknownEvidence != null ? 1 : 0);
            for (Map.Entry<String, ListCell> entry : entries.entrySet()) {
                result = 31 * result + entry.getKey().hashCode();
                result = 31 * result + (entry.getValue() != null ? entry.getValue().kind : ListCell.UNKNOWN);
            }
            return result;
        }
    }

    private static final class IteratorState {
        private final Set<String> targets = new java.util.LinkedHashSet<String>();
        private int position;
        private boolean incomplete;

        private IteratorState(Set<String> targets) {
            if (targets != null) {
                this.targets.addAll(targets);
            }
        }

        private IteratorState copy() {
            IteratorState copy = new IteratorState(targets);
            copy.position = position;
            copy.incomplete = incomplete;
            return copy;
        }

        private IteratorState merge(IteratorState other) {
            if (other == null) {
                IteratorState merged = copy();
                merged.incomplete = true;
                return merged;
            }
            IteratorState merged = new IteratorState(targets);
            merged.targets.addAll(other.targets);
            merged.position = position == other.position ? position : Math.min(position, other.position);
            merged.incomplete = incomplete || other.incomplete || position != other.position;
            return merged;
        }

        @Override
        public boolean equals(Object value) {
            if (!(value instanceof IteratorState)) {
                return false;
            }
            IteratorState other = (IteratorState) value;
            return position == other.position && incomplete == other.incomplete
                    && targets.equals(other.targets);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(targets, position, incomplete);
        }
    }

    private static final class FlowState {
        private final Map<String, TaintEvidence> taints = new LinkedHashMap<String, TaintEvidence>();
        private final Map<String, TaintEvidence> collectionTaints = new LinkedHashMap<String, TaintEvidence>();
        private final Map<String, Set<String>> listPointsTo = new LinkedHashMap<String, Set<String>>();
        private final Map<String, ListState> listHeap = new LinkedHashMap<String, ListState>();
        private final Map<String, Integer> listViewOffsets = new LinkedHashMap<String, Integer>();
        private final Map<String, Integer> listViewLengths = new LinkedHashMap<String, Integer>();
        private final Map<String, IteratorState> iteratorStates =
                new LinkedHashMap<String, IteratorState>();
        private final Map<String, Set<String>> arrayPointsTo = new LinkedHashMap<String, Set<String>>();
        private final Map<String, ListState> arrayHeap = new LinkedHashMap<String, ListState>();
        private final Map<String, Map<String, ListState>> arrayNestedHeap =
                new LinkedHashMap<String, Map<String, ListState>>();
        private final Map<String, Set<String>> mapPointsTo = new LinkedHashMap<String, Set<String>>();
        private final Map<String, MapState> mapHeap = new LinkedHashMap<String, MapState>();
        private final Map<String, Set<String>> optionalPointsTo = new LinkedHashMap<String, Set<String>>();
        private final Map<String, OptionalState> optionalHeap = new LinkedHashMap<String, OptionalState>();
        private final Map<String, Set<String>> objectPointsTo = new LinkedHashMap<String, Set<String>>();
        private final Map<String, Set<String>> definitions = new LinkedHashMap<String, Set<String>>();

        private static FlowState entry(MethodFrame method) {
            FlowState state = new FlowState();
            if (method == null) {
                return state;
            }
            state.taints.putAll(method.entryTaints);
            for (int i = 0; i < method.parameterNames.size(); i++) {
                String parameter = method.parameterNames.get(i);
                if (StringUtils.hasText(parameter)) {
                    state.define(parameter, parameter + "@entry");
                }
                String type = i < method.parameterTypes.size() ? method.parameterTypes.get(i) : null;
                String descriptorType = i < method.parameterDescriptorTypes.size()
                        ? method.parameterDescriptorTypes.get(i) : type;
                if (StringUtils.hasText(parameter) && isListType(type)) {
                    String allocation = method.ownerName + "#" + method.methodName + "@param:" + i;
                    Set<String> targets = new java.util.LinkedHashSet<String>();
                    targets.add(allocation);
                    state.listPointsTo.put(parameter, targets);
                    ListState listState = new ListState();
                    listState.markUnknownStructure("HEAP_POINTS_TO_INCOMPLETE");
                    TaintEvidence entryEvidence = method.entryTaints.get(parameter);
                    if (entryEvidence != null) {
                        listState.unknownEvidence = entryEvidence.withIncomplete("HEAP_POINTS_TO_INCOMPLETE");
                    }
                    state.listHeap.put(allocation, listState);
                } else if (StringUtils.hasText(parameter) && isArrayType(descriptorType)) {
                    String allocation = method.ownerName + "#" + method.methodName + "@array:param:" + i;
                    Set<String> targets = new java.util.LinkedHashSet<String>();
                    targets.add(allocation);
                    state.arrayPointsTo.put(parameter, targets);
                    ListState arrayState = new ListState();
                    arrayState.markUnknownStructure("HEAP_POINTS_TO_INCOMPLETE");
                    TaintEvidence entryEvidence = method.entryTaints.get(parameter);
                    if (entryEvidence != null) {
                        arrayState.unknownEvidence = entryEvidence.withIncomplete("HEAP_POINTS_TO_INCOMPLETE");
                    }
                    state.arrayHeap.put(allocation, arrayState);
                } else if (StringUtils.hasText(parameter) && isMapType(type)) {
                    String allocation = method.ownerName + "#" + method.methodName + "@map:param:" + i;
                    Set<String> targets = new java.util.LinkedHashSet<String>();
                    targets.add(allocation);
                    state.mapPointsTo.put(parameter, targets);
                    MapState mapState = new MapState();
                    mapState.markUnknownStructure("HEAP_POINTS_TO_INCOMPLETE");
                    TaintEvidence entryEvidence = method.entryTaints.get(parameter);
                    if (entryEvidence != null) {
                        mapState.unknownEvidence = entryEvidence.withIncomplete("HEAP_POINTS_TO_INCOMPLETE");
                    }
                    state.mapHeap.put(allocation, mapState);
                } else if (StringUtils.hasText(parameter) && isOptionalType(type)) {
                    String allocation = method.ownerName + "#" + method.methodName + "@optional:param:" + i;
                    Set<String> targets = new java.util.LinkedHashSet<String>();
                    targets.add(allocation);
                    state.optionalPointsTo.put(parameter, targets);
                    OptionalState optionalState = new OptionalState();
                    optionalState.markUnknown("OPTIONAL_STATE_INCOMPLETE", method.entryTaints.get(parameter));
                    state.optionalHeap.put(allocation, optionalState);
                } else if (StringUtils.hasText(parameter) && isObjectStateType(type)) {
                    Set<String> targets = method.objectParameterPointsTo.get(parameter);
                    if (targets != null && !targets.isEmpty()) {
                        state.objectPointsTo.put(parameter,
                                new java.util.LinkedHashSet<String>(targets));
                    }
                }
            }
            return state;
        }

        private static FlowState fromMethod(MethodFrame method, Map<String, Set<String>> incomingDefinitions) {
            FlowState state = new FlowState();
            if (method != null) {
                state.taints.putAll(method.tainted);
                state.collectionTaints.putAll(method.collectionKeyTaints);
                for (Map.Entry<String, Set<String>> entry : method.listPointsTo.entrySet()) {
                    state.listPointsTo.put(entry.getKey(),
                            new java.util.LinkedHashSet<String>(entry.getValue()));
                }
                for (Map.Entry<String, ListState> entry : method.listHeap.entrySet()) {
                    state.listHeap.put(entry.getKey(), entry.getValue().copy());
                }
                state.listViewOffsets.putAll(method.listViewOffsets);
                state.listViewLengths.putAll(method.listViewLengths);
                for (Map.Entry<String, IteratorState> entry : method.iteratorStates.entrySet()) {
                    state.iteratorStates.put(entry.getKey(), entry.getValue().copy());
                }
                for (Map.Entry<String, Set<String>> entry : method.arrayPointsTo.entrySet()) {
                    state.arrayPointsTo.put(entry.getKey(),
                            new java.util.LinkedHashSet<String>(entry.getValue()));
                }
                for (Map.Entry<String, ListState> entry : method.arrayHeap.entrySet()) {
                    state.arrayHeap.put(entry.getKey(), entry.getValue().copy());
                }
                for (Map.Entry<String, Map<String, ListState>> entry : method.arrayNestedHeap.entrySet()) {
                    Map<String, ListState> rows = new LinkedHashMap<String, ListState>();
                    for (Map.Entry<String, ListState> row : entry.getValue().entrySet()) {
                        rows.put(row.getKey(), row.getValue().copy());
                    }
                    state.arrayNestedHeap.put(entry.getKey(), rows);
                }
                for (Map.Entry<String, Set<String>> entry : method.mapPointsTo.entrySet()) {
                    state.mapPointsTo.put(entry.getKey(),
                            new java.util.LinkedHashSet<String>(entry.getValue()));
                }
                for (Map.Entry<String, MapState> entry : method.mapHeap.entrySet()) {
                    state.mapHeap.put(entry.getKey(), entry.getValue().copy());
                }
                for (Map.Entry<String, Set<String>> entry : method.optionalPointsTo.entrySet()) {
                    state.optionalPointsTo.put(entry.getKey(),
                            new java.util.LinkedHashSet<String>(entry.getValue()));
                }
                for (Map.Entry<String, OptionalState> entry : method.optionalHeap.entrySet()) {
                    state.optionalHeap.put(entry.getKey(), entry.getValue().copy());
                }
                for (Map.Entry<String, Set<String>> entry : method.objectPointsTo.entrySet()) {
                    state.objectPointsTo.put(entry.getKey(),
                            new java.util.LinkedHashSet<String>(entry.getValue()));
                }
            }
            if (incomingDefinitions != null) {
                for (Map.Entry<String, Set<String>> entry : incomingDefinitions.entrySet()) {
                    state.definitions.put(entry.getKey(), new java.util.LinkedHashSet<String>(entry.getValue()));
                }
            }
            return state;
        }

        private FlowState copy() {
            FlowState copy = new FlowState();
            copy.taints.putAll(taints);
            copy.collectionTaints.putAll(collectionTaints);
            for (Map.Entry<String, Set<String>> entry : listPointsTo.entrySet()) {
                copy.listPointsTo.put(entry.getKey(),
                        new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            for (Map.Entry<String, ListState> entry : listHeap.entrySet()) {
                copy.listHeap.put(entry.getKey(), entry.getValue().copy());
            }
            copy.listViewOffsets.putAll(listViewOffsets);
            copy.listViewLengths.putAll(listViewLengths);
            for (Map.Entry<String, IteratorState> entry : iteratorStates.entrySet()) {
                copy.iteratorStates.put(entry.getKey(), entry.getValue().copy());
            }
            for (Map.Entry<String, Set<String>> entry : arrayPointsTo.entrySet()) {
                copy.arrayPointsTo.put(entry.getKey(),
                        new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            for (Map.Entry<String, ListState> entry : arrayHeap.entrySet()) {
                copy.arrayHeap.put(entry.getKey(), entry.getValue().copy());
            }
            for (Map.Entry<String, Map<String, ListState>> entry : arrayNestedHeap.entrySet()) {
                Map<String, ListState> rows = new LinkedHashMap<String, ListState>();
                for (Map.Entry<String, ListState> row : entry.getValue().entrySet()) {
                    rows.put(row.getKey(), row.getValue().copy());
                }
                copy.arrayNestedHeap.put(entry.getKey(), rows);
            }
            for (Map.Entry<String, Set<String>> entry : mapPointsTo.entrySet()) {
                copy.mapPointsTo.put(entry.getKey(),
                        new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            for (Map.Entry<String, MapState> entry : mapHeap.entrySet()) {
                copy.mapHeap.put(entry.getKey(), entry.getValue().copy());
            }
            for (Map.Entry<String, Set<String>> entry : optionalPointsTo.entrySet()) {
                copy.optionalPointsTo.put(entry.getKey(),
                        new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            for (Map.Entry<String, OptionalState> entry : optionalHeap.entrySet()) {
                copy.optionalHeap.put(entry.getKey(), entry.getValue().copy());
            }
            for (Map.Entry<String, Set<String>> entry : objectPointsTo.entrySet()) {
                copy.objectPointsTo.put(entry.getKey(),
                        new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            for (Map.Entry<String, Set<String>> entry : definitions.entrySet()) {
                copy.definitions.put(entry.getKey(), new java.util.LinkedHashSet<String>(entry.getValue()));
            }
            return copy;
        }

        private FlowState merge(FlowState other) {
            FlowState merged = copy();
            if (other == null) {
                return merged;
            }
            for (Map.Entry<String, TaintEvidence> entry : other.taints.entrySet()) {
                if (!merged.taints.containsKey(entry.getKey())) {
                    merged.taints.put(entry.getKey(), entry.getValue());
                }
            }
            for (Map.Entry<String, TaintEvidence> entry : other.collectionTaints.entrySet()) {
                if (!merged.collectionTaints.containsKey(entry.getKey())) {
                    merged.collectionTaints.put(entry.getKey(), entry.getValue());
                }
            }
            for (Map.Entry<String, Set<String>> entry : other.listPointsTo.entrySet()) {
                Set<String> targets = merged.listPointsTo.get(entry.getKey());
                if (targets == null) {
                    targets = new java.util.LinkedHashSet<String>();
                    merged.listPointsTo.put(entry.getKey(), targets);
                }
                targets.addAll(entry.getValue());
            }
            for (Map.Entry<String, ListState> entry : other.listHeap.entrySet()) {
                ListState current = merged.listHeap.get(entry.getKey());
                if (current == null) {
                    merged.listHeap.put(entry.getKey(), entry.getValue().copy());
                } else {
                    merged.listHeap.put(entry.getKey(), current.merge(entry.getValue()));
                }
            }
            mergeViewMetadata(merged.listViewOffsets, other.listViewOffsets);
            mergeViewMetadata(merged.listViewLengths, other.listViewLengths);
            for (Map.Entry<String, IteratorState> entry : other.iteratorStates.entrySet()) {
                IteratorState current = merged.iteratorStates.get(entry.getKey());
                merged.iteratorStates.put(entry.getKey(), current == null
                        ? entry.getValue().copy() : current.merge(entry.getValue()));
            }
            for (Map.Entry<String, Set<String>> entry : other.arrayPointsTo.entrySet()) {
                Set<String> targets = merged.arrayPointsTo.get(entry.getKey());
                if (targets == null) {
                    targets = new java.util.LinkedHashSet<String>();
                    merged.arrayPointsTo.put(entry.getKey(), targets);
                }
                targets.addAll(entry.getValue());
            }
            for (Map.Entry<String, ListState> entry : other.arrayHeap.entrySet()) {
                ListState current = merged.arrayHeap.get(entry.getKey());
                if (current == null) {
                    merged.arrayHeap.put(entry.getKey(), entry.getValue().copy());
                } else {
                    merged.arrayHeap.put(entry.getKey(), current.merge(entry.getValue()));
                }
            }
            for (Map.Entry<String, Map<String, ListState>> entry : other.arrayNestedHeap.entrySet()) {
                Map<String, ListState> rows = merged.arrayNestedHeap.get(entry.getKey());
                if (rows == null) {
                    rows = new LinkedHashMap<String, ListState>();
                    merged.arrayNestedHeap.put(entry.getKey(), rows);
                }
                for (Map.Entry<String, ListState> row : entry.getValue().entrySet()) {
                    ListState current = rows.get(row.getKey());
                    rows.put(row.getKey(), current == null
                            ? row.getValue().copy() : current.merge(row.getValue()));
                }
            }
            for (Map.Entry<String, Set<String>> entry : other.mapPointsTo.entrySet()) {
                Set<String> targets = merged.mapPointsTo.get(entry.getKey());
                if (targets == null) {
                    targets = new java.util.LinkedHashSet<String>();
                    merged.mapPointsTo.put(entry.getKey(), targets);
                }
                targets.addAll(entry.getValue());
            }
            for (Map.Entry<String, MapState> entry : other.mapHeap.entrySet()) {
                MapState current = merged.mapHeap.get(entry.getKey());
                merged.mapHeap.put(entry.getKey(), current == null
                        ? entry.getValue().copy() : current.merge(entry.getValue()));
            }
            for (Map.Entry<String, Set<String>> entry : other.optionalPointsTo.entrySet()) {
                Set<String> targets = merged.optionalPointsTo.get(entry.getKey());
                if (targets == null) {
                    targets = new java.util.LinkedHashSet<String>();
                    merged.optionalPointsTo.put(entry.getKey(), targets);
                }
                targets.addAll(entry.getValue());
            }
            for (Map.Entry<String, OptionalState> entry : other.optionalHeap.entrySet()) {
                OptionalState current = merged.optionalHeap.get(entry.getKey());
                merged.optionalHeap.put(entry.getKey(), current == null
                        ? entry.getValue().copy() : current.merge(entry.getValue()));
            }
            for (Map.Entry<String, Set<String>> entry : other.objectPointsTo.entrySet()) {
                Set<String> targets = merged.objectPointsTo.get(entry.getKey());
                if (targets == null) {
                    targets = new java.util.LinkedHashSet<String>();
                    merged.objectPointsTo.put(entry.getKey(), targets);
                }
                targets.addAll(entry.getValue());
            }
            for (Map.Entry<String, Set<String>> entry : other.definitions.entrySet()) {
                Set<String> current = merged.definitions.get(entry.getKey());
                if (current == null) {
                    current = new java.util.LinkedHashSet<String>();
                    merged.definitions.put(entry.getKey(), current);
                }
                current.addAll(entry.getValue());
            }
            return merged;
        }

        private void define(String variable, String definition) {
            if (!StringUtils.hasText(variable) || !StringUtils.hasText(definition)) {
                return;
            }
            Set<String> values = new java.util.LinkedHashSet<String>();
            values.add(definition);
            definitions.put(variable, values);
        }

        private boolean sameShape(FlowState other) {
            if (other == null) {
                return false;
            }
            return taints.keySet().equals(other.taints.keySet())
                    && collectionTaints.keySet().equals(other.collectionTaints.keySet())
                    && listPointsTo.equals(other.listPointsTo)
                    && listHeap.equals(other.listHeap)
                    && listViewOffsets.equals(other.listViewOffsets)
                    && listViewLengths.equals(other.listViewLengths)
                    && iteratorStates.equals(other.iteratorStates)
                    && arrayPointsTo.equals(other.arrayPointsTo)
                    && arrayHeap.equals(other.arrayHeap)
                    && arrayNestedHeap.equals(other.arrayNestedHeap)
                    && mapPointsTo.equals(other.mapPointsTo)
                    && mapHeap.equals(other.mapHeap)
                    && optionalPointsTo.equals(other.optionalPointsTo)
                    && optionalHeap.equals(other.optionalHeap)
                    && objectPointsTo.equals(other.objectPointsTo)
                    && definitions.equals(other.definitions);
        }

        private void mergeViewMetadata(Map<String, Integer> target, Map<String, Integer> incoming) {
            for (Map.Entry<String, Integer> entry : incoming.entrySet()) {
                Integer current = target.get(entry.getKey());
                if (current == null) {
                    target.put(entry.getKey(), entry.getValue());
                } else if (!current.equals(entry.getValue())) {
                    target.put(entry.getKey(), Integer.valueOf(-1));
                }
            }
        }
    }

    private static final class MethodFlowAnalysis {
        private final MethodControlFlow flow;
        private final Map<String, Set<Integer>> definitionLines = new LinkedHashMap<String, Set<Integer>>();
        private final Map<String, Set<Integer>> sanitizerDefinitionLines = new LinkedHashMap<String, Set<Integer>>();
        private final Set<String> observedTaintedVariables = new java.util.LinkedHashSet<String>();
        private final Set<String> phiMerges = new java.util.LinkedHashSet<String>();
        private Map<Integer, FlowState> inStates = Collections.emptyMap();
        private int transferCount;

        private MethodFlowAnalysis(MethodControlFlow flow) {
            this.flow = flow;
        }

        private void recordDefinition(String variable, int line) {
            if (!StringUtils.hasText(variable)) {
                return;
            }
            Set<Integer> lines = definitionLines.get(variable);
            if (lines == null) {
                lines = new java.util.LinkedHashSet<Integer>();
                definitionLines.put(variable, lines);
            }
            lines.add(line);
        }

        private void recordSanitizerDefinition(String variable, int line) {
            if (!StringUtils.hasText(variable)) {
                return;
            }
            Set<Integer> lines = sanitizerDefinitionLines.get(variable);
            if (lines == null) {
                lines = new java.util.LinkedHashSet<Integer>();
                sanitizerDefinitionLines.put(variable, lines);
            }
            lines.add(line);
        }

        private void observe(FlowState state, int line) {
            if (state != null) {
                observedTaintedVariables.addAll(state.taints.keySet());
            }
        }

        private void recordPhiMerge(int node, FlowState existing, FlowState incoming, FlowState merged) {
            if (existing == null || incoming == null || merged == null) {
                return;
            }
            for (Map.Entry<String, Set<String>> entry : merged.definitions.entrySet()) {
                Set<String> previous = existing.definitions.get(entry.getKey());
                Set<String> next = incoming.definitions.get(entry.getKey());
                if (entry.getValue().size() > 1 && previous != null && next != null && !previous.equals(next)) {
                    phiMerges.add(node + ":" + entry.getKey());
                }
            }
        }

        private void finish(Map<Integer, FlowState> states, int transfers) {
            inStates = new LinkedHashMap<Integer, FlowState>(states);
            transferCount = transfers;
        }

        private boolean hasObservedTaint(String variable) {
            return observedTaintedVariables.contains(variable);
        }

        private boolean sanitizerDominates(String variable, int sinkLine) {
            Set<Integer> lines = sanitizerDefinitionLines.get(variable);
            if (lines == null) {
                return false;
            }
            for (Integer line : lines) {
                if (flow != null && flow.dominates(line, sinkLine)) {
                    return true;
                }
            }
            return false;
        }

        private List<String> versionsAt(String variable, int line) {
            FlowState state = inStates.get(line);
            if (state == null) {
                return Collections.emptyList();
            }
            Set<String> versions = state.definitions.get(variable);
            return versions != null ? new ArrayList<String>(versions) : Collections.<String>emptyList();
        }

        private boolean isComplete() {
            return flow != null && flow.isComplete();
        }

        private List<String> degradationReasons() {
            return flow != null ? new ArrayList<String>(flow.degradationReasons) : Collections.singletonList("MISSING_CFG");
        }

        private int blockCount() {
            return flow != null ? flow.nodes.size() : 0;
        }

        private int edgeCount() {
            return flow != null ? flow.edgeCount() : 0;
        }

        private int exceptionalEdgeCount() {
            return flow != null ? flow.exceptionalEdges.size() : 0;
        }

        private int versionCount() {
            int count = 0;
            for (Set<Integer> lines : definitionLines.values()) {
                count += lines != null ? lines.size() : 0;
            }
            return count;
        }
    }

    private static final class MethodSummary {
        private final MethodFrame method;
        private final int parameterIndex;
        private final int sinkLine;
        private final String sinkSnippet;
        private final SinkAssessment assessment;
        private final RuleSpec rule;

        private MethodSummary(MethodFrame method,
                              int parameterIndex,
                              int sinkLine,
                              String sinkSnippet,
                              SinkAssessment assessment,
                              RuleSpec rule) {
            this.method = method;
            this.parameterIndex = parameterIndex;
            this.sinkLine = sinkLine;
            this.sinkSnippet = sinkSnippet;
            this.assessment = assessment;
            this.rule = rule;
        }
    }

    private static final class VariableDeclaration {
        private final String type;
        private final String name;

        private VariableDeclaration(String type, String name) {
            this.type = type;
            this.name = name;
        }
    }

    private static final class SourceDescriptor {
        private final String sourceKind;
        private final String provenance;
        private final String trustBoundary;

        private SourceDescriptor(String sourceKind, String provenance, String trustBoundary) {
            this.sourceKind = sourceKind;
            this.provenance = provenance;
            this.trustBoundary = trustBoundary;
        }

        private static SourceDescriptor external(String sourceKind,
                                                 String provenance,
                                                 String trustBoundary) {
            return new SourceDescriptor(sourceKind, provenance, trustBoundary);
        }

        private static SourceDescriptor syntheticParameter() {
            return new SourceDescriptor(
                    "METHOD_PARAMETER", "METHOD_SUMMARY_SEED", "ANALYSIS_SYNTHETIC");
        }
    }

    private static final class TaintEvidence {
        private final String variable;
        private final String sourceVariable;
        private final String sourceFile;
        private final int sourceLine;
        private final String sourceSnippet;
        private final SourceDescriptor sourceDescriptor;
        private final List<Map<String, Object>> propagationSteps;
        private final String incompleteReason;

        private TaintEvidence(String variable,
                              String sourceVariable,
                              String sourceFile,
                              int sourceLine,
                              String sourceSnippet,
                              SourceDescriptor sourceDescriptor,
                              List<Map<String, Object>> propagationSteps) {
            this(variable, sourceVariable, sourceFile, sourceLine, sourceSnippet,
                    sourceDescriptor, propagationSteps, null);
        }

        private TaintEvidence(String variable,
                              String sourceVariable,
                              String sourceFile,
                              int sourceLine,
                              String sourceSnippet,
                              SourceDescriptor sourceDescriptor,
                              List<Map<String, Object>> propagationSteps,
                              String incompleteReason) {
            this.variable = variable;
            this.sourceVariable = sourceVariable;
            this.sourceFile = sourceFile;
            this.sourceLine = sourceLine;
            this.sourceSnippet = sourceSnippet;
            this.sourceDescriptor = sourceDescriptor;
            this.propagationSteps = propagationSteps;
            this.incompleteReason = incompleteReason;
        }

        static TaintEvidence source(String variable, String file, int line, String snippet) {
            return source(variable, file, line, snippet, SourceDescriptor.syntheticParameter());
        }

        static TaintEvidence source(String variable,
                                    String file,
                                    int line,
                                    String snippet,
                                    SourceDescriptor sourceDescriptor) {
            SourceDescriptor effective = sourceDescriptor != null
                    ? sourceDescriptor : SourceDescriptor.syntheticParameter();
            return new TaintEvidence(
                    variable, variable, file, line, snippet, effective,
                    new ArrayList<Map<String, Object>>());
        }

        TaintEvidence propagate(String nextVariable, String file, int line, String snippet) {
            List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>(propagationSteps);
            Map<String, Object> step = new LinkedHashMap<String, Object>();
            step.put("kind", "dataflow_propagation");
            step.put("variable", nextVariable);
            step.put("file", file);
            step.put("line", line);
            step.put("description", snippet);
            steps.add(step);
            return new TaintEvidence(
                    nextVariable, sourceVariable, sourceFile, sourceLine, sourceSnippet,
                    sourceDescriptor, steps, incompleteReason);
        }

        TaintEvidence withIncomplete(String reason) {
            String effectiveReason = StringUtils.hasText(reason) ? reason : "VALUE_FLOW_INCOMPLETE";
            if (StringUtils.hasText(incompleteReason)) {
                return this;
            }
            return new TaintEvidence(variable, sourceVariable, sourceFile, sourceLine, sourceSnippet,
                    sourceDescriptor, new ArrayList<Map<String, Object>>(propagationSteps), effectiveReason);
        }

        TaintEvidence withOperation(String receiver,
                                    String operation,
                                    String index,
                                    String file,
                                    int line,
                                    String snippet) {
            String marker = operation + "@" + file + ":" + line;
            for (Map<String, Object> step : propagationSteps) {
                if ("dataflow_container".equals(step.get("kind"))
                        && marker.equals(step.get("operationMarker"))) {
                    return this;
                }
            }
            List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>(propagationSteps);
            Map<String, Object> step = new LinkedHashMap<String, Object>();
            step.put("kind", "dataflow_container");
            step.put("container", receiver);
            step.put("operation", operation);
            step.put("index", index);
            step.put("operationMarker", marker);
            step.put("file", file);
            step.put("line", line);
            String containerKind = "array_read".equals(operation) ? "array"
                    : operation != null && operation.startsWith("optional_") ? "optional" : "list";
            String operationDescription = "optional".equals(containerKind)
                    ? containerKind + " " + operation + " " + receiver
                    : containerKind + " " + operation + " " + receiver + "[" + index + "]";
            if (StringUtils.hasText(snippet)) {
                operationDescription += " " + snippet.trim();
            }
            step.put("description", operationDescription);
            steps.add(step);
            return new TaintEvidence(variable, sourceVariable, sourceFile, sourceLine, sourceSnippet,
                    sourceDescriptor, steps, incompleteReason);
        }

        TaintEvidence withHeapOperation(List<String> variables,
                                        String operation,
                                        String file,
                                        int line,
                                        String snippet) {
            List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>(propagationSteps);
            Map<String, Object> step = new LinkedHashMap<String, Object>();
            step.put("kind", "dataflow_heap");
            step.put("variables", variables != null
                    ? new ArrayList<String>(variables) : Collections.<String>emptyList());
            step.put("operation", operation);
            step.put("effect", "HAVOC");
            step.put("reason", "HEAP_ESCAPE_UNKNOWN");
            step.put("file", file);
            step.put("line", line);
            step.put("description", "unknown call heap havoc "
                    + (snippet != null ? snippet.trim() : ""));
            steps.add(step);
            return new TaintEvidence(variable, sourceVariable, sourceFile, sourceLine, sourceSnippet,
                    sourceDescriptor, steps, incompleteReason);
        }

        TaintEvidence withObjectFieldOperation(List<String> allocationSites,
                                               String field,
                                               String operation,
                                               String file,
                                               int line) {
            List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>(propagationSteps);
            Map<String, Object> step = new LinkedHashMap<String, Object>();
            step.put("kind", "dataflow_heap");
            step.put("allocationSites", allocationSites != null
                    ? new ArrayList<String>(allocationSites) : Collections.<String>emptyList());
            step.put("field", field);
            step.put("operation", operation);
            step.put("effect", operation);
            step.put("file", file);
            step.put("line", line);
            step.put("description", "receiver-sensitive field " + operation + " " + field);
            steps.add(step);
            return new TaintEvidence(variable, sourceVariable, sourceFile, sourceLine, sourceSnippet,
                    sourceDescriptor, steps, incompleteReason);
        }

        TaintEvidence withCallBinding(CallSiteBinding binding,
                                      MethodFrame caller,
                                      MethodFrame callee,
                                      int line) {
            if (binding == null) {
                return this;
            }
            List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>(propagationSteps);
            Map<String, Object> call = new LinkedHashMap<String, Object>();
            call.put("kind", "dataflow_call");
            call.put("file", caller != null ? caller.file : null);
            call.put("line", line);
            call.put("owner", binding.owner);
            call.put("methodName", binding.methodName);
            call.put("descriptor", binding.descriptor);
            call.put("callerSignature", caller != null ? caller.ownerName + "." + caller.methodName : null);
            String selectedTarget = null;
            if (callee != null) {
                for (int i = 0; i < binding.targets.size() && i < binding.resolvedTargetIds.size(); i++) {
                    if (binding.targets.get(i) == callee) {
                        selectedTarget = binding.resolvedTargetIds.get(i);
                        break;
                    }
                }
            }
            call.put("targetSignature", selectedTarget);
            call.put("resolvedTargets", binding.resolvedTargetIds);
            call.put("targetSetComplete", binding.targetSetComplete);
            call.put("targetResolutionReason", binding.reason);
            steps.add(call);
            return new TaintEvidence(variable, sourceVariable, sourceFile, sourceLine, sourceSnippet,
                    sourceDescriptor, steps, incompleteReason);
        }

        List<Map<String, Object>> toEvidenceSteps() {
            List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>();
            Map<String, Object> source = new LinkedHashMap<String, Object>();
            source.put("kind", "dataflow_source");
            source.put("variable", sourceVariable);
            source.put("file", sourceFile);
            source.put("line", sourceLine);
            source.put("description", sourceSnippet);
            source.put("sourceKind", sourceDescriptor.sourceKind);
            source.put("provenance", sourceDescriptor.provenance);
            source.put("trustBoundary", sourceDescriptor.trustBoundary);
            steps.add(source);
            steps.addAll(propagationSteps);
            return steps;
        }
    }

    private static final class SinkAssessment {
        private boolean proven;
        private boolean controlFlowComplete = true;
        private boolean targetSetComplete = true;
        private String sourceContext;
        private int cfgBlockCount;
        private int cfgEdgeCount;
        private int exceptionalEdgeCount;
        private int ssaVersionCount;
        private int phiMergeCount;
        private String filterStatus = "NOT_EVALUATED";
        private String dominanceStatus = "NOT_EVALUATED";
        private final List<String> taintedVariables = new ArrayList<String>();
        private final List<Map<String, Object>> evidence = new ArrayList<Map<String, Object>>();
        private final List<String> resolvedTargets = new ArrayList<String>();
        private final List<String> targetResolutionReasons = new ArrayList<String>();
        private final Map<String, List<String>> ssaVersions = new LinkedHashMap<String, List<String>>();
        private final List<String> controlFlowDegradationReasons = new ArrayList<String>();
    }

    private static final class SinkCompatibility {
        private final boolean compatible;
        private final boolean ownerValidated;
        private final String status;
        private final String descriptorStatus;

        private SinkCompatibility(boolean compatible,
                                  boolean ownerValidated,
                                  String status,
                                  String descriptorStatus) {
            this.compatible = compatible;
            this.ownerValidated = ownerValidated;
            this.status = status;
            this.descriptorStatus = descriptorStatus;
        }

        static SinkCompatibility validated(String status) {
            return new SinkCompatibility(true, true, status, "NOT_REQUIRED");
        }

        static SinkCompatibility validated(String status, String descriptorStatus) {
            return new SinkCompatibility(true, true, status, descriptorStatus);
        }

        static SinkCompatibility unresolved(String status) {
            return new SinkCompatibility(true, false, status, status);
        }

        static SinkCompatibility incompatible() {
            return incompatible("INCOMPATIBLE");
        }

        static SinkCompatibility incompatible(String descriptorStatus) {
            return new SinkCompatibility(false, false, "INCOMPATIBLE", descriptorStatus);
        }
    }
}
