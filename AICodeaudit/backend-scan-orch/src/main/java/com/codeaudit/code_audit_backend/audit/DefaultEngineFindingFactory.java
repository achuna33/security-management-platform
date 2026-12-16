package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.UnifiedFindingFingerprint;
import com.codeaudit.code_audit_backend.audit.callchain.CallsPathQueryBuilder;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintFindingKeys;
import com.codeaudit.code_audit_backend.entity.SastRule;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Converts a Neo4j method path into the default engine's canonical finding contract. */
public final class DefaultEngineFindingFactory {

    public static final String ENGINE_VERSION = "internal-default/1";

    private DefaultEngineFindingFactory() {
    }

    public static UnifiedFinding create(Long projectId,
                                        Long auditTaskId,
                                        String engine,
                                        String algorithmVersion,
                                        SastRule rule,
                                        String resolvedSinkPattern,
                                        Map<String, Object> row,
                                        Boolean taintHit,
                                        String taintFailureReason,
                                        boolean queryTruncated) {
        List<PathNode> path = readPath(row);
        if (path.isEmpty()) {
            throw new IllegalArgumentException("调用链未包含可解析的方法节点");
        }
        FindingVerdict verdict = resolveVerdict(taintHit, taintFailureReason, queryTruncated);
        return createWithVerdict(projectId, auditTaskId, engine, algorithmVersion, rule, resolvedSinkPattern,
                row, verdict, taintFailureReason, queryTruncated);
    }

    public static UnifiedFinding createWithVerdict(Long projectId,
                                                   Long auditTaskId,
                                                   String engine,
                                                   String algorithmVersion,
                                                   SastRule rule,
                                                   String resolvedSinkPattern,
                                                   Map<String, Object> row,
                                                   FindingVerdict taintVerdict,
                                                   String taintFailureReason,
                                                   boolean queryTruncated) {
        return createWithVerdict(projectId, auditTaskId, engine, algorithmVersion, rule, resolvedSinkPattern,
                row, taintVerdict, taintFailureReason, queryTruncated, null);
    }

    public static UnifiedFinding createWithVerdict(Long projectId,
                                                   Long auditTaskId,
                                                   String engine,
                                                   String algorithmVersion,
                                                   SastRule rule,
                                                   String resolvedSinkPattern,
                                                   Map<String, Object> row,
                                                   FindingVerdict taintVerdict,
                                                   String taintFailureReason,
                                                   boolean queryTruncated,
                                                   Double taintConfidence) {
        return createWithVerdict(projectId, auditTaskId, engine, algorithmVersion, rule, resolvedSinkPattern,
                row, taintVerdict, taintFailureReason, queryTruncated, taintConfidence, null);
    }

    /**
     * @param taintConfidence 污点引擎按链路占比计算的可信度（0..1）；null 时沿用判定枚举的静态映射
     * @param scoreBreakdown  可信度评分分解（base/ratio/confirmed），随证据 JSON 落库；可为 null
     */
    public static UnifiedFinding createWithVerdict(Long projectId,
                                                   Long auditTaskId,
                                                   String engine,
                                                   String algorithmVersion,
                                                   SastRule rule,
                                                   String resolvedSinkPattern,
                                                   Map<String, Object> row,
                                                   FindingVerdict taintVerdict,
                                                   String taintFailureReason,
                                                   boolean queryTruncated,
                                                   Double taintConfidence,
                                                   com.codeaudit.code_audit_backend.audit.cpg.taint
                                                           .TaintConfidencePolicy.ScoreBreakdown scoreBreakdown) {
        List<PathNode> path = readPath(row);
        if (path.isEmpty()) {
            throw new IllegalArgumentException("调用链未包含可解析的方法节点");
        }
        PathNode source = path.get(0);
        ResolvedSink resolved = resolveSink(path, row);
        PathNode sink = resolved.sink;
        boolean hasLocalMethodAnalysis = resolved.hasLocalMethodAnalysis;
        PathNode primaryLocation = resolved.primaryLocation;
        PathNode sanitizerHeuristic = findSanitizer(path, rule != null ? rule.getSanitizerPattern() : null);
        FindingVerdict verdict = taintVerdict != null
                ? taintVerdict
                : (StringUtils.hasText(taintFailureReason) || queryTruncated
                ? FindingVerdict.INCONCLUSIVE : FindingVerdict.CANDIDATE);
        String degradationReason = resolveDegradationReason(verdict, taintFailureReason, queryTruncated);
        List<EvidenceStep> evidence = buildEvidence(
                path, source, sink, sanitizerHeuristic, rule, resolvedSinkPattern, verdict);
        if (hasLocalMethodAnalysis) {
            decorateLocalMethodEvidence(evidence, row);
        }

        UnifiedFinding finding = UnifiedFinding.builder()
                .projectId(projectId)
                .auditTaskId(auditTaskId)
                .engine(defaultText(engine, "INTERNAL_FAST"))
                .engineVersion(ENGINE_VERSION)
                .algorithmVersion(defaultText(algorithmVersion, "neo4j-callgraph+taint-unknown"))
                .ruleCode(ruleCode(rule))
                .ruleVersion(rule != null ? SastRuleExecutionResult.semanticVersion(rule) : null)
                .title(rule != null ? rule.getRuleName() : "默认引擎发现")
                .description(rule != null ? rule.getRuleDescription() : null)
                .recommendation(rule != null ? rule.getRuleName() : null)
                .rulePattern(resolvedSinkPattern)
                .type(rule != null ? rule.getRuleType() : "java_sast")
                .severity(rule != null ? rule.getSeverity() : "MEDIUM")
                .file(primaryLocation.file)
                .line(primaryLocation.line)
                .methodName(primaryLocation.methodName)
                .proofStatus(verdict)
                .confidenceScore(taintConfidence != null ? taintConfidence : confidence(verdict))
                .degradationReason(degradationReason)
                .scoreBreakdown(scoreBreakdown != null ? scoreBreakdown.toMap() : null)
                .evidence(evidence)
                .build();
        finding.setFindingKey(UnifiedFindingFingerprint.compute(finding));
        return finding;
    }

    /**
     * sink 落点与漏洞主位置的解析（{@link #createWithVerdict} 的同一口径）：本地方法分析的 sink 行号、
     * 共享逻辑 sink 的调用点合成、以及二者都不成立时回退链首 SOURCE。
     */
    private static ResolvedSink resolveSink(List<PathNode> path, Map<String, Object> row) {
        PathNode source = path.get(0);
        PathNode sink = path.get(path.size() - 1);
        Integer localSinkLine = integer(row != null ? row.get("localSinkLine") : null);
        boolean hasLocalMethodAnalysis = path.size() == 1 && row != null
                && (row.containsKey("localTaintVerdict") || localSinkLine != null);
        if (hasLocalMethodAnalysis && localSinkLine != null) {
            sink = new PathNode(sink.file, localSinkLine, sink.methodName, sink.logicalId);
        }
        // SINK 调用点合成：sink 是共享逻辑方法节点（如 Logger.error，无源码行号）时，
        // 用「进入 sink 的 CALLS 边」行号 + 调用方（倒数第二跳）文件还原真实调用点，
        // 避免漏洞主位置回退到链首 SOURCE（AVUL-SAST-00015541 案例：error 定位到 SysUserServiceImpl:500）
        boolean callSiteResolved = false;
        if (!isFileBackedSink(sink) && path.size() >= 2) {
            PathNode callerHop = path.get(path.size() - 2);
            Integer callSiteLine = sink.callSiteLine;
            if (callSiteLine != null && callSiteLine.intValue() > 0
                    && StringUtils.hasText(callerHop.file)) {
                sink = new PathNode(callerHop.file, callSiteLine, callerHop.methodName,
                        sink.logicalId, callerHop.className, callSiteLine);
                callSiteResolved = true;
            }
        }
        PathNode primaryLocation = hasLocalMethodAnalysis && localSinkLine != null
                ? sink
                : callSiteResolved || isFileBackedSink(sink)
                ? sink
                : source;
        return new ResolvedSink(sink, primaryLocation, hasLocalMethodAnalysis);
    }

    /**
     * 漏洞主位置节点的类名（同任务 sink 身份键用，TODO-249）；链不可解析时返回 null。
     * 与 {@link #createWithVerdict} 写入 finding 的位置是同一个节点。
     */
    static String locationClassName(Map<String, Object> row) {
        List<PathNode> path = readPath(row);
        if (path.isEmpty()) {
            return null;
        }
        return resolveSink(path, row).primaryLocation.className;
    }

    static List<String> pathLogicalIds(Map<String, Object> row) {
        List<PathNode> nodes = readPath(row);
        List<String> logicalIds = new ArrayList<String>();
        for (PathNode node : nodes) {
            logicalIds.add(node.logicalId);
        }
        return logicalIds;
    }

    static String legacyTaintLookupKey(Map<String, Object> row) {
        List<String> keys = legacyTaintLookupKeys(row);
        return keys.isEmpty() ? null : keys.get(0);
    }

    /**
     * 落库查表的候选键：首键沿用历史口径 file:方法:行号；节点同时带 className 属性且与 file
     * 不同时，追加引擎实际记录用的 类名:方法:行号，避免两类键不一致导致判定/可信度查空。
     */
    static List<String> legacyTaintLookupKeys(Map<String, Object> row) {
        List<PathNode> path = readPath(row);
        if (path.isEmpty()) {
            return Collections.emptyList();
        }
        PathNode root = path.get(0);
        List<String> keys = new ArrayList<String>();
        keys.add(taintLookupKey(root.file, root));
        if (StringUtils.hasText(root.className) && !root.className.equals(root.file)) {
            keys.add(taintLookupKey(root.className, root));
        }
        return keys;
    }

    private static String taintLookupKey(String location, PathNode root) {
        // M3 修复：与引擎记录侧共用 TaintFindingKeys.vulnKey，缺失字段统一渲染为空串
        return TaintFindingKeys.vulnKey(location, root.methodName, root.line);
    }

    private static FindingVerdict resolveVerdict(Boolean taintHit,
                                                 String taintFailureReason,
                                                 boolean queryTruncated) {
        if (StringUtils.hasText(taintFailureReason)) {
            return FindingVerdict.INCONCLUSIVE;
        }
        if (Boolean.TRUE.equals(taintHit)) {
            return FindingVerdict.PROVEN;
        }
        if (Boolean.FALSE.equals(taintHit)) {
            return FindingVerdict.NOT_REACHABLE;
        }
        return queryTruncated ? FindingVerdict.INCONCLUSIVE : FindingVerdict.CANDIDATE;
    }

    private static String resolveDegradationReason(FindingVerdict verdict,
                                                   String taintFailureReason,
                                                   boolean queryTruncated) {
        if (StringUtils.hasText(taintFailureReason)) {
            return taintFailureReason;
        }
        if (verdict == FindingVerdict.INCONCLUSIVE && queryTruncated) {
            return "调用链查询被截断，无法完成证明";
        }
        return null;
    }

    private static List<EvidenceStep> buildEvidence(List<PathNode> path,
                                                    PathNode source,
                                                    PathNode sink,
                                                    PathNode sanitizerHeuristic,
                                                    SastRule rule,
                                                    String sinkPattern,
                                                    FindingVerdict verdict) {
        List<EvidenceStep> evidence = new ArrayList<EvidenceStep>();
        if (path.size() == 1) {
            evidence.add(toStep(0, "SOURCE", "SOURCE", source, verdict, rule, sinkPattern, true));
            int sinkSequence = 1;
            if (verdict == FindingVerdict.SANITIZED
                    && rule != null && StringUtils.hasText(rule.getSanitizerPattern())) {
                evidence.add(toStep(1, "TAINT_BREAK", "PROPAGATION", sink,
                        verdict, rule, sinkPattern, false));
                sinkSequence = 2;
            }
            evidence.add(toStep(sinkSequence, "SINK", "SINK", sink, verdict, rule, sinkPattern, false));
            return evidence;
        }
        for (int i = 0; i < path.size(); i++) {
            PathNode node = path.get(i);
            String role = i == 0 ? "SOURCE" : i == path.size() - 1 ? "SINK" : "PROPAGATION";
            String kind = node == sanitizerHeuristic
                    ? (verdict == FindingVerdict.SANITIZED ? "TAINT_BREAK" : "SANITIZER_HEURISTIC")
                    : role;
            evidence.add(toStep(i, kind, role, node, verdict, rule, sinkPattern, i == 0));
        }
        return evidence;
    }

    private static void decorateLocalMethodEvidence(List<EvidenceStep> evidence,
                                                    Map<String, Object> row) {
        if (evidence == null || evidence.isEmpty() || row == null) {
            return;
        }
        for (EvidenceStep step : evidence) {
            if (step == null || step.getAttributes() == null) {
                continue;
            }
            step.getAttributes().put("localMethodAnalysis", Boolean.TRUE);
            step.getAttributes().put("localTaintVerdict", text(row.get("localTaintVerdict")));
            step.getAttributes().put("localTaintReason", text(row.get("localTaintReason")));
            step.getAttributes().put("localSinkLine", integer(row.get("localSinkLine")));
            if ("SOURCE".equals(step.getRole())) {
                step.getAttributes().put("sourceProvenance", "METHOD_LOCAL_SOURCE");
                step.getAttributes().put("inferredFromEntry", Boolean.FALSE);
            }
            if ("SINK".equals(step.getRole())) {
                step.getAttributes().put("dangerousArgumentPolicy", "RULE_SCOPED_KNOWN_SINK_SLOT");
            }
        }
    }

    private static EvidenceStep toStep(int sequence,
                                       String kind,
                                       String role,
                                       PathNode node,
                                       FindingVerdict verdict,
                                       SastRule rule,
                                       String sinkPattern,
                                       boolean inferredSource) {
        Map<String, Object> attributes = new HashMap<String, Object>();
        if ("SOURCE".equals(role)) {
            attributes.put("sourcePattern", rule != null ? rule.getSourcePattern() : null);
            attributes.put("inferredFromEntry", inferredSource);
            attributes.put("sourceProvenance", "CALL_GRAPH_ENTRY");
        }
        if ("SINK".equals(role)) {
            attributes.put("sinkPattern", sinkPattern);
            if (node.callSiteLine != null && node.callSiteLine.intValue() > 0) {
                attributes.put("callSiteLine", node.callSiteLine);
                attributes.put("callSiteResolved", Boolean.TRUE);
            }
        }
        if ("TAINT_BREAK".equals(kind) || "SANITIZER_HEURISTIC".equals(kind)) {
            attributes.put("sanitizerPattern", rule != null ? rule.getSanitizerPattern() : null);
            attributes.put("legacyHeuristic", Boolean.valueOf("SANITIZER_HEURISTIC".equals(kind)));
        }
        return EvidenceStep.builder()
                .sequence(sequence)
                .kind(kind)
                .role(role)
                .file(node.file)
                .line(node.line)
                .methodName(node.methodName)
                .methodSignature(node.logicalId)
                .logicalId(node.logicalId)
                .taintState("TAINT_BREAK".equals(kind) ? FindingVerdict.SANITIZED.name() : verdict.name())
                .description(description(kind, node))
                .attributes(attributes)
                .build();
    }

    private static String description(String kind, PathNode node) {
        String method = defaultText(node.logicalId, defaultText(node.methodName, "unknown method"));
        if ("SOURCE".equals(kind)) {
            return "入口/Source: " + method;
        }
        if ("SINK".equals(kind)) {
            return "危险 Sink: " + method;
        }
        if ("TAINT_BREAK".equals(kind)) {
            return "污点在 sanitizer 处中断: " + method;
        }
        if ("SANITIZER_HEURISTIC".equals(kind)) {
            return "仅方法名匹配潜在 sanitizer，未证明该调用保护了 Sink 参数: " + method;
        }
        return "污点传播: " + method;
    }

    private static boolean isFileBackedSink(PathNode node) {
        if (node == null || !StringUtils.hasText(node.file) || node.line == null || node.line.intValue() <= 0) {
            return false;
        }
        String file = node.file.replace('\\', '/');
        return file.indexOf('/') >= 0 || file.toLowerCase(java.util.Locale.ROOT).endsWith(".xml");
    }

    private static PathNode findSanitizer(List<PathNode> path, String sanitizerPattern) {
        if (!StringUtils.hasText(sanitizerPattern)) {
            return null;
        }
        final Pattern pattern;
        try {
            pattern = Pattern.compile(sanitizerPattern);
        } catch (PatternSyntaxException e) {
            return null;
        }
        for (PathNode node : path) {
            if (pattern.matcher(defaultText(node.logicalId, "")).find()
                    || pattern.matcher(defaultText(node.file, "") + "." + defaultText(node.methodName, "")).find()) {
                return node;
            }
        }
        return null;
    }

    private static List<PathNode> readPath(Map<String, Object> row) {
        if (row == null) {
            return Collections.emptyList();
        }
        Object relationship = row.get("relationship");
        String relationshipText = relationship != null ? String.valueOf(relationship) : "";
        String[] variables = StringUtils.hasText(relationshipText)
                ? relationshipText.split("->") : new String[] {"x"};
        List<PathNode> path = new ArrayList<PathNode>();
        for (String variable : variables) {
            Object nodeObject = row.get(variable);
            if (!(nodeObject instanceof Map)) {
                continue;
            }
            Object propertiesObject = ((Map<?, ?>) nodeObject).get("properties");
            if (!(propertiesObject instanceof Map)) {
                continue;
            }
            Map<?, ?> properties = (Map<?, ?>) propertiesObject;
            if (CallsPathQueryBuilder.isSyntheticNode(properties)) {
                // 框架模型合成入口节点：与污点引擎同口径从链上剥离，链首与查表键落在真实入口上
                continue;
            }
            String file = text(properties.get("file"));
            String className = text(properties.get("className"));
            if (!StringUtils.hasText(file)) {
                file = className;
            }
            String methodName = text(properties.get("name"));
            String logicalId = text(properties.get("logicalId"));
            if (!StringUtils.hasText(logicalId)) {
                logicalId = text(properties.get("id"));
            }
            // 调用点行号优先：节点自身 line（几乎恒缺）→ startLine（方法声明行），
            // callSiteLine 单独存放（进入该节点的 CALLS 边行号，仅用于 sink 调用点合成）
            Integer line = integer(properties.get("line"));
            if (line == null || line.intValue() <= 0) {
                line = integer(properties.get("startLine"));
            }
            path.add(new PathNode(file, line, methodName, logicalId, className,
                    integer(properties.get("callSiteLine"))));
        }
        return path;
    }

    private static String ruleCode(SastRule rule) {
        if (rule == null) {
            return "DEFAULT-UNKNOWN";
        }
        return rule.getId() != null ? "DEFAULT-" + rule.getId() : defaultText(rule.getRuleName(), "DEFAULT-UNKNOWN");
    }

    /**
     * 无轨迹时的 verdict→可信度兜底：全系统唯一静态刻度（TaintConfidencePolicy），
     * 语义与轨迹口径一致（"漏洞为真的可信度"：否定性判定 0.4、PROVEN 0.95）。
     * 2026-09-05 整改：旧刻度 SANITIZED=0.95/NOT_REACHABLE=0.75 与否定封顶 0.4 自相矛盾，已废。
     */
    private static double confidence(FindingVerdict verdict) {
        return com.codeaudit.code_audit_backend.audit.cpg.taint.TaintConfidencePolicy
                .staticVerdictConfidence(verdict);
    }

    private static Integer integer(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        if (value == null || !StringUtils.hasText(String.valueOf(value))) {
            return null;
        }
        try {
            return Integer.valueOf(String.valueOf(value));
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }

    /** {@link #resolveSink} 的产物：证据用的 sink 节点、漏洞主位置节点、是否本地方法分析。 */
    private static final class ResolvedSink {
        private final PathNode sink;
        private final PathNode primaryLocation;
        private final boolean hasLocalMethodAnalysis;

        ResolvedSink(PathNode sink, PathNode primaryLocation, boolean hasLocalMethodAnalysis) {
            this.sink = sink;
            this.primaryLocation = primaryLocation;
            this.hasLocalMethodAnalysis = hasLocalMethodAnalysis;
        }
    }

    private static final class PathNode {
        private final String file;
        private final Integer line;
        private final String methodName;
        private final String logicalId;
        private final String className;
        /**
         * 该节点作为 callee 被上一跳调用的行号（CALLS 边 line）。
         * 共享逻辑 sink 节点（如 org.slf4j.Logger.error）自身无源码行号，
         * 调用点定位只能来自这条边。null 表示边未携带行号。
         */
        private final Integer callSiteLine;

        private PathNode(String file, Integer line, String methodName, String logicalId) {
            this(file, line, methodName, logicalId, null, null);
        }

        private PathNode(String file, Integer line, String methodName, String logicalId, String className) {
            this(file, line, methodName, logicalId, className, null);
        }

        private PathNode(String file, Integer line, String methodName, String logicalId,
                         String className, Integer callSiteLine) {
            this.file = file;
            this.line = line;
            this.methodName = methodName;
            this.logicalId = logicalId;
            this.className = className;
            this.callSiteLine = callSiteLine;
        }
    }
}
