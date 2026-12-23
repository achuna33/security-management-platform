package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.lang.AuditDialectResolver;
import com.codeaudit.code_audit_backend.audit.ai.lang.AuditLanguageResolver;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.controller.FileUploadController;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.PhpGraphQueryService;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveTypeUtil;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

/**
 * 从漏洞 call_graph 与项目代码包按序提取多帧方法代码，并按 token 预算分级。
 */
@Component
@Slf4j
public class CallChainCodeExtractor {

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    @Value("${ai.audit.max-code-chars:48000}")
    private int maxCodeChars;

    @Value("${ai.audit.full-code-frame-count:6}")
    private int fullCodeFrameCount;

    @Value("${ai.audit.code-priority-mode:sink-centric}")
    private String codePriorityMode;

    @Value("${ai.audit.sink-neighbor-frames:2}")
    private int sinkNeighborFrames;

    @Value("${ai.audit.max-call-graph-paths:50}")
    private int maxCallGraphPaths;

    public ProjectArchiveSession openArchiveSession(String fileUuid) {
        return ProjectArchiveSession.open(uploadFilePath, fileUuid, parser);
    }

    private final CodeParser parser = new DefaultCodeParser();

    /** 可选：PHP 图邻域查询；Neo4j 不可用时保持 null，填充静默跳过。 */
    private PhpGraphQueryService phpGraphQueryService;

    @Autowired(required = false)
    public void setPhpGraphQueryService(PhpGraphQueryService phpGraphQueryService) {
        this.phpGraphQueryService = phpGraphQueryService;
    }

    public CallChainAuditContext buildContext(VulnerabilityDTO vulnerability, String fileUuid) {
        try (ProjectArchiveSession session = openArchiveSession(fileUuid)) {
            return buildContext(vulnerability, session);
        }
    }

    public CallChainAuditContext buildContext(VulnerabilityDTO vulnerability, ProjectArchiveSession session) {
        return buildContext(vulnerability, session,
                AuditEvidenceContext.unavailable(
                        vulnerability != null ? vulnerability.getProofStatus() : null,
                        "FINDING_EVIDENCE_NOT_LOADED"),
                null);
    }

    public CallChainAuditContext buildContext(VulnerabilityDTO vulnerability,
                                              ProjectArchiveSession session,
                                              AuditEvidenceContext evidenceContext) {
        return buildContext(vulnerability, session, evidenceContext, null);
    }

    /**
     * @param projectLanguage 项目配置语言（{@code project.language}），经 {@link AuditLanguageResolver}
     *                        作为帧前缀 / schema 之后的兜底；可空（空则按 LanguageCodes 默认 java）
     */
    public CallChainAuditContext buildContext(VulnerabilityDTO vulnerability,
                                              ProjectArchiveSession session,
                                              AuditEvidenceContext evidenceContext,
                                              String projectLanguage) {
        if (vulnerability == null) {
            return null;
        }
        try {
            // 非 Java 帧的「完整方法」回执依赖 worker 的方法边界事实（worker-boundary/2）：它们随
            // finding 的调用图包络一起落库（workerGraph.nodes[].sourceBoundary）。普通归档会话不带快照边界，
            // 这里把包络里的事实挂到会话上，下方 loadMethodEvidence 才能对 PHP / Python / Go / JS 帧
            // 解析出 METHOD_COMPLETE；拿不到事实（或 sha 对不上）的帧照旧按窗口取码、如实标 WINDOW。
            if (session != null) {
                session.attachMethodBoundaries(methodBoundariesOf(vulnerability.getCallGraph()));
            }
            List<CallChainNode> nodes = vulnerability.getCallGraph() != null
                    && !vulnerability.getCallGraph().trim().isEmpty()
                    ? parseCallChainNodes(vulnerability.getCallGraph())
                    : Collections.<CallChainNode>emptyList();
            List<Map<String, Object>> graphVariants = vulnerability.getCallGraph() != null
                    && !vulnerability.getCallGraph().trim().isEmpty()
                    ? parseCallGraphVariants(vulnerability.getCallGraph())
                    : Collections.<Map<String, Object>>emptyList();
            boolean pathsTruncated = isPathSetTruncated(vulnerability.getCallGraph(), graphVariants.size());
            List<List<CallChainFrame>> pathFrames = new ArrayList<List<CallChainFrame>>();
            List<String> pathKeys = new ArrayList<String>();
            for (Map<String, Object> graphVariant : graphVariants) {
                String graphJson = JSON.toJSONString(graphVariant);
                List<CallChainNode> pathNodes = parseCallChainNodes(graphJson);
                if (pathNodes.isEmpty()) {
                    continue;
                }
                pathFrames.add(resolveChainFrames(pathNodes, session));
                pathKeys.add(buildPathKey(graphVariant, pathNodes));
            }
            if (pathFrames.isEmpty() && nodes != null && !nodes.isEmpty()) {
                pathFrames.add(resolveChainFrames(nodes, session));
                pathKeys.add(buildPathKey(JSON.parseObject(vulnerability.getCallGraph(), Map.class), nodes));
            }
            List<CallChainFrame> controlFrames = mergeDistinctPathFrames(pathFrames);
            List<CallChainFrame> relatedFrames = new ArrayList<CallChainFrame>();
            List<String> unresolvedRelatedMethods = new ArrayList<String>();
            if (evidenceContext != null) {
                resolveEvidenceRelatedFrames(
                        evidenceContext, controlFrames, relatedFrames, unresolvedRelatedMethods, session);
            }
            discoverLocalRelatedFrames(controlFrames, relatedFrames, unresolvedRelatedMethods, session);
            // ── 调用方上下文发现（与入口巡检 preloadCalledServices 同思路，2026-11-01）──
            // 调用图薄（entry=UNKNOWN 或 ≤2 节点）时 AI 无法判断输入可控性 → 主动搜索制品中
            // 引用该方法名的文件作为调用方上下文（标注来源为 AI 检索而非调用图）
            if (isThinChain(pathFrames, controlFrames)) {
                discoverCallerFrames(vulnerability, controlFrames, session);
            }
            List<CallChainFrame> chainFrames = mergeFrames(controlFrames, relatedFrames);
            for (CallChainFrame frame : chainFrames) {
                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle evidence = loadMethodEvidence(session, frame);
                if (evidence != null && "FOUND".equals(evidence.getResolution())) {
                    frame.setMethodBlock(evidence.getContent());
                    frame.setFullCode(true);
                    evidence.setContent(null);
                    frame.setSourceEvidence(evidence);
                }
            }
            boolean hasEvidence = evidenceContext != null && evidenceContext.isAvailable();
            if (chainFrames.isEmpty() && !hasEvidence) {
                return null;
            }

            String stack = chainFrames.isEmpty()
                    ? "## 控制调用链\n（未提供；本次仅基于规范静态证据审计）"
                    : formatStackDetail(chainFrames);
            String pathDetails = formatPathDetails(pathFrames, pathKeys);
            String type = buildTypeLabel(vulnerability);
            String rulePattern = vulnerability.getSlink() != null ? vulnerability.getSlink() : "";
            String slink = formatSinkLabel(chainFrames, vulnerability);

            List<CallChainFrame> graded = applyCodeBudget(chainFrames);
            CallChainFrame primaryFrame = pickPrimaryFrame(graded, chainFrames);
            String codeBlocks = formatCodeBlocks(graded, primaryFrame);
            String primaryCode = pickPrimaryCode(graded, chainFrames);

            int withCode = 0;
            for (CallChainFrame f : chainFrames) {
                if (f.getMethodBlock() != null && !f.getMethodBlock().isEmpty()) {
                    withCode++;
                }
            }
            log.info("构建 AI 审计上下文 defectId={} controlFrames={} relatedFrames={} unresolvedRelated={} "
                            + "withCode={} paths={} pathsTruncated={} promptChars={} evidenceAvailable={} evidenceComplete={}",
                    vulnerability.getId(), controlFrames.size(), relatedFrames.size(),
                    unresolvedRelatedMethods.size(), withCode, pathFrames.size(), pathsTruncated,
                    codeBlocks.length() + pathDetails.length(), hasEvidence,
                    evidenceContext != null && evidenceContext.isEvidenceComplete());

            String language = AuditLanguageResolver.detect(
                    chainFrames, vulnerability.getCallGraph(), projectLanguage);
            Map<String, Object> phpGraphNeighborhood = buildPhpGraphNeighborhood(
                    vulnerability, chainFrames, language);
            return CallChainAuditContext.builder()
                    .defectId(vulnerability.getId())
                    .language(language)
                    .auditDialect(AuditDialectResolver.resolve(language, evidenceContext))
                    .type(type)
                    .slink(slink)
                    .rulePattern(rulePattern)
                    .stack(stack)
                    .pathCount(pathFrames.size())
                    .pathKeys(pathKeys)
                    .pathDetails(pathDetails)
                    .pathsTruncated(pathsTruncated)
                    .chainFrames(chainFrames)
                    .relatedFrames(relatedFrames)
                    .frames(graded)
                    .auditEvidence(evidenceContext)
                    .unresolvedRelatedMethods(unresolvedRelatedMethods)
                    .contextTruncated(hasTruncatedFrame(graded))
                    .missingCode(hasMissingRequiredFrame(chainFrames))
                    .primaryCode(primaryCode)
                    .codeBlocks(codeBlocks)
                    .promptCharCount(codeBlocks.length() + pathDetails.length())
                    .phpGraphNeighborhood(phpGraphNeighborhood)
                    .build();
        } catch (Exception e) {
            log.warn("构建调用链上下文失败 defectId={}: {}", vulnerability.getId(), e.getMessage());
            return null;
        }
    }

    private void resolveEvidenceRelatedFrames(AuditEvidenceContext evidenceContext,
                                              List<CallChainFrame> controlFrames,
                                              List<CallChainFrame> relatedFrames,
                                              List<String> unresolved,
                                              ProjectArchiveSession session) {
        Set<String> known = new LinkedHashSet<String>();
        for (CallChainFrame frame : controlFrames) {
            addSignature(known, frame.getLogicalSignature());
            addSignature(known, frame.getNormalizedSignature());
        }
        for (AuditEvidenceContext.MethodRef ref : evidenceContext.safeRelatedMethods()) {
            if (ref == null || !hasText(ref.getLogicalSignature())) {
                continue;
            }
            if (!known.add(ref.getLogicalSignature())) {
                continue;
            }
            String block = resolveMethodBlockForNode(session, ref.getLogicalSignature(),
                    ref.getFile(), ref.getLine());
            if ((block == null || block.isEmpty()) && unresolved != null) {
                unresolved.add(ref.getLogicalSignature());
            }
            relatedFrames.add(CallChainFrame.builder()
                    .logicalSignature(ref.getLogicalSignature())
                    .normalizedSignature(CallChainSignatureNormalizer.normalize(ref.getLogicalSignature()))
                    .className(ProjectArchiveSession.classFqnFromSignature(ref.getLogicalSignature()))
                    .methodName(ref.getMethodName() != null
                            ? ref.getMethodName()
                            : CallChainSignatureNormalizer.effectiveMethodName(ref.getLogicalSignature()))
                    .file(ref.getFile())
                    .line(ref.getLine())
                    .role(toFrameRole(ref.getRole()))
                    .codeSource(block != null && !block.isEmpty()
                            ? CallChainFrame.CodeSource.PROJECT : CallChainFrame.CodeSource.MISSING)
                    .fullCode(block != null && !block.isEmpty())
                    .methodBlock(block)
                    .index(relatedFrames.size())
                    .build());
        }
    }

    private void discoverLocalRelatedFrames(List<CallChainFrame> controlFrames,
                                            List<CallChainFrame> relatedFrames,
                                            List<String> unresolved,
                                            ProjectArchiveSession session) {
        if (controlFrames == null || controlFrames.size() < 2) {
            return;
        }
        CallChainFrame sink = controlFrames.get(controlFrames.size() - 1);
        CallChainFrame caller = controlFrames.get(controlFrames.size() - 2);
        if (caller == null || caller.getMethodBlock() == null || caller.getMethodBlock().isEmpty()) {
            return;
        }
        Set<String> known = new HashSet<String>();
        for (CallChainFrame frame : controlFrames) {
            addSignature(known, frame.getLogicalSignature());
            addSignature(known, frame.getNormalizedSignature());
        }
        for (CallChainFrame frame : relatedFrames) {
            addSignature(known, frame.getLogicalSignature());
        }
        for (SinkArgumentRelatedMethodFinder.RelatedCall call
                : SinkArgumentRelatedMethodFinder.find(caller.getMethodBlock(), sink)) {
            if (call == null || !call.isSameCompilationUnit() || !hasText(call.getMethodName())) {
                if (call != null && hasText(call.getDisplayName())) {
                    unresolved.add(call.getDisplayName());
                }
                continue;
            }
            ProjectArchiveSession.MethodResolveResult resolved = session != null
                    ? session.resolveUniqueRelatedMethod(caller.getLogicalSignature(), call.getMethodName(), caller.getFile())
                    : new ProjectArchiveSession.MethodResolveResult(null, null);
            String signature = resolved.getResolvedLogicalSignature();
            if (!hasText(signature)) {
                unresolved.add(call.getDisplayName());
                continue;
            }
            if (!known.add(signature)) {
                continue;
            }
            String block = resolved.getMethodBlock();
            relatedFrames.add(CallChainFrame.builder()
                    .logicalSignature(signature)
                    .normalizedSignature(CallChainSignatureNormalizer.normalize(signature))
                    .className(resolved.getResolvedClassName())
                    .methodName(call.getMethodName())
                    .file(caller.getFile())
                    .role(CallChainFrame.FrameRole.INTERMEDIATE)
                    .codeSource(block != null && !block.isEmpty()
                            ? CallChainFrame.CodeSource.PROJECT : CallChainFrame.CodeSource.MISSING)
                    .fullCode(block != null && !block.isEmpty())
                    .methodBlock(block)
                    .index(relatedFrames.size())
                    .build());
        }
    }

    private List<CallChainFrame> mergeFrames(List<CallChainFrame> controlFrames,
                                             List<CallChainFrame> relatedFrames) {
        List<CallChainFrame> merged = new ArrayList<CallChainFrame>();
        if (controlFrames != null && !controlFrames.isEmpty()) {
            if (controlFrames.size() <= 1) {
                merged.addAll(controlFrames);
                if (relatedFrames != null) {
                    merged.addAll(relatedFrames);
                }
            } else {
                merged.addAll(controlFrames.subList(0, controlFrames.size() - 1));
                if (relatedFrames != null) {
                    merged.addAll(relatedFrames);
                }
                merged.add(controlFrames.get(controlFrames.size() - 1));
            }
        } else if (relatedFrames != null) {
            merged.addAll(relatedFrames);
        }
        List<CallChainFrame> reindexed = new ArrayList<CallChainFrame>();
        for (int i = 0; i < merged.size(); i++) {
            reindexed.add(copyFrameWithIndex(merged.get(i), i));
        }
        return reindexed;
    }

    private static CallChainFrame copyFrameWithIndex(CallChainFrame frame, int index) {
        if (frame == null) {
            return null;
        }
        return CallChainFrame.builder()
                .logicalSignature(frame.getLogicalSignature())
                .normalizedSignature(frame.getNormalizedSignature())
                .className(frame.getClassName())
                .methodName(frame.getMethodName())
                .file(frame.getFile())
                .line(frame.getLine())
                .role(frame.getRole())
                .codeSource(frame.getCodeSource())
                .fullCode(frame.isFullCode())
                .codeExtent(frame.getCodeExtent())
                .sourceEvidence(frame.getSourceEvidence())
                .methodBlock(frame.getMethodBlock())
                .index(index)
                .build();
    }

    private static void addSignature(Set<String> signatures, String signature) {
        if (hasText(signature)) {
            signatures.add(signature);
        }
    }

    private static CallChainFrame.FrameRole toFrameRole(String role) {
        if (role == null) {
            return CallChainFrame.FrameRole.INTERMEDIATE;
        }
        if ("SOURCE".equalsIgnoreCase(role)) {
            return CallChainFrame.FrameRole.SOURCE;
        }
        if ("SINK".equalsIgnoreCase(role)) {
            return CallChainFrame.FrameRole.SINK;
        }
        return CallChainFrame.FrameRole.INTERMEDIATE;
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private static boolean hasMissingRequiredFrame(List<CallChainFrame> frames) {
        if (frames == null) {
            return false;
        }
        for (CallChainFrame frame : frames) {
            if (frame != null
                    && frame.getRole() != CallChainFrame.FrameRole.SINK
                    && (frame.getMethodBlock() == null || frame.getMethodBlock().isEmpty())) {
                return true;
            }
        }
        return false;
    }

    /**
     * 按 relationship 顺序解析 call_graph 节点。
     */
    public List<CallChainNode> parseCallChainNodes(String callGraphJson) {
        Map<String, Object> callGraphMap = JSON.parseObject(callGraphJson, Map.class);
        String relationship = (String) callGraphMap.get("relationship");
        if (relationship == null || relationship.isEmpty()) {
            return Collections.emptyList();
        }
        String[] nodeKeys = relationship.split("->");
        List<CallChainNode> nodes = new ArrayList<>();
        int n = nodeKeys.length;
        for (int i = 0; i < n; i++) {
            String nodeKey = nodeKeys[i].trim();
            Object nodeObj = callGraphMap.get(nodeKey);
            if (nodeObj == null) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> classInfo = (Map<String, Object>) nodeObj;
            @SuppressWarnings("unchecked")
            Map<String, String> properties = (Map<String, String>) classInfo.get("properties");
            if (properties == null) {
                continue;
            }
            String logicalId = properties.get("logicalId");
            String rawId = properties.get("id");
            String logicalSignature;
            if (logicalId != null && !logicalId.isEmpty()) {
                logicalSignature = logicalId;
            } else if (rawId != null) {
                int sep = rawId.indexOf('\u001f');
                logicalSignature = sep >= 0 ? rawId.substring(sep + 1) : rawId;
            } else {
                continue;
            }
            // SAST 侧可能写出伪 JNI 数组描述符（如 Lpkg/Byte[];），此处修复后再进入渲染/去重/归档查找
            logicalSignature = CallChainSignatureNormalizer.sanitizeJniArrayTypes(logicalSignature);
            String normalized = CallChainSignatureNormalizer.normalize(logicalSignature);
            String className = properties.get("className");
            if (className == null || className.isEmpty()) {
                className = ProjectArchiveSession.classFqnFromSignature(logicalSignature);
            }
            String methodName = properties.get("name");
            if (methodName == null || methodName.isEmpty()) {
                methodName = CallChainSignatureNormalizer.effectiveMethodName(logicalSignature);
            }
            CallChainFrame.FrameRole role;
            if (i == 0) {
                role = CallChainFrame.FrameRole.SOURCE;
            } else if (i == n - 1) {
                role = CallChainFrame.FrameRole.SINK;
            } else {
                role = CallChainFrame.FrameRole.INTERMEDIATE;
            }
            nodes.add(CallChainNode.builder()
                    .index(nodes.size())
                    .varKey(nodeKey)
                    .logicalSignature(logicalSignature)
                    .normalizedSignature(normalized)
                    .className(className)
                    .methodName(methodName)
                    .file(properties.get("file"))
                    .line(properties.get("line"))
                    .role(role)
                    .build());
        }
        return nodes;
    }

    /**
     * 解析一个 finding 中的全部调用路径。
     *
     * <p>历史数据将第一条路径放在外层 relationship，Mapper 解析器同时将全部路径
     * 放在 mapperCallerGraph.chains。这里保留外层路径作为兼容入口，并按稳定路径键去重。
     */
    public List<Map<String, Object>> parseCallGraphVariants(String callGraphJson) {
        if (callGraphJson == null || callGraphJson.trim().isEmpty()) {
            return Collections.emptyList();
        }
        Map<String, Object> root = JSON.parseObject(callGraphJson, Map.class);
        if (root == null) {
            return Collections.emptyList();
        }
        List<Map<String, Object>> variants = new ArrayList<Map<String, Object>>();
        Set<String> seen = new LinkedHashSet<String>();
        addGraphVariant(root, variants, seen);
        Object nested = root.get("mapperCallerGraph");
        if (nested instanceof Map) {
            Object chains = ((Map<?, ?>) nested).get("chains");
            if (chains instanceof List) {
                for (Object chain : (List<?>) chains) {
                    if (variants.size() >= resolveMaxCallGraphPaths()) {
                        break;
                    }
                    if (chain instanceof Map) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> graph = (Map<String, Object>) chain;
                        addGraphVariant(graph, variants, seen);
                    }
                }
            }
        }
        Object paths = root.get("paths");
        if (paths instanceof List) {
            for (Object path : (List<?>) paths) {
                if (variants.size() >= resolveMaxCallGraphPaths()) {
                    break;
                }
                if (path instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> graph = (Map<String, Object>) path;
                    addGraphVariant(graph, variants, seen);
                }
            }
        }
        return variants;
    }

    private boolean isPathSetTruncated(String callGraphJson, int returnedPathCount) {
        if (returnedPathCount >= resolveMaxCallGraphPaths()) {
            return true;
        }
        if (callGraphJson == null || callGraphJson.trim().isEmpty()) {
            return false;
        }
        try {
            Map<String, Object> root = JSON.parseObject(callGraphJson, Map.class);
            Object nested = root != null ? root.get("mapperCallerGraph") : null;
            if (nested instanceof Map && Boolean.TRUE.equals(((Map<?, ?>) nested).get("truncated"))) {
                return true;
            }
            return root != null && Boolean.TRUE.equals(root.get("pathsTruncated"));
        } catch (Exception e) {
            return false;
        }
    }

    private void addGraphVariant(Map<String, Object> graph,
                                 List<Map<String, Object>> variants,
                                 Set<String> seen) {
        Object relationship = graph != null ? graph.get("relationship") : null;
        if (!(relationship instanceof String) || !StringUtils.hasText((String) relationship)) {
            return;
        }
        List<CallChainNode> nodes = parseCallChainNodes(JSON.toJSONString(graph));
        String key = buildPathKey(graph, nodes);
        if (!key.isEmpty() && seen.add(key)) {
            variants.add(graph);
        }
    }

    private String buildPathKey(Map<String, Object> graph, List<CallChainNode> nodes) {
        if (nodes == null || nodes.isEmpty()) {
            return "";
        }
        StringBuilder key = new StringBuilder();
        for (CallChainNode node : nodes) {
            if (node == null || !StringUtils.hasText(node.getLogicalSignature())) {
                continue;
            }
            if (key.length() > 0) {
                key.append("->");
            }
            key.append(node.getLogicalSignature());
        }
        return key.toString();
    }

    private int resolveMaxCallGraphPaths() {
        return maxCallGraphPaths > 0 ? maxCallGraphPaths : 50;
    }

    private List<CallChainFrame> mergeDistinctPathFrames(List<List<CallChainFrame>> paths) {
        List<CallChainFrame> merged = new ArrayList<CallChainFrame>();
        Set<String> seen = new LinkedHashSet<String>();
        if (paths == null) {
            return merged;
        }
        for (List<CallChainFrame> path : paths) {
            if (path == null) {
                continue;
            }
            for (CallChainFrame frame : path) {
                if (frame == null) {
                    continue;
                }
                String key = frame.getLogicalSignature();
                if (!StringUtils.hasText(key)) {
                    key = frame.getNormalizedSignature();
                }
                if (seen.add(key)) {
                    merged.add(frame);
                }
            }
        }
        return reindexFrames(merged);
    }

    private List<CallChainFrame> reindexFrames(List<CallChainFrame> frames) {
        List<CallChainFrame> result = new ArrayList<CallChainFrame>();
        if (frames == null) {
            return result;
        }
        for (int i = 0; i < frames.size(); i++) {
            result.add(copyFrameWithIndex(frames.get(i), i));
        }
        return result;
    }

    private String formatPathDetails(List<List<CallChainFrame>> paths, List<String> pathKeys) {
        if (paths == null || paths.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("## SAST 发现的全部调用路径（共 ").append(paths.size()).append(" 条）\n");
        for (int i = 0; i < paths.size(); i++) {
            sb.append("\n### 路径 ").append(i + 1);
            if (pathKeys != null && i < pathKeys.size() && StringUtils.hasText(pathKeys.get(i))) {
                sb.append("\n路径标识: ").append(pathKeys.get(i));
            }
            sb.append("\n").append(formatStackDetail(paths.get(i))).append("\n");
        }
        return sb.toString().trim();
    }

    private List<CallChainFrame> resolveChainFrames(List<CallChainNode> nodes, ProjectArchiveSession session) {
        List<CallChainFrame> frames = new ArrayList<>();
        for (CallChainNode node : nodes) {
            String block = resolveMethodBlockForNode(session, node.getLogicalSignature(),
                    frameFileHint(node), frameLineHint(node));
            CallChainFrame.CodeSource source = (block != null && !block.isEmpty())
                    ? CallChainFrame.CodeSource.PROJECT
                    : CallChainFrame.CodeSource.MISSING;
            frames.add(CallChainFrame.builder()
                    .logicalSignature(node.getLogicalSignature())
                    .normalizedSignature(node.getNormalizedSignature())
                    .className(node.getClassName())
                    .methodName(node.getMethodName())
                    .file(node.getFile())
                    .line(node.getLine())
                    .role(node.getRole())
                    .codeSource(source)
                    .fullCode(block != null && !block.isEmpty())
                    .methodBlock(block)
                    .index(node.getIndex())
                    .build());
        }
        return frames;
    }

    /**
     * 取码用的文件 / 行号提示（2026-12-21，整改待办第 14 条）：节点没有 file（或 line）属性、而逻辑键是位置型
     * 「文件路径[#方法]#行号」时，从键里取。只在取码这一步推导，不回写节点——路径键
     * （{@code VulnerabilityAuditPathService#buildPathKey} → pathKeyHash）由节点的 file / line 参与，回写会让存量路径行对不上。
     */
    private static String frameFileHint(CallChainNode node) {
        if (StringUtils.hasText(node.getFile())) {
            return node.getFile();
        }
        String[] location = splitLocationSignature(node.getLogicalSignature());
        return location != null ? location[0] : null;
    }

    private static String frameLineHint(CallChainNode node) {
        if (StringUtils.hasText(node.getLine())) {
            return node.getLine();
        }
        String[] location = splitLocationSignature(node.getLogicalSignature());
        return location != null ? location[1] : null;
    }

    private static boolean isPhpFrame(String logicalSignature, String entryHint) {
        if (AuditLanguageResolver.isPhpSignature(logicalSignature)) {
            return true;
        }
        if (entryHint == null) {
            return false;
        }
        String lower = entryHint.trim().toLowerCase(java.util.Locale.ROOT);
        return lower.endsWith(".php");
    }

    /** 2026-11-14：JS/TS 条目提示（与 SCRIPT_SOURCE_EXTS 的 js/ts 家族对齐）。 */
    private static boolean isJsEntry(String entryHint) {
        if (entryHint == null) {
            return false;
        }
        String lower = entryHint.trim().toLowerCase(java.util.Locale.ROOT);
        return lower.endsWith(".js") || lower.endsWith(".mjs") || lower.endsWith(".cjs")
                || lower.endsWith(".ts") || lower.endsWith(".jsx") || lower.endsWith(".tsx");
    }

    /**
     * 2026-11-14 其他语言覆盖分析：JS 帧方法块（js:相对路径#导出符号[#行]）。
     * 与 PHP/Python 同款：脚本源全文 → 函数声明行定位 → ±40 行窗口，找不到退整文件。
     */
    private String resolveJsScriptBlock(ProjectArchiveSession session,
                                        String logicalSignature,
                                        String entryHint,
                                        String lineHint) {
        String file = jsFilePath(logicalSignature, entryHint);
        if (!StringUtils.hasText(file) || session == null) {
            return null;
        }
        ProjectArchiveSession.TextResourceResult text = session.loadScriptSourceResource(file);
        if (text == null || !StringUtils.hasText(text.getContent())) {
            return null;
        }
        String method = jsMethodName(logicalSignature);
        if (!StringUtils.hasText(method)) {
            return text.getContent();
        }
        Integer center = parsePositiveLine(lineHint);
        if (center == null) {
            center = findJsFunctionLine(text.getContent(), method);
        }
        if (center == null) {
            return text.getContent();
        }
        return sliceAroundLine(text.getContent(), center.intValue(), 40);
    }

    private static String jsFilePath(String logicalSignature, String entryHint) {
        if (StringUtils.hasText(entryHint) && isJsEntry(entryHint) && entryHint.indexOf('#') < 0) {
            return entryHint.trim();
        }
        if (!AuditLanguageResolver.isJsSignature(logicalSignature)) {
            return entryHint;
        }
        String rest = logicalSignature.substring(AuditLanguageResolver.JS_SIGNATURE_PREFIX.length());
        int hash = rest.indexOf('#');
        return hash >= 0 ? rest.substring(0, hash) : rest;
    }

    private static String jsMethodName(String logicalSignature) {
        String raw = phpMethodName(logicalSignature);
        if (!StringUtils.hasText(raw)) {
            return "";
        }
        // obj.method / Class.method → 末段（声明处只出现方法名）
        int dot = raw.lastIndexOf('.');
        return dot >= 0 ? raw.substring(dot + 1) : raw;
    }

    /** JS/TS 函数声明形态：function / async function / 对象字面量 name: function / 箭头 const|let|var name =。 */
    private static Integer findJsFunctionLine(String content, String method) {
        String[] lines = content.split("\n", -1);
        String quoted = java.util.regex.Pattern.quote(method);
        java.util.regex.Pattern[] patterns = {
                java.util.regex.Pattern.compile(
                        "(async\\s+)?function\\s+" + quoted + "\\b"),
                java.util.regex.Pattern.compile(
                        "\\b" + quoted + "\\s*:\\s*(async\\s*)?function\\b"),
                java.util.regex.Pattern.compile(
                        "(const|let|var)\\s+" + quoted + "\\s*=\\s*(async\\s*)?(\\(|function\\b)"),
        };
        for (java.util.regex.Pattern pattern : patterns) {
            for (int i = 0; i < lines.length; i++) {
                if (pattern.matcher(lines[i]).find()) {
                    return Integer.valueOf(i + 1);
                }
            }
        }
        return null;
    }

    /**
     * PHP 帧：按 {@code loadScriptSourceResource} 读 UTF-8 全文。
     * file-scope 用整文件；有函数名时按语法边界取整段方法（花括号配对，行号提示用于同名消歧）；
     * 定位不到具名声明（闭包、file-scope 以外的匿名形态）再退回 ±40 行窗口。均为 PROJECT。
     * 不从 entryReach 解析额外 pathVariants。
     */
    private String resolvePhpScriptBlock(ProjectArchiveSession session,
                                         String logicalSignature,
                                         String entryHint,
                                         String lineHint) {
        String file = phpFilePath(logicalSignature, entryHint);
        if (!StringUtils.hasText(file) || session == null) {
            return null;
        }
        ProjectArchiveSession.TextResourceResult text = session.loadScriptSourceResource(file);
        if (text == null || !StringUtils.hasText(text.getContent())) {
            return null;
        }
        String raw = phpMethodName(logicalSignature);
        // worker 的类限定量态 php:file#Class::method：类与方法拆开——拿整串当方法名匹配不到任何声明
        String ownerClass = null;
        String method = raw;
        int separator = raw.indexOf("::");
        if (separator > 0 && separator + 2 < raw.length()) {
            ownerClass = raw.substring(0, separator);
            method = raw.substring(separator + 2);
        }
        if (!StringUtils.hasText(method) || "file-scope".equalsIgnoreCase(method)) {
            return text.getContent();
        }
        Integer center = parsePositiveLine(lineHint);
        if (center == null && !isLineNumber(method)) {
            // 帧签名自带的行号段（php:file#method#12）：与内容库的行号键同一口径。
            // 方法段本身是行号的「文件#行号」位置形态不走这里（那是 sink 位置，不是声明行）
            center = scriptSignatureLine(logicalSignature);
        }
        if (ownerClass != null && center == null) {
            // 同一文件里多个类的同名方法：按所属类的声明行定位
            center = owningDeclarationLine(text.getContent(), method, ownerClass);
        }
        ScriptMethodExtractor.Block block = ScriptMethodExtractor.extractPhp(text.getContent(), method, center);
        if (block != null && StringUtils.hasText(block.getText())) {
            return block.getText();
        }
        if (center == null) {
            center = findPhpFunctionLine(text.getContent(), method);
        }
        if (center == null) {
            return text.getContent();
        }
        return sliceAroundLine(text.getContent(), center.intValue(), 40);
    }

    /** {@code php:file#Class::method#12} 这类帧签名尾部的 {@code #行号} 段；没有返回 null。 */
    private static Integer scriptSignatureLine(String logicalSignature) {
        if (!StringUtils.hasText(logicalSignature)) {
            return null;
        }
        java.util.regex.Matcher matcher = HASH_LINE_SUFFIX.matcher(logicalSignature.trim());
        if (!matcher.find()) {
            return null;
        }
        try {
            int line = Integer.parseInt(matcher.group(1));
            return line > 0 ? Integer.valueOf(line) : null;
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static final java.util.regex.Pattern HASH_LINE_SUFFIX =
            java.util.regex.Pattern.compile("#(\\d{1,9})$");
    private static final java.util.regex.Pattern AT_LINE_SUFFIX =
            java.util.regex.Pattern.compile("@L(\\d{1,9})$");

    private static boolean isLineNumber(String method) {
        return method != null && method.matches("\\d{1,9}");
    }

    /** PHP 源码里「所属类为 {@code ownerClass} 的具名方法 {@code method}」的声明行（PHP 标识符不区分大小写）。 */
    private static Integer owningDeclarationLine(String content, String method, String ownerClass) {
        for (ScriptDefinitionIndex.Decl decl : ScriptDefinitionIndex.phpDeclarations(content)) {
            if (decl.getName().equalsIgnoreCase(method) && ownerClass.equalsIgnoreCase(decl.getOwner())) {
                return Integer.valueOf(decl.getLine());
            }
        }
        return null;
    }

    private static String phpFilePath(String logicalSignature, String entryHint) {
        if (StringUtils.hasText(entryHint) && entryHint.toLowerCase(java.util.Locale.ROOT).endsWith(".php")
                && entryHint.indexOf('#') < 0) {
            return entryHint.trim();
        }
        if (!AuditLanguageResolver.isPhpSignature(logicalSignature)) {
            return entryHint;
        }
        String rest = logicalSignature.substring(AuditLanguageResolver.PHP_SIGNATURE_PREFIX.length());
        int hash = rest.indexOf('#');
        return hash >= 0 ? rest.substring(0, hash) : rest;
    }

    private static String phpMethodName(String logicalSignature) {
        if (!StringUtils.hasText(logicalSignature)) {
            return "";
        }
        int hash = logicalSignature.lastIndexOf('#');
        if (hash < 0 || hash + 1 >= logicalSignature.length()) {
            return "";
        }
        String suffix = logicalSignature.substring(hash + 1);
        if (suffix.matches("\\d+")) {
            int prev = logicalSignature.lastIndexOf('#', hash - 1);
            if (prev >= 0) {
                return logicalSignature.substring(prev + 1, hash);
            }
        }
        return suffix;
    }

    /**
     * G2（2026-11-04）：PYTHON_SAST 方法块解析（python:相对路径#函数 或 python:相对路径#Class.method）。
     * 与 PHP 同款：loadScriptSourceResource 取整文件；有函数名时按缩进取整段定义（含装饰器，
     * 带类名的限定名按类链消歧——同文件多个类的同名 def 不再恒取第一个）；定位不到再退 def 行
     * ±40 行窗口，仍找不到退整文件。
     */
    private String resolvePythonScriptBlock(ProjectArchiveSession session,
                                            String logicalSignature,
                                            String entryHint,
                                            String lineHint) {
        String file = pythonFilePath(logicalSignature, entryHint);
        if (!StringUtils.hasText(file) || session == null) {
            return null;
        }
        ProjectArchiveSession.TextResourceResult text = session.loadScriptSourceResource(file);
        if (text == null || !StringUtils.hasText(text.getContent())) {
            return null;
        }
        String method = pythonMethodName(logicalSignature);
        if (!StringUtils.hasText(method)) {
            return text.getContent();
        }
        Integer center = parsePositiveLine(lineHint);
        if (center == null && !"file-scope".equals(method)) {
            // 帧签名自带的行号段：与内容库的行号过滤同一口径（同类里两处同名嵌套函数各取各的块）
            center = scriptSignatureLine(logicalSignature);
        }
        ScriptMethodExtractor.Block block = ScriptMethodExtractor.extractPython(text.getContent(),
                pythonQualifiedMethodName(logicalSignature), center);
        if (block != null && StringUtils.hasText(block.getText())) {
            return block.getText();
        }
        if (center == null) {
            center = findPythonDefLine(text.getContent(), method);
        }
        if (center == null) {
            return text.getContent();
        }
        return sliceAroundLine(text.getContent(), center.intValue(), 40);
    }

    /** `python:app/views.py#UserService.query` → `UserService.query`（保留类链，供按类消歧）。 */
    private static String pythonQualifiedMethodName(String logicalSignature) {
        if (!StringUtils.hasText(logicalSignature)) {
            return "";
        }
        int hash = logicalSignature.lastIndexOf('#');
        if (hash < 0 || hash + 1 >= logicalSignature.length()) {
            return "";
        }
        String suffix = logicalSignature.substring(hash + 1);
        if (suffix.matches("\\d+")) {
            int prev = logicalSignature.lastIndexOf('#', hash - 1);
            if (prev >= 0) {
                return logicalSignature.substring(prev + 1, hash);
            }
        }
        return suffix;
    }

    private static String pythonFilePath(String logicalSignature, String entryHint) {
        if (StringUtils.hasText(entryHint) && entryHint.toLowerCase(java.util.Locale.ROOT).endsWith(".py")
                && entryHint.indexOf('#') < 0) {
            return entryHint.trim();
        }
        if (!AuditLanguageResolver.isPythonSignature(logicalSignature)) {
            return entryHint;
        }
        String rest = logicalSignature.substring(AuditLanguageResolver.PYTHON_SIGNATURE_PREFIX.length());
        int hash = rest.indexOf('#');
        return hash >= 0 ? rest.substring(0, hash) : rest;
    }

    private static String pythonMethodName(String logicalSignature) {
        String raw = phpMethodName(logicalSignature);
        if (!StringUtils.hasText(raw)) {
            return "";
        }
        // Class.method → method（def 声明在类体内，方法名匹配末段）
        int dot = raw.lastIndexOf('.');
        return dot >= 0 ? raw.substring(dot + 1) : raw;
    }

    private static Integer findPythonDefLine(String content, String method) {
        String[] lines = content.split("\n", -1);
        java.util.regex.Pattern pattern = java.util.regex.Pattern.compile(
                "(async\\s+)?def\\s+" + java.util.regex.Pattern.quote(method) + "\\s*\\(");
        for (int i = 0; i < lines.length; i++) {
            if (pattern.matcher(lines[i]).find()) {
                return Integer.valueOf(i + 1);
            }
        }
        return null;
    }

    private static Integer parsePositiveLine(String lineHint) {
        if (!StringUtils.hasText(lineHint)) {
            return null;
        }
        try {
            int n = Integer.parseInt(lineHint.trim());
            return n > 0 ? Integer.valueOf(n) : null;
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static Integer findPhpFunctionLine(String content, String method) {
        String[] lines = content.split("\n", -1);
        java.util.regex.Pattern pattern = java.util.regex.Pattern.compile(
                "function\\s+" + java.util.regex.Pattern.quote(method) + "\\b");
        for (int i = 0; i < lines.length; i++) {
            if (pattern.matcher(lines[i]).find()) {
                return Integer.valueOf(i + 1);
            }
        }
        return null;
    }

    private static String sliceAroundLine(String content, int line, int radius) {
        String[] lines = content.split("\n", -1);
        int idx = Math.max(0, line - 1);
        int from = Math.max(0, idx - radius);
        int to = Math.min(lines.length, idx + radius + 1);
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < to; i++) {
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(lines[i]);
        }
        return sb.toString();
    }

    private String resolveMethodBlockForNode(ProjectArchiveSession session, String logicalSignature) {
        return resolveMethodBlockForNode(session, logicalSignature, null, null);
    }

    private String resolveMethodBlockForNode(ProjectArchiveSession session,
                                             String logicalSignature,
                                             String entryHint) {
        return resolveMethodBlockForNode(session, logicalSignature, entryHint, null);
    }

    private String resolveMethodBlockForNode(ProjectArchiveSession session,
                                             String logicalSignature,
                                             String entryHint,
                                             String lineHint) {
        if (logicalSignature == null) {
            return null;
        }
        if (session != null && session.isZipReady()) {
            // 文件提示带行号锚（app/Services/User.php##12）时先去掉锚：各分支都按扩展名 / 路径匹配条目
            entryHint = ProjectArchiveSession.stripLineAnchor(entryHint);
            // PHP / Python 签名尾部的 @L 行号（与 Go hint、内容库同一写法）：归档侧同样按行号定位，
            // 不让它混进方法名（php:file#method@L7 取不到任何声明，只能退整文件）
            if (lineHint == null && (AuditLanguageResolver.isPhpSignature(logicalSignature)
                    || AuditLanguageResolver.isPythonSignature(logicalSignature))) {
                java.util.regex.Matcher atLine = AT_LINE_SUFFIX.matcher(logicalSignature);
                if (atLine.find()) {
                    lineHint = atLine.group(1);
                    logicalSignature = logicalSignature.substring(0, atLine.start()).trim();
                }
            }
            String block;
            if (logicalSignature.startsWith("go:")) {
                block = session.resolveGoMethodBlock(logicalSignature, entryHint, lineHint).getMethodBlock();
            } else if (isPhpFrame(logicalSignature, entryHint)) {
                block = resolvePhpScriptBlock(session, logicalSignature, entryHint, lineHint);
            }
            // G2（2026-11-04 复核批量排查）：PYTHON_SAST 逻辑签名（python:相对路径#函数或类.方法）
            // 此前无人分发，落到 Java 语义必然取空 → 帧方法体永远缺失。与 PHP 同款脚本块解析。
            else if (AuditLanguageResolver.isPythonSignature(logicalSignature)) {
                block = resolvePythonScriptBlock(session, logicalSignature, entryHint, lineHint);
            }
            // 2026-11-14 其他语言覆盖分析：NODE_SAST 逻辑签名（js:相对路径#导出符号[#行]）
            // isJsSignature 此前全库零消费方——帧方法体恒空，仅路径形态点名可走脚本通道。
            // 与 PHP/Python 同款脚本块解析（函数声明行定位 + ±40 行窗口，找不到退整文件）。
            else if (AuditLanguageResolver.isJsSignature(logicalSignature) || isJsEntry(entryHint)) {
                block = resolveJsScriptBlock(session, logicalSignature, entryHint, lineHint);
            } else {
                block = session.resolveMethodBlock(logicalSignature, entryHint).getMethodBlock();
            }
            if (!StringUtils.hasText(block)) {
                // 各语言分支与 Java 类模型都取不到（.env 不在脚本扩展名名单、位置型逻辑键没有类形状……）：按「文件 + 行号」兜底
                block = resolveLocationBlock(session, logicalSignature, entryHint, lineHint);
            }
            return block;
        }
        List<CallChainFrame> legacy = extractFramesFromArchiveLegacy(
                session != null ? session.getFileUuid() : null,
                Collections.singletonList(logicalSignature));
        if (legacy.isEmpty()) {
            return null;
        }
        return legacy.get(0).getMethodBlock();
    }

    /**
     * 位置型逻辑键 {@code 文件路径[#方法]#行号}（路径须带扩展名）拆成 {文件, 行号}；行号可能为 null；不是这个形状返回 null。
     * 带语言前缀的键（php: / js: / python: / go:）由各语言分支自己解析，不在这里认领。
     */
    static String[] splitLocationSignature(String logicalSignature) {
        if (!StringUtils.hasText(logicalSignature)) {
            return null;
        }
        String sig = logicalSignature.trim();
        String lower = sig.toLowerCase(java.util.Locale.ROOT);
        if (lower.startsWith("php:") || lower.startsWith("js:") || lower.startsWith("python:") || lower.startsWith("go:")) {
            return null;
        }
        int hash = sig.indexOf('#');
        if (hash <= 0) {
            return null;
        }
        String path = sig.substring(0, hash);
        if (!hasFileExtension(path)) {
            return null;
        }
        String rest = sig.substring(hash + 1);
        String line = null;
        if (rest.matches("\\d+")) {
            line = rest;
        } else {
            int second = rest.indexOf('#');
            String tail = second >= 0 ? rest.substring(second + 1) : "";
            if (tail.matches("\\d+")) {
                line = tail;
            }
        }
        return new String[] {path, line};
    }

    /** 路径以 1–12 位的字母数字扩展名结尾，且不含签名符号。 */
    private static boolean hasFileExtension(String path) {
        if (!StringUtils.hasText(path) || path.indexOf('(') >= 0 || path.indexOf(';') >= 0 || path.indexOf(':') >= 0) {
            return false;
        }
        int dot = path.lastIndexOf('.');
        if (dot <= 0 || dot == path.length() - 1) {
            return false;
        }
        String ext = path.substring(dot + 1);
        return ext.length() <= 12 && ext.chars().allMatch(c -> Character.isLetterOrDigit(c) && c < 128);
    }

    /** 定位兜底只读文本类文件：源码与配置。字节码 / 压缩包等二进制不读（按 UTF-8 硬解只会得到乱码）。 */
    private static final String[] LOCATION_TEXT_EXTS = {
            ".php", ".phtml", ".inc", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".py", ".go", ".java",
            ".kt", ".kts", ".groovy", ".scala", ".cs", ".vb", ".rb", ".c", ".h", ".cc", ".cpp", ".hpp", ".m",
            ".swift", ".sql", ".xml", ".yml", ".yaml", ".properties", ".env", ".ini", ".conf", ".cfg",
            ".toml", ".json", ".html", ".htm", ".tpl", ".sh", ".bash", ".bat", ".ps1", ".gradle", ".txt",
    };

    /** 定位兜底的窗口上限（字符），与巡检读入口源码同一量级。 */
    private static final int LOCATION_WINDOW_MAX_CHARS = 12000;

    /** 定位兜底用的文件：先看文件提示（去掉行号锚），再按语言前缀取路径，最后看位置型逻辑键。 */
    private static String locationFilePath(String logicalSignature, String entryHint) {
        String hint = ProjectArchiveSession.stripLineAnchor(entryHint);
        if (looksLikeTextFile(hint)) {
            return hint.trim();
        }
        if (AuditLanguageResolver.isPhpSignature(logicalSignature)) {
            return phpFilePath(logicalSignature, null);
        }
        if (AuditLanguageResolver.isJsSignature(logicalSignature)) {
            return jsFilePath(logicalSignature, null);
        }
        if (AuditLanguageResolver.isPythonSignature(logicalSignature)) {
            return pythonFilePath(logicalSignature, null);
        }
        String[] location = splitLocationSignature(logicalSignature);
        return location != null ? location[0] : null;
    }

    /**
     * 帧取码的定位兜底（2026-12-21，整改待办第 14 条）：各语言分支与 Java 类模型都取不到代码时，
     * 能定位到「文件 + 行号」就从代码包读该文件、以行号为中心取窗口；没有行号（如 file-scope）从头读。
     * 只读文本类文件；与巡检读入口源码同一个读法（{@link ProjectArchiveSession#readEntryTextWindowed}）。
     */
    private String resolveLocationBlock(ProjectArchiveSession session,
                                        String logicalSignature,
                                        String entryHint,
                                        String lineHint) {
        if (session == null || !session.isZipReady()) {
            return null;
        }
        String file = locationFilePath(logicalSignature, entryHint);
        // 兜底只认文本类文件：类名形状的提示（com.example.Mapper）即使带路径分隔符也不读
        if (!StringUtils.hasText(file) || !looksLikeTextFile(file)) {
            return null;
        }
        Integer line = parsePositiveLine(lineHint);
        if (line == null) {
            String[] location = splitLocationSignature(logicalSignature);
            line = location != null ? parsePositiveLine(location[1]) : null;
        }
        String text = session.readEntryTextWindowed(file, LOCATION_WINDOW_MAX_CHARS, line != null ? line.intValue() : 1);
        if (!StringUtils.hasText(text)) {
            return null;
        }
        log.info("帧代码按文件位置兜底 signature={} file={} line={} chars={}",
                logicalSignature, file, line, text.length());
        return text;
    }

    private static boolean looksLikeTextFile(String path) {
        if (!StringUtils.hasText(path)) {
            return false;
        }
        String name = path.replace('\\', '/');
        int slash = name.lastIndexOf('/');
        String lower = (slash >= 0 ? name.substring(slash + 1) : name).toLowerCase(java.util.Locale.ROOT);
        for (String ext : LOCATION_TEXT_EXTS) {
            if (lower.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    private String buildTypeLabel(VulnerabilityDTO vulnerability) {
        StringBuilder sb = new StringBuilder();
        if (vulnerability.getType() != null && !vulnerability.getType().isEmpty()) {
            sb.append(vulnerability.getType());
        }
        if (vulnerability.getDescription() != null && !vulnerability.getDescription().isEmpty()) {
            if (sb.length() > 0) {
                sb.append(" — ");
            }
            sb.append(vulnerability.getDescription());
        }
        if (sb.length() == 0 && vulnerability.getRecommendation() != null) {
            sb.append(vulnerability.getRecommendation());
        }
        return sb.toString();
    }

    private String formatSinkLabel(List<CallChainFrame> chainFrames, VulnerabilityDTO vulnerability) {
        if (!chainFrames.isEmpty()) {
            for (int i = chainFrames.size() - 1; i >= 0; i--) {
                CallChainFrame sink = chainFrames.get(i);
                if (sink.getRole() != CallChainFrame.FrameRole.SINK) {
                    continue;
                }
                String loc = formatLocation(sink);
                String cm = sink.getClassName() != null && sink.getMethodName() != null
                        ? sink.getClassName() + "." + sink.getMethodName() : sink.getLogicalSignature();
                if (loc != null && !loc.isEmpty()) {
                    return cm + " @ " + loc;
                }
                return cm != null ? cm : "";
            }
        }
        if (vulnerability.getFile() != null && vulnerability.getMethodName() != null) {
            return vulnerability.getFile() + "." + vulnerability.getMethodName()
                    + (vulnerability.getLine() != null ? ":" + vulnerability.getLine() : "");
        }
        return vulnerability.getSlink() != null ? vulnerability.getSlink() : "";
    }

    public String formatStackDetail(List<CallChainFrame> frames) {
        if (frames == null || frames.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("## 审计上下文帧（控制调用链 + 值依赖方法，共 ")
                .append(frames.size()).append(" 帧）\n");
        for (CallChainFrame frame : frames) {
            sb.append(frame.getIndex() + 1).append(". [")
                    .append(roleLabel(frame.getRole())).append("] ");
            if (frame.getClassName() != null) {
                sb.append(frame.getClassName());
            }
            if (frame.getMethodName() != null && !frame.getMethodName().isEmpty()) {
                sb.append(".").append(frame.getMethodName());
            }
            String loc = formatLocation(frame);
            if (loc != null && !loc.isEmpty()) {
                sb.append(" @ ").append(loc);
            }
            sb.append("\n   签名: ").append(frame.getLogicalSignature());
            if (frame.getCodeSource() == CallChainFrame.CodeSource.MISSING) {
                sb.append(" [项目内未找到实现]");
            } else if (frame.getMethodBlock() != null && !frame.getMethodBlock().isEmpty()) {
                sb.append(" [已有代码]");
            }
            sb.append("\n");
        }
        return sb.toString().trim();
    }

    private static String roleLabel(CallChainFrame.FrameRole role) {
        if (role == null) {
            return "传播";
        }
        switch (role) {
            case SOURCE:
                return "入口";
            case SINK:
                return "Sink";
            default:
                return "传播";
        }
    }

    private static String formatLocation(CallChainFrame frame) {
        if (frame.getFile() != null && !frame.getFile().isEmpty()) {
            return frame.getLine() != null && !frame.getLine().isEmpty()
                    ? frame.getFile() + ":" + frame.getLine()
                    : frame.getFile();
        }
        return null;
    }

    private List<CallChainFrame> applyCodeBudget(List<CallChainFrame> frames) {
        if (frames.isEmpty()) {
            return frames;
        }
        if ("legacy-head-tail".equalsIgnoreCase(codePriorityMode)) {
            return applyCodeBudgetLegacy(frames);
        }
        return applyCodeBudgetSinkCentric(frames);
    }

    private List<CallChainFrame> applyCodeBudgetSinkCentric(List<CallChainFrame> frames) {
        int n = frames.size();
        List<Integer> priorityOrder = buildSinkCentricOrder(n);
        Set<Integer> includeFull = new LinkedHashSet<>();
        int usedChars = 0;

        for (int idx : priorityOrder) {
            CallChainFrame src = frames.get(idx);
            String block = src.getMethodBlock();
            if (block == null || block.isEmpty()) {
                continue;
            }
            int remaining = maxCodeChars - usedChars;
            if (remaining <= 0) {
                break;
            }
            if (block.length() <= remaining || n <= fullCodeFrameCount) {
                includeFull.add(idx);
                usedChars += Math.min(block.length(), remaining);
            }
        }

        List<CallChainFrame> result = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            CallChainFrame src = frames.get(i);
            if (!includeFull.contains(i)) {
                result.add(copyFrameWithoutCode(src, i));
                continue;
            }
            String block = src.getMethodBlock();
            int remaining = maxCodeChars;
            for (int j = 0; j < i; j++) {
                if (includeFull.contains(j) && result.get(j).getMethodBlock() != null) {
                    remaining -= result.get(j).getMethodBlock().length();
                }
            }
            if (remaining <= 0 || block == null) {
                result.add(copyFrameWithoutCode(src, i));
                continue;
            }
            String trimmed = block.length() > remaining
                    ? block.substring(0, remaining) + "\n// ... truncated"
                    : block;
            result.add(CallChainFrame.builder()
                    .logicalSignature(src.getLogicalSignature())
                    .normalizedSignature(src.getNormalizedSignature())
                    .className(src.getClassName())
                    .methodName(src.getMethodName())
                    .file(src.getFile())
                    .line(src.getLine())
                    .role(src.getRole())
                    .codeSource(src.getCodeSource())
                    .fullCode(src.isFullCode() && block.equals(trimmed))
                    .codeExtent(block.equals(trimmed) ? src.getCodeExtent() : "WINDOW")
                    .sourceEvidence(src.getSourceEvidence() == null ? null : block.equals(trimmed)
                            ? src.getSourceEvidence() : src.getSourceEvidence().withoutDelivery())
                    .methodBlock(trimmed)
                    .index(i)
                    .build());
        }
        return result;
    }

    private List<Integer> buildSinkCentricOrder(int n) {
        List<Integer> order = new ArrayList<>();
        if (n == 0) {
            return order;
        }
        order.add(n - 1);
        if (n > 1) {
            order.add(0);
        }
        for (int d = 1; d <= sinkNeighborFrames; d++) {
            int before = n - 1 - d;
            int after = d;
            if (before > 0 && before < n - 1) {
                order.add(before);
            }
            if (after < n - 1 && after > 0) {
                order.add(after);
            }
        }
        for (int i = n - 2; i >= 1; i--) {
            order.add(i);
        }
        LinkedHashSet<Integer> seen = new LinkedHashSet<>();
        List<Integer> unique = new ArrayList<>();
        for (int idx : order) {
            if (idx >= 0 && idx < n && seen.add(idx)) {
                unique.add(idx);
            }
        }
        return unique;
    }

    private List<CallChainFrame> applyCodeBudgetLegacy(List<CallChainFrame> frames) {
        int n = frames.size();
        int half = Math.max(1, fullCodeFrameCount / 2);
        List<CallChainFrame> result = new ArrayList<>();
        int usedChars = 0;

        for (int i = 0; i < n; i++) {
            CallChainFrame src = frames.get(i);
            boolean wantFull = n <= fullCodeFrameCount || i < half || i >= n - half;
            String block = src.getMethodBlock();
            if (!wantFull || block == null || block.isEmpty()) {
                result.add(copyFrameWithoutCode(src, i));
                continue;
            }
            int remaining = maxCodeChars - usedChars;
            if (remaining <= 0) {
                result.add(copyFrameWithoutCode(src, i));
                continue;
            }
            String trimmed = block.length() > remaining
                    ? block.substring(0, remaining) + "\n// ... truncated"
                    : block;
            usedChars += trimmed.length();
            result.add(CallChainFrame.builder()
                    .logicalSignature(src.getLogicalSignature())
                    .normalizedSignature(src.getNormalizedSignature())
                    .className(src.getClassName())
                    .methodName(src.getMethodName())
                    .file(src.getFile())
                    .line(src.getLine())
                    .role(src.getRole())
                    .codeSource(src.getCodeSource())
                    .fullCode(src.isFullCode() && block.equals(trimmed))
                    .codeExtent(block.equals(trimmed) ? src.getCodeExtent() : "WINDOW")
                    .sourceEvidence(src.getSourceEvidence() == null ? null : block.equals(trimmed)
                            ? src.getSourceEvidence() : src.getSourceEvidence().withoutDelivery())
                    .methodBlock(trimmed)
                    .index(i)
                    .build());
        }
        return result;
    }

    private static CallChainFrame copyFrameWithoutCode(CallChainFrame src, int index) {
        return CallChainFrame.builder()
                .logicalSignature(src.getLogicalSignature())
                .normalizedSignature(src.getNormalizedSignature())
                .className(src.getClassName())
                .methodName(src.getMethodName())
                .file(src.getFile())
                .line(src.getLine())
                .role(src.getRole())
                .codeSource(src.getCodeSource())
                .fullCode(false)
                .methodBlock(null)
                .index(index)
                .build();
    }

    public String formatCodeBlocks(List<CallChainFrame> frames) {
        return formatCodeBlocks(frames, null);
    }

    /**
     * 输出各帧代码块；omitBodyFrame 的方法体省略（其完整代码已作为 {Code}/primaryCode 单独发送），
     * 避免同一方法体在 prompt 中出现两遍。仅用于首轮（模板含 {Code}）场景，后续批次轮不要传。
     */
    public String formatCodeBlocks(List<CallChainFrame> frames, CallChainFrame omitBodyFrame) {
        if (frames == null || frames.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (CallChainFrame frame : frames) {
            sb.append("### Frame ").append(frame.getIndex() + 1)
                    .append(" [").append(roleLabel(frame.getRole())).append("] ");
            if (frame.getClassName() != null) {
                sb.append(frame.getClassName());
            }
            if (frame.getMethodName() != null && !frame.getMethodName().isEmpty()) {
                sb.append(".").append(frame.getMethodName());
            }
            String loc = formatLocation(frame);
            if (loc != null) {
                sb.append(" — ").append(loc);
            }
            sb.append("\n签名: ").append(frame.getLogicalSignature()).append("\n");
            sb.append("取码范围: ").append(frame.getCodeExtent()).append("；完整方法交付: ").append(frame.isFullCode()).append("\n");
            if (frame.getSourceEvidence() != null) {
                sb.append("源码证据: ").append(JSON.toJSONString(frame.getSourceEvidence())).append("\n");
            }
            if (isSameFrame(frame, omitBodyFrame)) {
                sb.append("（已取得代码见上方『审计代码』，完整性以范围证据为准，此处从略）\n");
            } else if (frame.getMethodBlock() != null && !frame.getMethodBlock().isEmpty()) {
                if (!frame.isFullCode()) {
                    sb.append("（以下为已取得片段，方法边界或交付范围尚未证明完整）\n");
                }
                sb.append(frame.getMethodBlock()).append("\n");
            } else if (frame.getCodeSource() == CallChainFrame.CodeSource.MISSING) {
                sb.append("（项目内未找到实现；method 请填完整签名: ")
                        .append(frame.getLogicalSignature()).append("）\n");
            } else {
                sb.append("（代码未嵌入本轮 prompt；需要时请 status=processing 且 method 填完整签名: ")
                        .append(frame.getLogicalSignature()).append("）\n");
            }
            sb.append("\n");
        }
        return sb.toString().trim();
    }

    private static boolean isSameFrame(CallChainFrame a, CallChainFrame b) {
        if (a == null || b == null) {
            return false;
        }
        if (a == b) {
            return true;
        }
        return a.getLogicalSignature() != null && a.getLogicalSignature().equals(b.getLogicalSignature());
    }

    public String buildSupplementCodeBlocks(CallChainFrame frame) {
        if (frame == null) {
            return "";
        }
        if (frame.getMethodBlock() == null || frame.getMethodBlock().isEmpty()) {
            return buildMissingNotice(frame);
        }
        return formatCodeBlocks(Collections.singletonList(
                CallChainFrame.builder()
                        .logicalSignature(frame.getLogicalSignature())
                        .normalizedSignature(frame.getNormalizedSignature())
                        .className(frame.getClassName())
                        .methodName(frame.getMethodName())
                        .file(frame.getFile())
                        .line(frame.getLine())
                        .role(frame.getRole())
                        .codeSource(frame.getCodeSource())
                        .fullCode(frame.isFullCode())
                        .codeExtent(frame.getCodeExtent())
                        .sourceEvidence(frame.getSourceEvidence())
                        .methodBlock(frame.getMethodBlock())
                        .index(frame.getIndex())
                        .build()));
    }

    public String buildMissingNotice(CallChainFrame frame) {
        if (frame == null) {
            return "";
        }
        return "【未在项目代码包中找到: " + frame.getLogicalSignature() + "】\n";
    }

    public void refreshPromptPayload(CallChainAuditContext ctx) {
        if (ctx == null || ctx.getChainFrames() == null) {
            return;
        }
        List<CallChainFrame> graded = applyCodeBudget(ctx.getChainFrames());
        ctx.setFrames(graded);
        CallChainFrame primaryFrame = pickPrimaryFrame(graded, ctx.getChainFrames());
        ctx.setCodeBlocks(formatCodeBlocks(graded, primaryFrame));
        ctx.setPrimaryCode(pickPrimaryCode(graded, ctx.getChainFrames()));
        ctx.setPromptCharCount(ctx.getCodeBlocks() != null ? ctx.getCodeBlocks().length() : 0);
        ctx.setContextTruncated(hasTruncatedFrame(graded));
    }

    private static boolean hasTruncatedFrame(List<CallChainFrame> frames) {
        if (frames == null) {
            return false;
        }
        for (CallChainFrame frame : frames) {
            if (frame != null && frame.getMethodBlock() != null
                    && frame.getMethodBlock().contains("// ... truncated")) {
                return true;
            }
        }
        return false;
    }

    /**
     * M-R2b：图邻域摘要（sink 的调用方 Top5 + 入口可达）。Neo4j 失败时返回 null，不阻断审计。
     *
     * <p>PHP / Go / Python 的方法都在同一张 Method 图里，三种语言共用；Java / C# 不走这张图，返回 null。
     * 调用方里剔除两类非业务节点：vendor 符号（{@code vendor} 标记，或逻辑 ID 落在 vendor/ 目录）与
     * 路由合成节点（{@code synthetic} 标记，{@code python-route:} / {@code go-route:} 前缀）——
     * 它们不是代码里的调用方，混进「调用方 Top5」会让模型去找不存在的源码。
     * {@code entryReach} 是 PHP 引擎（php-call-graph/v1）特有的入口可达投影；Go / Python 的入口在
     * v2 信封的链里，这里不重复汇总。
     */
    Map<String, Object> buildPhpGraphNeighborhood(VulnerabilityDTO vulnerability,
                                                  List<CallChainFrame> chainFrames,
                                                  String language) {
        if (!GRAPH_NEIGHBORHOOD_LANGUAGES.contains(language) || vulnerability == null) {
            return null;
        }
        try {
            String sinkLogicalId = resolveGraphSinkLogicalId(chainFrames, vulnerability, language);
            boolean php = AuditLanguageResolver.PHP.equals(language);
            String entrySummary = php ? summarizeEntryReach(vulnerability.getEntryReach()) : "";
            boolean hasEntry = StringUtils.hasText(entrySummary);
            List<String> callers = new ArrayList<String>();
            boolean hasNeo4j = false;
            if (phpGraphQueryService != null && vulnerability.getProjectId() != null
                    && StringUtils.hasText(sinkLogicalId)) {
                try {
                    List<Map<String, Object>> rows = phpGraphQueryService.queryNeighborhood(
                            vulnerability.getProjectId(), sinkLogicalId, 1, "in", true);
                    if (rows != null) {
                        for (Map<String, Object> row : rows) {
                            if (row == null) {
                                continue;
                            }
                            Object id = row.get("logicalId");
                            if (!(id instanceof String) || !StringUtils.hasText((String) id)) {
                                continue;
                            }
                            if (isNoiseNeighbor(row, (String) id)) {
                                continue;
                            }
                            String callerId = (String) id;
                            if (!callers.contains(callerId) && callers.size() < 5) {
                                callers.add(callerId);
                            }
                        }
                    }
                    hasNeo4j = !callers.isEmpty();
                } catch (RuntimeException ex) {
                    log.debug("PHP 图邻域查询失败，静默跳过: {}", ex.getMessage());
                }
            }
            if (!hasEntry && !hasNeo4j) {
                return null;
            }
            Map<String, Object> neighborhood = new LinkedHashMap<String, Object>();
            neighborhood.put("sinkLogicalId", sinkLogicalId != null ? sinkLogicalId : "");
            neighborhood.put("callers", callers);
            neighborhood.put("entryReachSummary", hasEntry ? entrySummary : "");
            String source;
            if (hasEntry && hasNeo4j) {
                source = "both";
            } else if (hasEntry) {
                source = "entryReach";
            } else {
                source = "neo4j";
            }
            neighborhood.put("source", source);
            return neighborhood;
        } catch (RuntimeException ex) {
            log.debug("PHP 图邻域填充失败，静默跳过: {}", ex.getMessage());
            return null;
        }
    }

    private static final Set<String> GRAPH_NEIGHBORHOOD_LANGUAGES = Collections.unmodifiableSet(
            new LinkedHashSet<>(Arrays.asList(
                    AuditLanguageResolver.PHP, AuditLanguageResolver.GO, AuditLanguageResolver.PYTHON)));

    /** 图邻域里不算「调用方」的节点：vendor 符号与路由合成节点。 */
    static boolean isNoiseNeighbor(Map<String, Object> row, String logicalId) {
        if (Boolean.TRUE.equals(row.get("vendor")) || Boolean.TRUE.equals(row.get("synthetic"))) {
            return true;
        }
        return logicalId.contains(":vendor/")
                || logicalId.contains("python-route:") || logicalId.contains("go-route:");
    }

    /** 链上最后一个属于该语言的帧即 sink（Go / Python 的 v2 信封里可能夹带外部 sink 帧）。 */
    private static String resolveGraphSinkLogicalId(List<CallChainFrame> chainFrames,
                                                    VulnerabilityDTO vulnerability, String language) {
        if (chainFrames != null) {
            for (int i = chainFrames.size() - 1; i >= 0; i--) {
                CallChainFrame frame = chainFrames.get(i);
                if (frame == null) {
                    continue;
                }
                String sig = frame.getLogicalSignature();
                if (belongsLanguage(sig, language)) {
                    return sig;
                }
            }
        }
        if (!AuditLanguageResolver.PHP.equals(language)) {
            return null;
        }
        List<Map<String, Object>> entryReach = vulnerability.getEntryReach();
        if (entryReach != null) {
            for (Map<String, Object> chain : entryReach) {
                if (chain == null) {
                    continue;
                }
                Object sink = chain.get("sinkLogicalId");
                if (sink instanceof String && StringUtils.hasText((String) sink)) {
                    return (String) sink;
                }
            }
        }
        return null;
    }

    private static boolean belongsLanguage(String signature, String language) {
        if (!StringUtils.hasText(signature)) {
            return false;
        }
        if (AuditLanguageResolver.PHP.equals(language)) {
            return AuditLanguageResolver.isPhpSignature(signature);
        }
        if (AuditLanguageResolver.GO.equals(language)) {
            return AuditLanguageResolver.isGoSignature(signature);
        }
        return AuditLanguageResolver.isPythonSignature(signature);
    }

    private static String summarizeEntryReach(List<Map<String, Object>> entryReach) {
        if (entryReach == null || entryReach.isEmpty()) {
            return "";
        }
        StringBuilder summary = new StringBuilder();
        int limit = Math.min(entryReach.size(), 8);
        for (int i = 0; i < limit; i++) {
            Map<String, Object> chain = entryReach.get(i);
            if (chain == null) {
                continue;
            }
            Object nodes = chain.get("nodes");
            Object entry = chain.get("entryLogicalId");
            if (summary.length() > 0) {
                summary.append("; ");
            }
            if (nodes instanceof List && !((List<?>) nodes).isEmpty()) {
                List<?> path = (List<?>) nodes;
                for (int n = 0; n < path.size(); n++) {
                    if (n > 0) {
                        summary.append(" -> ");
                    }
                    summary.append(String.valueOf(path.get(n)));
                }
            } else if (entry != null) {
                summary.append(String.valueOf(entry));
            }
        }
        return summary.toString();
    }

    CallChainFrame pickPrimaryFrame(List<CallChainFrame> graded, List<CallChainFrame> chainFrames) {
        if (graded != null) {
            for (int i = graded.size() - 1; i >= 0; i--) {
                CallChainFrame f = graded.get(i);
                if (f.getRole() == CallChainFrame.FrameRole.SINK
                        && f.isFullCode() && f.getMethodBlock() != null && !f.getMethodBlock().isEmpty()) {
                    return f;
                }
            }
            for (int i = graded.size() - 1; i >= 0; i--) {
                CallChainFrame f = graded.get(i);
                if (f.isFullCode() && f.getMethodBlock() != null && !f.getMethodBlock().isEmpty()) {
                    return f;
                }
            }
        }
        if (chainFrames != null && !chainFrames.isEmpty()) {
            CallChainFrame sink = chainFrames.get(chainFrames.size() - 1);
            if (sink.getMethodBlock() != null && !sink.getMethodBlock().isEmpty()) {
                return sink;
            }
        }
        return null;
    }

    private String pickPrimaryCode(List<CallChainFrame> graded, List<CallChainFrame> chainFrames) {
        CallChainFrame primary = pickPrimaryFrame(graded, chainFrames);
        if (primary != null) {
            return primary.getMethodBlock();
        }
        if (chainFrames != null && !chainFrames.isEmpty()) {
            return chainFrames.get(chainFrames.size() - 1).getLogicalSignature();
        }
        return "";
    }

    public String loadFullMethodBlock(String fileUuid, String logicalSignature) {
        try (ProjectArchiveSession session = openArchiveSession(fileUuid)) {
            return loadFullMethodBlock(session, logicalSignature);
        }
    }

    public String loadFullMethodBlock(ProjectArchiveSession session, String logicalSignature) {
        if (logicalSignature == null) {
            return null;
        }
        String block = resolveMethodBlockForNode(session, logicalSignature);
        if (block != null && !block.isEmpty()) {
            return block;
        }
        String normalized = CallChainSignatureNormalizer.normalize(logicalSignature);
        if (normalized != null && !normalized.equals(logicalSignature)) {
            return resolveMethodBlockForNode(session, normalized);
        }
        return null;
    }

    /**
     * 从 finding 的调用图包络里取出 worker 的方法边界事实：包络形态不一（v1 的 {@code workerGraph.nodes}、
     * 组会话挂在 {@code mapperCallerGraph.chains} 下的成员链、v2 的 {@code chains[].nodes}），这里不认形态，
     * 递归收集所有 {@code nodes} 列表里的 {@code sourceBoundary}（与 SourceMethodBoundary.fromFacts 同口径）。
     * 坏 JSON 或事实超限返回空表——只是拿不到回执，不影响窗口取码。
     */
    static List<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodBoundary> methodBoundariesOf(
            String callGraphJson) {
        if (callGraphJson == null || callGraphJson.trim().isEmpty()) {
            return Collections.emptyList();
        }
        try {
            Map<String, Object> root = JSON.parseObject(callGraphJson, Map.class);
            if (root == null) {
                return Collections.emptyList();
            }
            List<Object> nodeRows = new ArrayList<>();
            collectNodeRows(root, nodeRows, 0);
            if (nodeRows.isEmpty()) {
                return Collections.emptyList();
            }
            return com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodBoundary.fromFacts(
                    Collections.<String, Object>singletonMap("nodes", nodeRows));
        } catch (Exception e) {
            return Collections.emptyList();
        }
    }

    private static void collectNodeRows(Object value, List<Object> sink, int depth) {
        if (value == null || depth > 6) {
            return;
        }
        if (value instanceof Map) {
            Object nodes = ((Map<?, ?>) value).get("nodes");
            if (nodes instanceof List) {
                sink.addAll((List<?>) nodes);
            }
            for (Object child : ((Map<?, ?>) value).values()) {
                collectNodeRows(child, sink, depth + 1);
            }
        } else if (value instanceof List) {
            for (Object child : (List<?>) value) {
                collectNodeRows(child, sink, depth + 1);
            }
        }
    }

    public com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle loadMethodEvidence(
            ProjectArchiveSession session, CallChainFrame frame) {
        if (session == null || frame == null || !session.isZipReady()) return null;
        String requestedFile = frame.getFile();
        String ownerPath = frame.getClassName() == null ? null : frame.getClassName().split("\\$")[0].replace('.', '/') + ".java";
        List<String> candidates = new ArrayList<>();
        for (ProjectArchiveSession.EntrySummary entry : session.listEntrySummaries()) {
            if (entry.isDirectory()) continue;
            String name = entry.getName();
            if (requestedFile != null && (name.equals(requestedFile) || name.endsWith("/" + requestedFile))) candidates.add(name);
        }
        if (candidates.isEmpty() && (requestedFile == null || requestedFile.isEmpty()) && ownerPath != null) {
            for (ProjectArchiveSession.EntrySummary entry : session.listEntrySummaries()) {
                if (!entry.isDirectory() && (entry.getName().equals(ownerPath) || entry.getName().endsWith("/" + ownerPath))) {
                    candidates.add(entry.getName());
                }
            }
        }
        if (candidates.size() != 1) return null;
        Integer anchor = null;
        if (frame.getLine() != null && frame.getLine().matches("[1-9][0-9]{0,8}")) anchor = Integer.valueOf(frame.getLine());
        String method = frame.getMethodName() != null ? frame.getMethodName()
                : CallChainSignatureNormalizer.effectiveMethodName(frame.getLogicalSignature());
        com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle evidence =
                session.readEntryMethod(candidates.get(0), method, anchor, 24000);
        if (!isFound(evidence) && requestedFile != null && !requestedFile.endsWith(".java")) {
            // 脚本语言的帧名多为短名（PHP 的 total、Go 的 Save）。同一文件里两个类 / 两个接收者各有同名方法时，
            // 短名在边界事实上是歧义的，拿不到回执。logicalId 的限定段（CartService::total / Service.Save）
            // 与边界事实的 qualifiedName 同形，按它再找一次；仍找不到就保留第一次的结果，帧照旧按窗口取码。
            String qualified = qualifiedNameOf(frame.getLogicalSignature());
            if (qualified != null && !qualified.equals(method)) {
                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle byQualified =
                        session.readEntryMethod(candidates.get(0), qualified, anchor, 24000);
                if (isFound(byQualified)) evidence = byQualified;
            }
        }
        return evidence;
    }

    private static boolean isFound(com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle evidence) {
        return evidence != null && "FOUND".equals(evidence.getResolution());
    }

    /**
     * logicalId 里 {@code #} 之后、签名之前的限定段：{@code php:a.php#CartService::total} → {@code CartService::total}，
     * {@code python:m.py#OrderService.save} → {@code OrderService.save}，
     * {@code go:p#Service.Savefunc(ctx) error} → {@code Service.Save}（Go 的方法名与 func( 直接相连）。
     * 没有限定段的 ID 返回 null。
     */
    static String qualifiedNameOf(String logicalSignature) {
        if (logicalSignature == null) return null;
        int hash = logicalSignature.indexOf('#');
        if (hash < 0 || hash == logicalSignature.length() - 1) return null;
        String rest = logicalSignature.substring(hash + 1);
        int cut = rest.length();
        for (String stop : new String[]{"func(", " ", "(", "@", "#"}) {
            int at = rest.indexOf(stop);
            if (at >= 0 && at < cut) cut = at;
        }
        return cut == 0 ? null : rest.substring(0, cut);
    }

    private List<CallChainFrame> extractFramesFromArchiveLegacy(String fileUuid, List<String> stainClassTrack) {
        List<CallChainFrame> frames = new ArrayList<>();
        if (fileUuid == null || fileUuid.trim().isEmpty()) {
            return frames;
        }
        String filePath = Paths.get(uploadFilePath, fileUuid).toString();
        if (!ArchiveTypeUtil.isZipContainer(ArchiveTypeUtil.detectByFilename(fileUuid))) {
            return frames;
        }
        try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(Paths.get(filePath));
             ZipFile zipFile = ArchiveZips.open(handle.getEffectivePath().toFile())) {
            int index = 0;
            for (String sign : stainClassTrack) {
                String className = ProjectArchiveSession.classFqnFromSignature(sign);
                if (className == null) {
                    continue;
                }
                String classRelPath = className.replace('.', '/');

                ZipEntry zipEntry = ArchiveEntryUtils.findZipEntry(zipFile, classRelPath + ".class");
                boolean isJavaSource = false;
                if (zipEntry == null) {
                    zipEntry = ArchiveEntryUtils.findZipEntry(zipFile, classRelPath + ".java");
                    isJavaSource = (zipEntry != null);
                }

                String methodBlock = null;
                String resolvedClassName = className;
                if (zipEntry != null) {
                    try (java.io.InputStream inputStream = zipFile.getInputStream(zipEntry)) {
                        byte[] classBytes = ArchiveEntryUtils.readAllBytes(inputStream);
                        String fullCode = isJavaSource
                                ? new String(classBytes, StandardCharsets.UTF_8)
                                : FileUploadController.decompileClassFile(classBytes, className);
                        CodeParser.ParseResult parseResult = parser.parseSourceCode(fullCode);
                        resolvedClassName = parseResult.getClassName() != null ? parseResult.getClassName() : className;
                        methodBlock = matchMethodBlockWithAliases(parseResult, resolvedClassName, sign);
                    }
                }
                frames.add(CallChainFrame.builder()
                        .logicalSignature(sign)
                        .normalizedSignature(CallChainSignatureNormalizer.normalize(sign))
                        .className(resolvedClassName)
                        .methodName(CallChainSignatureNormalizer.effectiveMethodName(sign))
                        .fullCode(methodBlock != null && !methodBlock.isEmpty())
                        .methodBlock(methodBlock)
                        .index(index++)
                        .build());
            }
        } catch (Exception e) {
            log.warn("从代码包提取调用链帧失败: {}", e.getMessage());
        }
        return frames;
    }

    private String matchMethodBlockWithAliases(CodeParser.ParseResult parseResult, String className, String sign) {
        if (parseResult.getMethods() == null) {
            return null;
        }
        Map<String, String> blocks = new HashMap<>();
        String resolvedClassName = parseResult.getClassName() != null ? parseResult.getClassName() : className;
        String packageName = ProjectArchiveSession.extractPackageName(resolvedClassName);
        for (CodeParser.MethodInfo methodinfo : parseResult.getMethods()) {
            if (methodinfo.getMethodBlock() == null || methodinfo.getMethodBlock().isEmpty()) {
                continue;
            }
            for (String key : CallChainSignatureUtils.indexKeysForMethod(
                    resolvedClassName, methodinfo, packageName)) {
                blocks.put(key, methodinfo.getMethodBlock());
            }
            String primary = CallChainSignatureUtils.generateFullJvmKey(
                    resolvedClassName,
                    methodinfo.getName(),
                    paramTypesFromMethodInfo(methodinfo),
                    methodinfo.getReturnType());
            ProjectArchiveSession.registerConstructorAliases(blocks, resolvedClassName, methodinfo.getName(),
                    primary, methodinfo.getMethodBlock());
        }
        for (String key : CallChainSignatureUtils.allLookupKeys(sign)) {
            String block = blocks.get(key);
            if (block != null) {
                return block;
            }
        }
        return null;
    }

    private static List<String> paramTypesFromMethodInfo(CodeParser.MethodInfo methodinfo) {
        List<String> paramTypes = new ArrayList<>();
        if (methodinfo.getParameters() != null) {
            for (CodeParser.ParameterInfo p : methodinfo.getParameters()) {
                if (p != null && p.getType() != null) {
                    paramTypes.add(p.getType());
                }
            }
        }
        return paramTypes;
    }

    /** 调用图是否"薄"：无路径 或 主路径 ≤2 节点（sink 孤岛——无上游调用信息）。 */
    private boolean isThinChain(List<List<CallChainFrame>> pathFrames, List<CallChainFrame> controlFrames) {
        if (controlFrames == null || controlFrames.size() <= 1) {
            return true;
        }
        // 有路径但最短只有 1-2 个节点 → entry 到 sink 无中间传播
        int minNodes = Integer.MAX_VALUE;
        for (List<CallChainFrame> path : pathFrames) {
            minNodes = Math.min(minNodes, path.size());
        }
        return minNodes <= 2;
    }

    /**
     * 调用方上下文发现：在归档中搜索引用 finding 方法名的文件（排除自身文件），
     * 将匹配文件作为额外 CallChainFrame 注入 controlFrames——AI 从此能看到谁调用了
     * 该方法（如中间件调用 ParseToken），补齐污点源判定所需的上下游信息。
     */
    private void discoverCallerFrames(VulnerabilityDTO vulnerability,
                                        List<CallChainFrame> controlFrames,
                                        ProjectArchiveSession session) {
        String methodName = vulnerability.getMethodName();
        String selfFile = vulnerability.getFile();
        if (session == null) {
            return;
        }
        // ── 控制面文件预加载（2026-11-01）：认证类发现需要看到 SecurityConfig/Filter/Interceptor
        // 才能回答「鉴权存在于哪一层」——与轨道②的控制面提取同思路
        // TODO-222：改走 AuditParadigmRouting 单一事实源（原内联副本漏 INFORMATION_LEAK、
        // 且用更宽的 SENSITIVE_DATA 子串——清单漂移即此消）
        if (AuditParadigmRouting.isControlParadigm(vulnerability.getType())) {
            discoverControlPlaneFrames(controlFrames, session);
        }
        // ── 调用方文件发现（原有逻辑）──
        if (methodName == null || methodName.trim().isEmpty()) {
            return;
        }
        // 去掉闭包后缀：AuthRequired$closure → AuthRequired
        String baseName = methodName.contains("$") ? methodName.substring(0, methodName.indexOf('$')) : methodName;
        try {
            java.util.List<String> callerFiles = new ArrayList<>();
            java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = session.zipEntries();
            while (entries.hasMoreElements()) {
                java.util.zip.ZipEntry e = entries.nextElement();
                String name = e.getName();
                if (name.equals(selfFile) || !(name.endsWith(".go") || name.endsWith(".java") || name.endsWith(".js"))) {
                    continue;
                }
                String source = session.readEntryText(name, 32 * 1024);
                if (source != null && source.contains(baseName + "(")) {
                    callerFiles.add(name);
                }
                if (callerFiles.size() >= 3) break; // 最多 3 个调用方文件
            }
            for (String file : callerFiles) {
                String source = session.readEntryText(file, 16 * 1024);
                if (source == null) continue;
                controlFrames.add(CallChainFrame.builder()
                        .file(file)
                        .methodName("caller-context: " + file)
                        .methodBlock(source)
                        .role(CallChainFrame.FrameRole.INTERMEDIATE)
                        .codeSource(CallChainFrame.CodeSource.PROJECT)
                        .fullCode(true)
                        .index(controlFrames.size())
                        .build());
            }
            if (!callerFiles.isEmpty()) {
                log.info("[CallerContext] 为 {} 发现 {} 个调用方文件: {}",
                        methodName, callerFiles.size(), callerFiles);
            }
        } catch (Exception ex) {
            log.debug("[CallerContext] 调用方搜索失败（不阻断审计）: {}", ex.getMessage());
        }
    }

    /** 控制面关键词——用于识别 SecurityConfig/Filter/Interceptor 等文件 */
    private static final String[] CONTROL_PLANE_KEYWORDS = {
            "SecurityConfig", "WebSecurityConfigurerAdapter", "SecurityFilterChain",
            "HandlerInterceptor", "ContainerRequestFilter", "OncePerRequestFilter",
            "implements Filter", "@PreAuthorize", "@RolesAllowed", "addInterceptors",
            "permitAll", "hasRole", "hasAuthority", "antMatchers"
    };

    /**
     * 控制面文件预加载：在归档中搜索含安全配置关键词的文件，将其源码作为帧注入——
     * AI 从此能看到「鉴权存在于哪一层」的物理证据，而不需要猜。
     */
    private void discoverControlPlaneFrames(List<CallChainFrame> controlFrames,
                                              ProjectArchiveSession session) {
        try {
            java.util.List<String> controlFiles = new ArrayList<>();
            java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = session.zipEntries();
            while (entries.hasMoreElements()) {
                java.util.zip.ZipEntry e = entries.nextElement();
                String name = e.getName();
                if (!(name.endsWith(".java") || name.endsWith(".go") || name.endsWith(".xml"))) {
                    continue;
                }
                // 文件名匹配（快速）
                String baseName = name.substring(name.lastIndexOf('/') + 1);
                boolean nameMatch = baseName.contains("SecurityConfig") || baseName.contains("Interceptor")
                        || baseName.contains("Filter") || baseName.contains("WebConfig")
                        || baseName.contains("AuthConfig") || baseName.contains("SecurityConfiguration");
                if (nameMatch) {
                    controlFiles.add(name);
                    if (controlFiles.size() >= 3) break;
                    continue;
                }
                // 内容匹配（关键词扫描，仅 .java）
                if (name.endsWith(".java") && controlFiles.size() < 3) {
                    String source = session.readEntryText(name, 16 * 1024);
                    if (source != null) {
                        for (String kw : CONTROL_PLANE_KEYWORDS) {
                            if (source.contains(kw)) {
                                controlFiles.add(name);
                                break;
                            }
                        }
                    }
                }
                if (controlFiles.size() >= 3) break;
            }
            for (String file : controlFiles) {
                String source = session.readEntryText(file, 16 * 1024);
                if (source == null) continue;
                // 跳过已存在的同名帧
                boolean alreadyAdded = controlFrames.stream()
                        .anyMatch(f -> file.equals(f.getFile()));
                if (alreadyAdded) continue;
                controlFrames.add(CallChainFrame.builder()
                        .file(file)
                        .methodName("control-plane: " + file)
                        .methodBlock(source)
                        .role(CallChainFrame.FrameRole.INTERMEDIATE)
                        .codeSource(CallChainFrame.CodeSource.PROJECT)
                        .fullCode(true)
                        .index(controlFrames.size())
                        .build());
            }
            if (!controlFiles.isEmpty()) {
                log.info("[ControlPlane] 发现 {} 个控制面文件: {}", controlFiles.size(), controlFiles);
            }
        } catch (Exception ex) {
            log.debug("[ControlPlane] 控制面搜索失败（不阻断审计）: {}", ex.getMessage());
        }
    }

}
