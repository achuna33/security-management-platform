package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.controller.FileUploadController;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveTypeUtil;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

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

    public ProjectArchiveSession openArchiveSession(String fileUuid) {
        return ProjectArchiveSession.open(uploadFilePath, fileUuid, parser);
    }

    private final CodeParser parser = new DefaultCodeParser();

    public CallChainAuditContext buildContext(VulnerabilityDTO vulnerability, String fileUuid) {
        try (ProjectArchiveSession session = openArchiveSession(fileUuid)) {
            return buildContext(vulnerability, session);
        }
    }

    public CallChainAuditContext buildContext(VulnerabilityDTO vulnerability, ProjectArchiveSession session) {
        if (vulnerability == null || vulnerability.getCallGraph() == null
                || vulnerability.getCallGraph().trim().isEmpty()) {
            return null;
        }
        try {
            List<CallChainNode> nodes = parseCallChainNodes(vulnerability.getCallGraph());
            if (nodes == null || nodes.isEmpty()) {
                return null;
            }

            List<CallChainFrame> chainFrames = resolveChainFrames(nodes, session);
            if (chainFrames.isEmpty()) {
                return null;
            }

            String stack = formatStackDetail(chainFrames);
            String type = buildTypeLabel(vulnerability);
            String rulePattern = vulnerability.getSlink() != null ? vulnerability.getSlink() : "";
            String slink = formatSinkLabel(chainFrames, vulnerability);

            List<CallChainFrame> graded = applyCodeBudget(chainFrames);
            String codeBlocks = formatCodeBlocks(graded);
            String primaryCode = pickPrimaryCode(graded, chainFrames);

            int withCode = 0;
            for (CallChainFrame f : chainFrames) {
                if (f.getMethodBlock() != null && !f.getMethodBlock().isEmpty()) {
                    withCode++;
                }
            }
            log.info("构建调用链上下文 defectId={} frames={} withCode={} promptChars={}",
                    vulnerability.getId(), chainFrames.size(), withCode, codeBlocks.length());

            return CallChainAuditContext.builder()
                    .defectId(vulnerability.getId())
                    .type(type)
                    .slink(slink)
                    .rulePattern(rulePattern)
                    .stack(stack)
                    .chainFrames(chainFrames)
                    .frames(graded)
                    .primaryCode(primaryCode)
                    .codeBlocks(codeBlocks)
                    .promptCharCount(codeBlocks.length())
                    .build();
        } catch (Exception e) {
            log.warn("构建调用链上下文失败 defectId={}: {}", vulnerability.getId(), e.getMessage());
            return null;
        }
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

    private List<CallChainFrame> resolveChainFrames(List<CallChainNode> nodes, ProjectArchiveSession session) {
        List<CallChainFrame> frames = new ArrayList<>();
        for (CallChainNode node : nodes) {
            String block = resolveMethodBlockForNode(session, node.getLogicalSignature());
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

    private String resolveMethodBlockForNode(ProjectArchiveSession session, String logicalSignature) {
        if (logicalSignature == null) {
            return null;
        }
        if (session != null && session.isZipReady()) {
            return session.resolveMethodBlock(logicalSignature).getMethodBlock();
        }
        List<CallChainFrame> legacy = extractFramesFromArchiveLegacy(
                session != null ? session.getFileUuid() : null,
                Collections.singletonList(logicalSignature));
        if (legacy.isEmpty()) {
            return null;
        }
        return legacy.get(0).getMethodBlock();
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
            CallChainFrame sink = chainFrames.get(chainFrames.size() - 1);
            String loc = formatLocation(sink);
            String cm = sink.getClassName() != null && sink.getMethodName() != null
                    ? sink.getClassName() + "." + sink.getMethodName() : sink.getLogicalSignature();
            if (loc != null && !loc.isEmpty()) {
                return cm + " @ " + loc;
            }
            return cm != null ? cm : "";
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
        sb.append("## 调用链（共 ").append(frames.size()).append(" 帧）\n");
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
                if (includeFull.contains(j) && result.get(j).isFullCode()) {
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
                    .fullCode(true)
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
                    .fullCode(true)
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
            if (frame.isFullCode() && frame.getMethodBlock() != null && !frame.getMethodBlock().isEmpty()) {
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
                        .fullCode(true)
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
        ctx.setCodeBlocks(formatCodeBlocks(graded));
        ctx.setPrimaryCode(pickPrimaryCode(graded, ctx.getChainFrames()));
        ctx.setPromptCharCount(ctx.getCodeBlocks() != null ? ctx.getCodeBlocks().length() : 0);
    }

    private String pickPrimaryCode(List<CallChainFrame> graded, List<CallChainFrame> chainFrames) {
        if (graded != null) {
            for (int i = graded.size() - 1; i >= 0; i--) {
                CallChainFrame f = graded.get(i);
                if (f.getRole() == CallChainFrame.FrameRole.SINK
                        && f.isFullCode() && f.getMethodBlock() != null && !f.getMethodBlock().isEmpty()) {
                    return f.getMethodBlock();
                }
            }
            for (int i = graded.size() - 1; i >= 0; i--) {
                CallChainFrame f = graded.get(i);
                if (f.isFullCode() && f.getMethodBlock() != null && !f.getMethodBlock().isEmpty()) {
                    return f.getMethodBlock();
                }
            }
        }
        if (chainFrames != null && !chainFrames.isEmpty()) {
            CallChainFrame sink = chainFrames.get(chainFrames.size() - 1);
            if (sink.getMethodBlock() != null && !sink.getMethodBlock().isEmpty()) {
                return sink.getMethodBlock();
            }
            return sink.getLogicalSignature();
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
             ZipFile zipFile = new ZipFile(handle.getEffectivePath().toFile())) {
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
}
