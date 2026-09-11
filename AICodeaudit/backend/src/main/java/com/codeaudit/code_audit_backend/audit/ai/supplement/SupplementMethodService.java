package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainCodeExtractor;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.lang.MethodHintResolvers;
import com.codeaudit.code_audit_backend.audit.ai.codestore.SupplementSourceRouter;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 旁路补码服务：对等实现现网 Orchestrator 的按需取码逻辑，供新 Dify 路径 / HTTP API 使用。
 * <p>
 * 建设期<strong>不</strong>替换 {@code HitDefectAuditOrchestrator#resolveSupplementChunks}；
 * 默认批量审计仍走旧路径。
 */
@Service
@RequiredArgsConstructor
public class SupplementMethodService {

    public static final int MAX_METHODS_PER_ROUND = 8;

    static final String EMPTY_METHODS_GUIDANCE = AuditPromptDefaults.EMPTY_REQUESTED_METHODS_GUIDANCE;

    private final CallChainCodeExtractor callChainCodeExtractor;
    private final SupplementSourceRouter supplementSourceRouter;

    /**
     * 解析并取码。会就地更新 {@code request.alreadySupplemented}。
     */
    public SupplementMethodResult resolve(CallChainAuditContext ctx,
                                          ProjectArchiveSession archiveSession,
                                          SupplementMethodRequest request) {
        if (ctx == null || request == null) {
            return SupplementMethodResult.builder()
                    .ok(false)
                    .maxPerRound(MAX_METHODS_PER_ROUND)
                    .sentThisRound(0)
                    .totalSent(0)
                    .items(new ArrayList<>())
                    .build();
        }
        Set<String> supplemented = request.getAlreadySupplemented() != null
                ? request.getAlreadySupplemented()
                : new LinkedHashSet<>();
        request.setAlreadySupplemented(supplemented);

        List<String> hints = collectHints(request);
        if (hints.isEmpty()) {
            return SupplementMethodResult.guidanceOnly(EMPTY_METHODS_GUIDANCE);
        }

        List<SupplementMethodItem> items = new ArrayList<>();
        StringBuilder chunks = new StringBuilder();
        int processed = 0;
        int sentThisRound = 0;
        int alreadyProvided = 0;

        for (String methodHint : hints) {
            if (!StringUtils.hasText(methodHint)) {
                continue;
            }
            if (processed >= MAX_METHODS_PER_ROUND) {
                break;
            }
            processed++;
            String hint = methodHint.trim();

            AmbiguityCheck ambiguity = detectExactAmbiguity(ctx, hint);
            if (ambiguity.ambiguous) {
                items.add(SupplementMethodItem.builder()
                        .requested(hint)
                        .status(SupplementMethodStatus.AMBIGUOUS)
                        .message("签名匹配到多个候选，拒绝猜测: " + ambiguity.candidateCount)
                        .build());
                continue;
            }

            CallChainFrame frame = ctx.resolveFrameByMethodHint(hint);
            if (frame == null || frame.getLogicalSignature() == null) {
                SupplementMethodItem fallback = resolveViaArchiveFallback(
                        request.getProjectId(), archiveSession, hint, ctx, supplemented);
                items.add(fallback);
                if (fallback.getStatus() == SupplementMethodStatus.FOUND
                        && StringUtils.hasText(fallback.getChunk())) {
                    appendSupplementLine(chunks, fallback.getChunk());
                    sentThisRound++;
                }
                continue;
            }

            String sig = frame.getLogicalSignature();
            if (supplemented.contains(sig)) {
                alreadyProvided++;
                items.add(SupplementMethodItem.builder()
                        .requested(hint)
                        .resolvedSignature(sig)
                        .status(SupplementMethodStatus.ALREADY_SENT)
                        .message("本会话已补发过该方法")
                        .build());
                continue;
            }

            supplemented.add(sig);
            String fullBlock = frame.getMethodBlock();
            if (!StringUtils.hasText(fullBlock)) {
                // 内容库优先(docs/supplement-code-store-design.md §6.2):Router 为双链路唯一取码源,
                // 未启用/未导入/未命中时内部回退 ProjectArchiveSession,行为与直接调 extractor 一致
                fullBlock = supplementSourceRouter.loadMethodBlock(
                        request.getProjectId(), archiveSession, sig, frame.getClassName());
                if (!StringUtils.hasText(fullBlock) && frame.getNormalizedSignature() != null) {
                    fullBlock = supplementSourceRouter.loadMethodBlock(
                            request.getProjectId(), archiveSession, frame.getNormalizedSignature(),
                            frame.getClassName());
                }
            }

            if (StringUtils.hasText(fullBlock)) {
                ctx.applyMethodBlockToFrame(frame, fullBlock);
                callChainCodeExtractor.refreshPromptPayload(ctx);
                String chunk = callChainCodeExtractor.buildSupplementCodeBlocks(
                        CallChainFrame.builder()
                                .logicalSignature(frame.getLogicalSignature())
                                .normalizedSignature(frame.getNormalizedSignature())
                                .className(frame.getClassName())
                                .methodName(frame.getMethodName())
                                .file(frame.getFile())
                                .line(frame.getLine())
                                .role(frame.getRole())
                                .codeSource(CallChainFrame.CodeSource.PROJECT)
                                .fullCode(true)
                                .methodBlock(fullBlock)
                                .index(frame.getIndex())
                                .build());
                appendSupplementLine(chunks, chunk);
                sentThisRound++;
                items.add(SupplementMethodItem.builder()
                        .requested(hint)
                        .resolvedSignature(sig)
                        .status(SupplementMethodStatus.FOUND)
                        .message("已补充方法实现")
                        .chunk(chunk)
                        .build());
            } else {
                String missing = callChainCodeExtractor.buildMissingNotice(frame);
                appendSupplementLine(chunks, missing);
                items.add(SupplementMethodItem.builder()
                        .requested(hint)
                        .resolvedSignature(sig)
                        .status(SupplementMethodStatus.MISSING)
                        .message(StringUtils.hasText(missing) ? missing.trim()
                                : "未在项目代码包中找到方法实现")
                        .chunk(missing)
                        .build());
            }
        }

        if (chunks.length() == 0 && alreadyProvided > 0) {
            // 点名方法均已补发过：返回引导文案（保留 items 明细），让模型基于已有代码收束而不是拿到空补码
            return SupplementMethodResult.builder()
                    .ok(true)
                    .supplementText(AuditPromptDefaults.DUPLICATE_REQUESTED_METHODS_GUIDANCE)
                    .guidance(AuditPromptDefaults.DUPLICATE_REQUESTED_METHODS_GUIDANCE)
                    .items(items)
                    .maxPerRound(MAX_METHODS_PER_ROUND)
                    .sentThisRound(sentThisRound)
                    .totalSent(supplemented.size())
                    .build();
        }
        return SupplementMethodResult.builder()
                .ok(true)
                .supplementText(chunks.length() == 0 ? null : chunks.toString())
                .items(items)
                .maxPerRound(MAX_METHODS_PER_ROUND)
                .sentThisRound(sentThisRound)
                .totalSent(supplemented.size())
                .build();
    }

    static List<String> collectHints(SupplementMethodRequest request) {
        List<String> hints = new ArrayList<>();
        if (request.getRequestedMethods() != null) {
            for (String m : request.getRequestedMethods()) {
                if (StringUtils.hasText(m)) {
                    hints.add(m.trim());
                }
            }
        }
        if (hints.isEmpty() && StringUtils.hasText(request.getLegacyMethod())) {
            hints.add(request.getLegacyMethod().trim());
        }
        return hints;
    }

    private SupplementMethodItem resolveViaArchiveFallback(Long projectId,
                                                           ProjectArchiveSession archiveSession,
                                                           String methodHint,
                                                           CallChainAuditContext ctx,
                                                           Set<String> supplementedSignatures) {
        SupplementMethodItem xmlItem = resolveXmlResource(projectId, archiveSession, methodHint, supplementedSignatures);
        if (xmlItem != null) {
            return xmlItem;
        }
        // 脚本源文件(PHP/JS 家族)整文件回退:与 Orchestrator.loadScriptSourceSupplement 同序
        // (双链路纪律),先于 Go 包目录回退分流(looksLikeGoSourceHint 会认领一切含 '/' 的无签名串)
        SupplementMethodItem scriptItem = resolveScriptSource(projectId, archiveSession, methodHint, supplementedSignatures);
        if (scriptItem != null) {
            return scriptItem;
        }
        // Go 源文件/包目录回退:与 Orchestrator.loadGoSourceSupplement 同序(双链路纪律)
        SupplementMethodItem goItem = resolveGoSource(projectId, archiveSession, methodHint, supplementedSignatures);
        if (goItem != null) {
            return goItem;
        }
        SupplementMethodItem classItem = resolveClassSource(archiveSession, methodHint, supplementedSignatures);
        if (classItem != null) {
            return classItem;
        }
        String block = loadMethodBlockFromArchiveFallback(
                projectId, archiveSession, methodHint, ctx, supplementedSignatures);
        if (StringUtils.hasText(block)) {
            return SupplementMethodItem.builder()
                    .requested(methodHint)
                    .status(SupplementMethodStatus.FOUND)
                    .message("经归档回退取到方法实现")
                    .chunk(block)
                    .build();
        }
        // 证据闭包未命中帧：归档也无 → OUT_OF_CLOSURE（禁止当「不是漏洞」的未知）
        String msg = "【无法提供请求方法: " + methodHint + "；未在项目代码包中找到该方法的实现】";
        return SupplementMethodItem.builder()
                .requested(methodHint)
                .status(SupplementMethodStatus.OUT_OF_CLOSURE)
                .message(msg)
                .chunk(msg)
                .build();
    }

    private SupplementMethodItem resolveClassSource(ProjectArchiveSession archiveSession,
                                                    String classHint,
                                                    Set<String> supplementedSignatures) {
        if (archiveSession == null || !ProjectArchiveSession.looksLikeClassFqnHint(classHint)) {
            return null;
        }
        String classFqn = ProjectArchiveSession.normalizeClassFqnHint(classHint);
        String dedupeKey = "class:" + classFqn;
        if (supplementedSignatures != null && supplementedSignatures.contains(dedupeKey)) {
            return SupplementMethodItem.builder()
                    .requested(classHint)
                    .resolvedSignature(dedupeKey)
                    .status(SupplementMethodStatus.ALREADY_SENT)
                    .message("本会话已补发过该类源码")
                    .build();
        }
        ProjectArchiveSession.TextResourceResult resource = archiveSession.loadClassSource(classHint);
        if (resource == null || !StringUtils.hasText(resource.getContent())) {
            return null;
        }
        if (supplementedSignatures != null) {
            supplementedSignatures.add(dedupeKey);
        }
        String chunk = ProjectArchiveSession.formatClassSourceSupplementChunk(
                classFqn, resource.getEntryPath(), resource.getContent());
        return SupplementMethodItem.builder()
                .requested(classHint)
                .resolvedSignature(classFqn)
                .status(SupplementMethodStatus.FOUND)
                .message("已补充类完整源码")
                .chunk(chunk)
                .build();
    }

    private SupplementMethodItem resolveXmlResource(Long projectId,
                                                    ProjectArchiveSession archiveSession,
                                                    String pathHint,
                                                    Set<String> supplementedSignatures) {
        if (archiveSession == null || !ProjectArchiveSession.looksLikeXmlResourceHint(pathHint)) {
            return null;
        }
        String dedupeKey = "xml:" + pathHint.trim();
        if (supplementedSignatures != null && supplementedSignatures.contains(dedupeKey)) {
            return SupplementMethodItem.builder()
                    .requested(pathHint)
                    .resolvedSignature(dedupeKey)
                    .status(SupplementMethodStatus.ALREADY_SENT)
                    .message("本会话已补发过该 XML 资源")
                    .build();
        }
        // 内容库优先:精确路径命中直接取 blob(§6.2.1);未命中(含模糊路径)走归档
        String storeText = supplementSourceRouter.loadFileText(projectId, archiveSession, pathHint.trim());
        String resolvedEntryPath;
        String resolvedContent;
        if (storeText != null) {
            resolvedEntryPath = pathHint.trim();
            resolvedContent = storeText;
        } else {
            ProjectArchiveSession.TextResourceResult resource = archiveSession.loadXmlResource(pathHint);
            if (resource == null || !StringUtils.hasText(resource.getContent())) {
                return null;
            }
            resolvedEntryPath = resource.getEntryPath();
            resolvedContent = resource.getContent();
        }
        if (supplementedSignatures != null) {
            supplementedSignatures.add(dedupeKey);
            if (resolvedEntryPath != null) {
                supplementedSignatures.add("xml:" + resolvedEntryPath);
            }
        }
        String chunk = ProjectArchiveSession.formatXmlSupplementChunk(
                resolvedEntryPath, resolvedContent);
        return SupplementMethodItem.builder()
                .requested(pathHint)
                .resolvedSignature(resolvedEntryPath)
                .status(SupplementMethodStatus.FOUND)
                .message("已补充 XML 资源文件")
                .chunk(chunk)
                .build();
    }

    /** 脚本源文件(.php/.js/.ts 家族)整文件回退(与 resolveXmlResource 同构,双链路纪律)。 */
    private SupplementMethodItem resolveScriptSource(Long projectId,
                                                     ProjectArchiveSession archiveSession,
                                                     String pathHint,
                                                     Set<String> supplementedSignatures) {
        if (archiveSession == null || !ProjectArchiveSession.looksLikeScriptSourceHint(pathHint)) {
            return null;
        }
        String dedupeKey = "srcfile:" + pathHint.trim();
        if (supplementedSignatures != null && supplementedSignatures.contains(dedupeKey)) {
            return SupplementMethodItem.builder()
                    .requested(pathHint)
                    .resolvedSignature(dedupeKey)
                    .status(SupplementMethodStatus.ALREADY_SENT)
                    .message("本会话已补发过该源码文件")
                    .build();
        }
        // 内容库优先:精确路径命中直接取 blob(§6.2.1);未命中(含模糊路径)走归档
        String storeText = supplementSourceRouter.loadFileText(projectId, archiveSession, pathHint.trim());
        String resolvedEntryPath;
        String resolvedContent;
        if (storeText != null) {
            resolvedEntryPath = pathHint.trim();
            resolvedContent = storeText;
        } else {
            ProjectArchiveSession.TextResourceResult resource = archiveSession.loadScriptSourceResource(pathHint);
            if (resource == null || !StringUtils.hasText(resource.getContent())) {
                return null;
            }
            resolvedEntryPath = resource.getEntryPath();
            resolvedContent = resource.getContent();
        }
        if (supplementedSignatures != null) {
            supplementedSignatures.add(dedupeKey);
            if (resolvedEntryPath != null) {
                supplementedSignatures.add("srcfile:" + resolvedEntryPath);
            }
        }
        String chunk = ProjectArchiveSession.formatScriptSourceSupplementChunk(
                resolvedEntryPath, resolvedContent);
        return SupplementMethodItem.builder()
                .requested(pathHint)
                .resolvedSignature(resolvedEntryPath)
                .status(SupplementMethodStatus.FOUND)
                .message("已补充源码文件")
                .chunk(chunk)
                .build();
    }

    /** Go 源文件(.go/.tmpl)或包目录回退(与 resolveXmlResource 同构,双链路纪律)。 */
    private SupplementMethodItem resolveGoSource(Long projectId,
                                                 ProjectArchiveSession archiveSession,
                                                 String pathHint,
                                                 Set<String> supplementedSignatures) {
        if (archiveSession == null || !ProjectArchiveSession.looksLikeGoSourceHint(pathHint)) {
            return null;
        }
        String dedupeKey = "gosrc:" + pathHint.trim();
        if (supplementedSignatures != null && supplementedSignatures.contains(dedupeKey)) {
            return SupplementMethodItem.builder()
                    .requested(pathHint)
                    .resolvedSignature(dedupeKey)
                    .status(SupplementMethodStatus.ALREADY_SENT)
                    .message("本会话已补发过该 Go 源码")
                    .build();
        }
        // 内容库优先:单个 .go/.tmpl 文件精确路径命中;包目录聚合仍走归档(§6.2.1)
        String storeText = supplementSourceRouter.loadFileText(projectId, archiveSession, pathHint.trim());
        String resolvedEntryPath;
        String resolvedContent;
        if (storeText != null) {
            resolvedEntryPath = pathHint.trim();
            resolvedContent = storeText;
        } else {
            ProjectArchiveSession.TextResourceResult resource = archiveSession.loadGoSourceResource(pathHint);
            if (resource == null || !StringUtils.hasText(resource.getContent())) {
                return null;
            }
            resolvedEntryPath = resource.getEntryPath();
            resolvedContent = resource.getContent();
        }
        if (supplementedSignatures != null) {
            supplementedSignatures.add(dedupeKey);
            if (resolvedEntryPath != null) {
                supplementedSignatures.add("gosrc:" + resolvedEntryPath);
            }
        }
        String chunk = ProjectArchiveSession.formatGoSourceSupplementChunk(
                resolvedEntryPath, resolvedContent);
        return SupplementMethodItem.builder()
                .requested(pathHint)
                .resolvedSignature(resolvedEntryPath)
                .status(SupplementMethodStatus.FOUND)
                .message("已补充 Go 源码")
                .chunk(chunk)
                .build();
    }

    /**
     * @deprecated 保留给单测辅助；闭包判定以 resolveFrameByMethodHint 为准。
     */
    static boolean isHintPossiblyInClosure(CallChainAuditContext ctx, String hint) {
        return ctx != null && ctx.resolveFrameByMethodHint(hint) != null;
    }

    private AmbiguityCheck detectExactAmbiguity(CallChainAuditContext ctx, String hint) {
        List<CallChainFrame> search = new ArrayList<>();
        if (ctx.getChainFrames() != null) {
            search.addAll(ctx.getChainFrames());
        }
        if (ctx.getRelatedFrames() != null) {
            search.addAll(ctx.getRelatedFrames());
        }
        if (ctx.getFrames() != null) {
            search.addAll(ctx.getFrames());
        }
        int exact = 0;
        for (CallChainFrame frame : search) {
            if (frame == null) {
                continue;
            }
            if (signatureMatches(hint, frame.getLogicalSignature())
                    || signatureMatches(hint, frame.getNormalizedSignature())) {
                exact++;
            }
        }
        // 与 CallChainAuditContext 一致：多 exact 时旧逻辑取最后一个；
        // 新路径对「完全相同签名重复帧」仍允许 resolve；仅当不同签名都精确匹配时判 AMBIGUOUS。
        Set<String> distinct = new LinkedHashSet<>();
        for (CallChainFrame frame : search) {
            if (frame == null) {
                continue;
            }
            if (signatureMatches(hint, frame.getLogicalSignature())
                    || signatureMatches(hint, frame.getNormalizedSignature())) {
                String sig = frame.getLogicalSignature() != null
                        ? frame.getLogicalSignature() : frame.getNormalizedSignature();
                if (sig != null) {
                    distinct.add(sig);
                }
            }
        }
        if (distinct.size() > 1) {
            return new AmbiguityCheck(true, distinct.size());
        }
        return new AmbiguityCheck(false, exact);
    }

    private static boolean signatureMatches(String hint, String signature) {
        if (!StringUtils.hasText(hint) || !StringUtils.hasText(signature)) {
            return false;
        }
        String h = hint.trim();
        String s = signature.trim();
        return h.equals(s) || s.endsWith(h) || h.endsWith(s);
    }

    private String loadMethodBlockFromArchiveFallback(Long projectId,
                                                      ProjectArchiveSession archiveSession,
                                                      String methodHint,
                                                      CallChainAuditContext ctx,
                                                      Set<String> supplementedSignatures) {
        if (archiveSession == null || !StringUtils.hasText(methodHint)) {
            return null;
        }
        String hint = methodHint.trim();
        List<String> candidates = buildFallbackSignatureCandidates(hint, ctx);
        String declarationOnly = null;
        String declarationOnlyLabel = null;
        for (String candidate : candidates) {
            if (!StringUtils.hasText(candidate)) {
                continue;
            }
            if (supplementedSignatures.contains(candidate)) {
                continue;
            }
            String block = supplementSourceRouter.loadMethodBlock(projectId, archiveSession, candidate);
            if (StringUtils.hasText(block)) {
                supplementedSignatures.add(candidate);
                String label = candidate.equals(hint) ? hint : hint + " → " + candidate;
                String fence = ctx != null ? ctx.supplementFence() : "java";
                if (block.indexOf('{') >= 0) {
                    return "### 补充方法实现: " + label + "\n```" + fence + "\n" + block + "\n```";
                }
                if (declarationOnly == null) {
                    declarationOnly = block;
                    declarationOnlyLabel = label;
                }
            }
        }
        if (declarationOnly != null) {
            // 只命中接口/抽象声明（无方法体）：附带引导，避免模型把声明当实现再原样索要一轮
            String declFence = ctx != null ? ctx.supplementFence() : "java";
            return "### 补充方法实现: " + declarationOnlyLabel + "\n```" + declFence + "\n" + declarationOnly
                    + "\n```\n【注意：上述为接口/抽象方法声明（无方法体）。请改点名其实现类方法"
                    + "（如 XxxImpl.同名方法），勿重复请求该接口签名】";
        }
        return null;
    }

    /**
     * 与 Orchestrator 同序派生候选签名，经 {@link MethodHintResolvers} 双链路共享。
     */
    static List<String> buildFallbackSignatureCandidates(String hint, CallChainAuditContext ctx) {
        return MethodHintResolvers.fallbackCandidates(hint, ctx);
    }

    static void appendSupplementLine(StringBuilder target, String chunk) {
        if (target == null || !StringUtils.hasText(chunk)) {
            return;
        }
        if (target.length() > 0) {
            target.append("\n\n");
        }
        target.append(chunk);
    }

    /** 与 ProjectArchiveSession.classFqnFromSignature 对等（避免跨包访问包内方法）。 */
    static String classFqnFromSignature(String sig) {
        if (sig == null || !sig.contains(".")) {
            return null;
        }
        int lastDot = sig.lastIndexOf('.');
        int paren = sig.indexOf('(');
        if (paren > lastDot) {
            return sig.substring(0, lastDot);
        }
        return null;
    }

    private static final class AmbiguityCheck {
        final boolean ambiguous;
        final int candidateCount;

        AmbiguityCheck(boolean ambiguous, int candidateCount) {
            this.ambiguous = ambiguous;
            this.candidateCount = candidateCount;
        }
    }
}
