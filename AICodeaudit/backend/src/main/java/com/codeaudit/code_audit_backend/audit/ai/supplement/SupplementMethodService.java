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
 * 进程内按需补码服务。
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
        java.util.Map<String, Integer> stats = new java.util.LinkedHashMap<>();
        stats.put("requested", hints.size());

        int classQuota = 0;
        for (String methodHint : hints) {
            if (!StringUtils.hasText(methodHint)) {
                continue;
            }
            // TODO-121 S4：整文件回传（类 FQN/资源路径/脚本/Go 源）不占 8 方法配额，单列 slot 每轮 ≤2
            boolean wholeFileHint = ProjectArchiveSession.looksLikeClassFqnHint(methodHint)
                    || ProjectArchiveSession.looksLikeXmlResourceHint(methodHint)
                    || ProjectArchiveSession.looksLikeScriptSourceHint(methodHint)
                    || ProjectArchiveSession.looksLikeGoSourceHint(methodHint);
            if (wholeFileHint ? classQuota >= 2 : processed >= MAX_METHODS_PER_ROUND) {
                // G12（2026-11-05 残行总结）：配额满时明示而非沉默——残行证词
                // 「候选类连续两轮列入 requested_methods 但未回传且未被声明不存在」的根因
                // 即此静默 break 被模型误读为「代码包中不存在」。
                appendSupplementLine(chunks, "【本轮补码配额已满：剩余请求未处理，"
                        + "请下一轮继续点名重试（并非项目代码包中不存在）】");
                break;
            }
            if (wholeFileHint) {
                classQuota++;
            } else {
                processed++;
            }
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
                // TODO-129：ALREADY_SENT（去重）也携带 chunk（如实告知已回传）——必须送达模型，
                // 否则轮次沉默会被误读为「代码包中不存在」
                if (StringUtils.hasText(fallback.getChunk())
                        && (fallback.getStatus() == SupplementMethodStatus.FOUND
                            || fallback.getStatus() == SupplementMethodStatus.ALREADY_SENT)) {
                    appendSupplementLine(chunks, fallback.getChunk());
                    if (fallback.getStatus() == SupplementMethodStatus.FOUND) {
                        sentThisRound++;
                    }
                }
                continue;
            }

            String sig = frame.getLogicalSignature();
            // G2（2026-11-04 复核批量排查）：去重只在「真实送达过代码块」时生效——
            // 旧逻辑在取码前就记账，首轮 MISSING（如 python 帧方法体为空）后签名被永久拉黑，
            // 后续请求全部 ALREADY_SENT 且不带块（P115 全部复核的「补码死锁」形态）。
            if (supplemented.contains(sig) && frame.isFullCode() && StringUtils.hasText(frame.getMethodBlock())) {
                alreadyProvided++;
                // TODO-129 同款：ALREADY_SENT 也重发既有块，防轮次沉默被误读为「代码包中不存在」
                String reChunk = callChainCodeExtractor.buildSupplementCodeBlocks(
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
                                .codeExtent(frame.getCodeExtent())
                                .sourceEvidence(frame.getSourceEvidence())
                                .methodBlock(frame.getMethodBlock())
                                .index(frame.getIndex())
                                .build());
                appendSupplementLine(chunks, reChunk);
                items.add(SupplementMethodItem.builder()
                        .requested(hint)
                        .resolvedSignature(sig)
                        .status(SupplementMethodStatus.ALREADY_SENT)
                        .sourceEvidence(frame.getSourceEvidence())
                        .message("本会话已补发过该方法（重发既有块）")
                        .chunk(reChunk)
                        .build());
                continue;
            }

            String fullBlock = frame.isFullCode() ? frame.getMethodBlock() : null;
            com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle evidence = fullBlock == null ? null : frame.getSourceEvidence();
            if (!StringUtils.hasText(fullBlock)) {
                evidence = supplementSourceRouter.loadMethodEvidence(request.getProjectId(), archiveSession, frame);
                if (evidence != null) fullBlock = evidence.getContent();
            }
            if (!StringUtils.hasText(fullBlock) && evidence == null) {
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

            if (!StringUtils.hasText(fullBlock) && StringUtils.hasText(frame.getMethodBlock())) {
                fullBlock = frame.getMethodBlock();
                evidence = com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle
                        .unverifiedContent(archiveSession == null ? null : archiveSession.getFileUuid(), frame.getFile(), fullBlock);
            }
            if (StringUtils.hasText(fullBlock)) {
                // 只有成功送达才记账（G2：MISSING 不再占用去重名额，下轮可重试）
                supplemented.add(sig);
                if (evidence == null) evidence = com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle
                        .unverifiedContent(archiveSession == null ? null : archiveSession.getFileUuid(), frame.getFile(), fullBlock);
                evidence.setContent(fullBlock);
                ctx.applyMethodEvidenceToFrame(frame, evidence);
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
                                .codeExtent(frame.getCodeExtent())
                                .sourceEvidence(frame.getSourceEvidence())
                                .methodBlock(fullBlock)
                                .index(frame.getIndex())
                                .build());
                appendSupplementLine(chunks, chunk);
                sentThisRound++;
                items.add(SupplementMethodItem.builder()
                        .requested(hint)
                        .resolvedSignature(sig)
                        .status(SupplementMethodStatus.FOUND)
                        .sourceEvidence(frame.getSourceEvidence())
                        .message(frame.isFullCode() ? "已补充边界及交付均完整的方法" : "已补充代码片段，完整性尚未证明")
                        .chunk(chunk)
                        .build());
            } else {
                // 帧取码没拿到正文（文件超限、名字不是具名声明等）：按帧的逻辑签名走一次按名查定义，
                // 定义索引的单文件上限比整文件补码通道大，可救回一部分超限文件
                DefinitionLookupService.Outcome definition = DefinitionLookupService.lookup(
                        archiveSession, ctx.getLanguage(), frame.getLogicalSignature(), supplemented);
                if (definition.hasChunk()) {
                    appendSupplementLine(chunks, definition.getChunk());
                    boolean found = definition.getStatus() == DefinitionLookupService.Status.FOUND;
                    if (found) {
                        sentThisRound++;
                    }
                    items.add(definitionItem(hint, frame.getLogicalSignature(), definition));
                    continue;
                }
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

        // TODO-121 S5a：按解析结果状态累积命中分类
        for (SupplementMethodItem item : items) {
            String key;
            if (item.getStatus() == SupplementMethodStatus.FOUND) {
                String sig = item.getResolvedSignature() != null ? item.getResolvedSignature() : "";
                String msg = item.getMessage() != null ? item.getMessage() : "";
                if (sig.startsWith("fuzzy:") || msg.contains("模糊命中（唯一")) {
                    key = "fuzzyHit";
                } else if (msg.contains("多候选")) {
                    key = "candidates";
                } else if (sig.startsWith("class:") || msg.contains("类源码")) {
                    key = "classHit";
                } else {
                    key = "methodHit";
                }
            } else if (item.getStatus() == SupplementMethodStatus.OUT_OF_CLOSURE
                    || item.getStatus() == SupplementMethodStatus.MISSING) {
                key = "miss";
            } else {
                continue;
            }
            stats.merge(key, 1, Integer::sum);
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
                    .stats(stats)
                    .build();
        }
        return SupplementMethodResult.builder()
                .ok(true)
                .supplementText(chunks.length() == 0 ? null : chunks.toString())
                .items(items)
                .maxPerRound(MAX_METHODS_PER_ROUND)
                .sentThisRound(sentThisRound)
                .totalSent(supplemented.size())
                .stats(stats)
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
        // 链外按名字查定义（PHP / Python / Go 的函数 / 方法 / 类）：精确签名候选都未命中时，
        // 按 hint 里的名字去归档源码的定义索引里找。先于类名 basename 模糊回退——它更精确，
        // 且 basename 索引只认 .class/.java/.cs/.php 的类名，对函数名和 .py/.go 里的类都不覆盖
        DefinitionLookupService.Outcome definition = DefinitionLookupService.lookup(
                archiveSession, ctx != null ? ctx.getLanguage() : null, methodHint, supplementedSignatures);
        SupplementMethodItem definitionHit = definitionItem(methodHint, null, definition);
        if (definitionHit != null) {
            return definitionHit;
        }
        // TODO-121 S1/S2：精确链全部未命中 → 按类名 basename 模糊回退（模型猜错包路径的纠正）
        SupplementMethodItem fuzzyItem = resolveViaClassBasename(archiveSession, methodHint, supplementedSignatures);
        if (fuzzyItem != null) {
            return fuzzyItem;
        }
        // 证据闭包未命中帧：归档也无 → OUT_OF_CLOSURE（禁止当「不是漏洞」的未知）
        // TODO-121 S3：零命中时附相近类名候选，把模型从盲猜变定向重试
        String near = nearClassCandidatesGuidance(archiveSession, methodHint);
        // 「找不到」的口径：PHP / Python / Go 的定义按名字查过——只有索引完整且无同名定义才明说不存在，
        // 否则保持「未定位到，不据此推定」（见 DefinitionLookupService.notFoundNotice）
        String definitionNotice = DefinitionLookupService.notFoundNotice(methodHint, definition, near);
        if (definitionNotice != null) {
            return SupplementMethodItem.builder()
                    .requested(methodHint)
                    .status(SupplementMethodStatus.OUT_OF_CLOSURE)
                    .message(definitionNotice)
                    .chunk(definitionNotice)
                    .build();
        }
        String lookupLimitation = near.isEmpty() && archiveSession != null && archiveSession.isZipReady()
                ? "；本次条目检索未定位到该请求，仍需核实其他命名、生成代码或外部策略；不据此推定适用控制"
                : "";
        String msg = "【无法提供请求方法: " + methodHint + "；未在项目代码包中找到该方法的实现" + lookupLimitation + "】"
                + (near.isEmpty() ? "" : "\n" + near);
        return SupplementMethodItem.builder()
                .requested(methodHint)
                .status(SupplementMethodStatus.OUT_OF_CLOSURE)
                .message(msg)
                .chunk(msg)
                .build();
    }

    /** 按名查定义的结果转补码项；没有可发的块（未找到 / 未检索 / 不适用）返回 null，交后续回退。 */
    private static SupplementMethodItem definitionItem(String methodHint, String frameSignature,
                                                      DefinitionLookupService.Outcome outcome) {
        if (outcome == null || !outcome.hasChunk()) {
            return null;
        }
        SupplementMethodStatus status;
        String message;
        switch (outcome.getStatus()) {
            case FOUND:
                status = SupplementMethodStatus.FOUND;
                message = "按名字定位到定义: " + outcome.getLocation();
                break;
            case ALREADY_SENT:
                status = SupplementMethodStatus.ALREADY_SENT;
                message = "该定义本会话已补发过（重发既有块）";
                break;
            case CANDIDATES:
                status = SupplementMethodStatus.FOUND;
                message = "同名定义（多候选）";
                break;
            default:
                status = SupplementMethodStatus.MISSING;
                message = "已定位定义位置，但正文不可读";
                break;
        }
        return SupplementMethodItem.builder()
                .requested(methodHint)
                .resolvedSignature(outcome.getDedupeKey() != null ? outcome.getDedupeKey()
                        : frameSignature != null ? frameSignature : "def:" + methodHint)
                .status(status)
                .message(message)
                .chunk(outcome.getChunk())
                .build();
    }

    /** TODO-121 S1 每轮模糊回退的候选上限（双链路共用）。 */
    public static final int FUZZY_MAX_CANDIDATES = 5;

    /**
     * TODO-129：去重命中 ≠ 不存在——如实告知已回传（双链路共用文案）。
     * 防止模型把「已补过」误读为「项目代码包中不存在」而否证正确调查方向
     * （AVUL-SAST-00016209 三审实测：SysBaseApiImpl 假设被错误否证）。
     */
    public static String alreadySentByClassBasenameGuidance(String methodHint, String simpleName) {
        return "【请求 " + methodHint + " 未重复回传：类 " + simpleName
                + " 的完整源码本会话此前已按类名模糊命中回传（见前文「补充类源码」块），"
                + "其中已包含其方法实现，请直接引用前文内容分析；"
                + "如需其他类或特定重载，请以完整签名（从调用栈「签名:」行原样复制）重新点名】";
    }

    /** TODO-129：类 FQN 精确命中的去重告知（双链路共用文案，语义同上）。 */
    public static String alreadySentClassFqnGuidance(String classHint) {
        return "【请求 " + classHint + " 未重复回传：该类完整源码本会话此前已补发"
                + "（见前文「补充类源码」块），请直接引用前文内容分析；"
                + "如需其他类或特定方法，请以完整签名重新点名】";
    }

    /**
     * TODO-121 S1/S2：按类名 basename 模糊回退。唯一命中 → 整类回传并标注位置修正
     * （告知正确 entryPath/FQN，模型后续按此引用）；多命中 → 回候选清单让模型定向再选；
     * 零命中/不可用 → 返回 null 走 OUT_OF_CLOSURE。
     */
    private SupplementMethodItem resolveViaClassBasename(ProjectArchiveSession archiveSession,
                                                         String methodHint,
                                                         Set<String> supplementedSignatures) {
        String simpleName = classSimpleNameFromHint(methodHint);
        if (archiveSession == null || simpleName == null) {
            return null;
        }
        String dedupeKey = "fuzzy:" + simpleName;
        if (supplementedSignatures != null && supplementedSignatures.contains(dedupeKey)) {
            // TODO-129：去重命中 ≠ 不存在——如实告知已回传（见 alreadySentByClassBasenameGuidance）
            String msg = alreadySentByClassBasenameGuidance(methodHint, simpleName);
            return SupplementMethodItem.builder()
                    .requested(methodHint)
                    .resolvedSignature(dedupeKey)
                    .status(SupplementMethodStatus.ALREADY_SENT)
                    .message("该类已按模糊命中整类回传过（去重）")
                    .chunk(msg)
                    .build();
        }
        List<String> entries = archiveSession.fuzzyFindClassSourceEntries(simpleName, FUZZY_MAX_CANDIDATES);
        if (entries.isEmpty()) {
            return null;
        }
        if (supplementedSignatures != null) {
            supplementedSignatures.add(dedupeKey);
        }
        if (entries.size() == 1) {
            ProjectArchiveSession.TextResourceResult resource =
                    archiveSession.loadClassSourceByEntry(entries.get(0));
            if (resource == null || !StringUtils.hasText(resource.getContent())) {
                return null;
            }
            if (supplementedSignatures != null) {
                // G20（TODO-198）：唯一命中整类回传 = 代码已送达（fuzzy: 是去重键，
                // 多候选也记账，不作送达信号；与 Orchestrator.loadClassBasenameSupplement 同语义）
                supplementedSignatures.add("fuzzycode:" + simpleName);
            }
            String correctedFqn = fqnFromEntry(resource.getEntryPath());
            String chunk = "【位置修正】请求 " + methodHint + " 未按精确路径命中；按类名 " + simpleName
                    + " 定位于 " + resource.getEntryPath() + "（后续请按此路径/FQN 引用）\n"
                    + ProjectArchiveSession.formatClassSourceSupplementChunk(
                            correctedFqn, resource.getEntryPath(), resource.getContent());
            return SupplementMethodItem.builder()
                    .requested(methodHint)
                    .resolvedSignature(dedupeKey)
                    .status(SupplementMethodStatus.FOUND)
                    .message("类名模糊命中（唯一）：" + resource.getEntryPath())
                    .chunk(chunk)
                    .build();
        }
        StringBuilder candidates = new StringBuilder("【候选类】请求 ").append(methodHint)
                .append(" 按类名 ").append(simpleName)
                .append(" 命中多个条目，请指明其一（完整路径，或从调用栈「签名:」行原样复制）：");
        for (String p : entries) {
            candidates.append("\n- ").append(p);
        }
        return SupplementMethodItem.builder()
                .requested(methodHint)
                .resolvedSignature(dedupeKey)
                .status(SupplementMethodStatus.FOUND)
                .message("类名模糊命中（多候选 " + entries.size() + "）")
                .chunk(candidates.toString())
                .build();
    }

    /**
     * TODO-121 S1/S2：从任意形态 hint（类 FQN / 源码文件路径 / 方法签名）提取类 simple name。
     * 方法形态 {@code a.b.C.m} 取类段 C（末段小写开头视为方法名）；提取不出或非大写开头返回 null。
     */
    public static String classSimpleNameFromHint(String hint) {
        if (hint == null) {
            return null;
        }
        String h = hint.trim();
        if (h.isEmpty()) {
            return null;
        }
        int paren = h.indexOf('(');
        if (paren > 0) {
            h = h.substring(0, paren);
        }
        String lastSegment;
        int slash = Math.max(h.lastIndexOf('/'), h.lastIndexOf('\\'));
        if (slash >= 0) {
            lastSegment = h.substring(slash + 1);
        } else {
            String[] parts = h.split("\\.");
            lastSegment = parts[parts.length - 1];
            if (!startsWithUpper(lastSegment) && parts.length >= 2) {
                lastSegment = parts[parts.length - 2];
            }
        }
        int dot = lastSegment.lastIndexOf('.');
        if (dot >= 0) {
            lastSegment = lastSegment.substring(0, dot);
        }
        return startsWithUpper(lastSegment) ? lastSegment : null;
    }

    private static boolean startsWithUpper(String s) {
        return s != null && !s.isEmpty() && Character.isUpperCase(s.charAt(0));
    }

    /** 由条目路径推断类 FQN（识别 src/main/java、src/test/java 包根；推不出时退化为 basename）。 */
    public static String fqnFromEntry(String entryPath) {
        if (entryPath == null) {
            return null;
        }
        String n = entryPath;
        String packageRoot = null;
        for (String marker : new String[]{"src/main/java/", "src/test/java/"}) {
            int i = n.indexOf(marker);
            if (i >= 0) {
                packageRoot = n.substring(i + marker.length());
                break;
            }
        }
        if (packageRoot != null) {
            // 标准 maven 布局：包根之后即包路径，整体转点号得到完整 FQN
            String fqn = packageRoot.replace('\\', '/');
            if (fqn.endsWith(".java")) {
                fqn = fqn.substring(0, fqn.length() - ".java".length());
            } else if (fqn.endsWith(".class")) {
                fqn = fqn.substring(0, fqn.length() - ".class".length());
            }
            return fqn.replace('/', '.');
        }
        // 无包根标记：退化为 basename 作展示标签（完整路径已在 chunk 头部给出）
        int slash = Math.max(n.lastIndexOf('/'), n.lastIndexOf('\\'));
        if (slash >= 0) {
            n = n.substring(slash + 1);
        }
        if (n.endsWith(".java")) {
            n = n.substring(0, n.length() - ".java".length());
        } else if (n.endsWith(".class")) {
            n = n.substring(0, n.length() - ".class".length());
        } else if (n.endsWith(".cs")) {
            // 2026-11-14：C# 类源码标签剥离 .cs 后缀（sitecms 车次补码失败根因修复配套）
            n = n.substring(0, n.length() - ".cs".length());
        }
        return n.isEmpty() ? null : n;
    }

    /**
     * TODO-121 S3：模糊回退零命中时，按「包含关系或编辑距离 ≤2」给出相近类名候选（≤3，带条目路径）。
     */
    public static String nearClassCandidatesGuidance(ProjectArchiveSession archiveSession, String methodHint) {
        String simpleName = classSimpleNameFromHint(methodHint);
        if (archiveSession == null || simpleName == null) {
            return "";
        }
        List<String> names = archiveSession.listClassSimpleNames();
        if (names == null || names.isEmpty()) {
            return "";
        }
        List<String> near = new ArrayList<>();
        for (String name : names) {
            if (name.equals(simpleName) || name.indexOf('$') >= 0) {
                continue;
            }
            if (name.contains(simpleName) || simpleName.contains(name)
                    || editDistanceAtMost2(name, simpleName)) {
                List<String> paths = archiveSession.fuzzyFindClassSourceEntries(name, 1);
                near.add(paths.isEmpty() ? name : name + " → " + paths.get(0));
                if (near.size() >= 3) {
                    break;
                }
            }
        }
        if (near.isEmpty()) {
            return "";
        }
        return "【相近类名候选】" + String.join("；", near) + "；请按正确名称/路径重新点名";
    }

    /** 朴素 Levenshtein，距离 ≤2 即返回 true（短字符串场景足够）。 */
    public static boolean editDistanceAtMost2(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        if (Math.abs(a.length() - b.length()) > 2) {
            return false;
        }
        int[] prev = new int[b.length() + 1];
        int[] curr = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            prev[j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            curr[0] = i;
            int rowMin = curr[0];
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                curr[j] = Math.min(Math.min(curr[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
                rowMin = Math.min(rowMin, curr[j]);
            }
            if (rowMin > 2) {
                return false;
            }
            int[] tmp = prev;
            prev = curr;
            curr = tmp;
        }
        return prev[b.length()] <= 2;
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
            // TODO-129：去重命中带如实 chunk，防「已补过」被误读为「不存在」
            return SupplementMethodItem.builder()
                    .requested(classHint)
                    .resolvedSignature(dedupeKey)
                    .status(SupplementMethodStatus.ALREADY_SENT)
                    .message("本会话已补发过该类源码")
                    .chunk(alreadySentClassFqnGuidance(classHint))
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
                // Python 按缩进定界、没有花括号：不能套用「无 { 即声明」的判断（见 isDeclarationOnly）
                if (!DefinitionLookupService.isDeclarationOnly(block, ctx != null ? ctx.getLanguage() : null, hint)) {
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

    /** Phase 2：签名取类名统一委托 ProjectArchiveSession 规范实现（此前为跨包自持副本）。 */
    static String classFqnFromSignature(String sig) {
        return com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession.classFqnFromSignature(sig);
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
