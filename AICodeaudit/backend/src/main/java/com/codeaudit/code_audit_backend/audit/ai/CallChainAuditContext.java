package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.lang.AuditLanguageResolver;
import com.codeaudit.code_audit_backend.audit.ai.lang.GoMethodHintResolver;
import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 单条漏洞 AI 审计所需的调用链与代码上下文。
 */
@Data
@Builder
public class CallChainAuditContext {
    private Long defectId;
    /** 审计语言短码(go/java/php/…);null 表示未知,走 Java 兼容逻辑。判定见 {@link AuditLanguageResolver}。 */
    private String language;
    /** 漏洞类型 + 描述 */
    private String type;
    /** Sink 点：类.方法 */
    private String slink;
    /** SAST 规则 pattern（原 slink 字段） */
    private String rulePattern;
    /** 可读调用链表 */
    private String stack;
    /** SAST/Mapper 解析出的去重路径数量。旧 call_graph 无嵌套路径时为 1。 */
    private int pathCount;
    /** 稳定的路径指纹/逻辑签名串，用于日志、Prompt 和后续路径级审计扩展。 */
    private List<String> pathKeys;
    /** 每条路径的可读证据摘要；与 stack 分开保存，避免旧调用方丢失兼容格式。 */
    private String pathDetails;
    /** 上游调用图或本地路径保护上限导致路径集合可能不完整。 */
    private boolean pathsTruncated;
    /** 全量有序链帧（用于 method 消歧与补码） */
    private List<CallChainFrame> chainFrames;
    /** 不在控制调用链中、但参与 Sink 参数求值的证据相关方法。 */
    private List<CallChainFrame> relatedFrames;
    /** 经代码预算后的展示帧 */
    private List<CallChainFrame> frames;
    /** 当前 finding 的规范静态分析证据。 */
    private AuditEvidenceContext auditEvidence;
    /** 请求级技能段(漏洞类型技能 promptSection + scriptHints,lang-* 语言技能除外——语言维走 language_spec 槽)。 */
    private List<String> requestSkillSections;
    /** 有值依赖但未能唯一解析到项目方法的调用。 */
    private List<String> unresolvedRelatedMethods;
    /** 代码或证据因预算发生截断。 */
    private boolean contextTruncated;
    /** Source/传播方法的项目代码缺失；外部库 Sink 不计入。 */
    private boolean missingCode;
    private String primaryCode;
    private String codeBlocks;
    private int promptCharCount;

    public boolean hasResolvableFrames() {
        return chainFrames != null && !chainFrames.isEmpty();
    }

    public boolean hasAuditContext() {
        return hasResolvableFrames() || (auditEvidence != null && auditEvidence.isAvailable());
    }

    /** 上下文判定为 Go(含 hint 自带 go: 前缀的防御场景,见 {@link #resolveFrameByMethodHint})。 */
    public boolean isGoContext() {
        return AuditLanguageResolver.GO.equals(language);
    }

    /**
     * 按 AI 返回的 method 字段解析链上帧(禁止默认回落到最后一帧)。
     * Go 上下文或 hint 本身为 go: 逻辑串时分流到 {@link GoMethodHintResolver}
     * (Java 的类.方法/JNI 拆分假设对 Go 帧不成立,Go 帧 className 为 null)。
     */
    public CallChainFrame resolveFrameByMethodHint(String methodHint) {
        if (methodHint == null || methodHint.trim().isEmpty()) {
            return null;
        }
        List<CallChainFrame> search = mergedFrameSearchScope();
        if (search == null || search.isEmpty()) {
            return null;
        }
        String hint = methodHint.trim();
        if (GoMethodHintResolver.isGoHint(hint) || isGoContext()) {
            return GoMethodHintResolver.resolveFrame(hint, search);
        }
        String requestedClassName = classNameFromMethodHint(hint);
        String requestedMethodName = methodNameFromMethodHint(hint);

        List<CallChainFrame> exact = new ArrayList<>();
        List<CallChainFrame> classMethod = new ArrayList<>();
        List<CallChainFrame> nestedClassMethod = new ArrayList<>();
        List<CallChainFrame> simpleClassMatch = new ArrayList<>();
        List<CallChainFrame> methodOnly = new ArrayList<>();

        for (CallChainFrame frame : search) {
            if (matchesSignature(hint, frame.getLogicalSignature())
                    || matchesSignature(hint, frame.getNormalizedSignature())) {
                exact.add(frame);
            }
            String cm = frame.getClassName() != null && frame.getMethodName() != null
                    ? frame.getClassName() + "." + frame.getMethodName() : null;
            if (cm != null && (hint.equals(cm) || hint.endsWith("." + frame.getMethodName()))) {
                if (hint.equals(cm) || hint.contains(frame.getClassName())) {
                    classMethod.add(frame);
                }
            }
            if (requestedClassName != null && requestedMethodName != null
                    && requestedMethodName.equals(frame.getMethodName())
                    && isSameOrEnclosingClass(requestedClassName, frame)) {
                nestedClassMethod.add(frame);
            }
            // AI often returns simple (unqualified) class names like "OrderService.getList".
            // Match when the frame's simple class name equals the requested simple class name.
            if (requestedClassName != null && requestedMethodName != null
                    && requestedMethodName.equals(frame.getMethodName())
                    && simpleClassNameMatches(requestedClassName, frame)) {
                simpleClassMatch.add(frame);
            }
            if (frame.getMethodName() != null && frame.getMethodName().equals(hint)) {
                methodOnly.add(frame);
            }
        }
        if (exact.size() == 1) {
            return exact.get(0);
        }
        if (exact.size() > 1) {
            return exact.get(exact.size() - 1);
        }
        if (classMethod.size() == 1) {
            return classMethod.get(0);
        }
        // Java source archives contain only Outer.java, while bytecode/JNI requests can name
        // Outer$Inner.method. Accept that owner mapping only when it identifies one evidence frame.
        if (nestedClassMethod.size() == 1) {
            return nestedClassMethod.get(0);
        }
        if (simpleClassMatch.size() == 1) {
            return simpleClassMatch.get(0);
        }
        if (methodOnly.size() == 1) {
            return methodOnly.get(0);
        }
        return null;
    }

    private List<CallChainFrame> mergedFrameSearchScope() {
        List<CallChainFrame> merged = new ArrayList<>();
        appendDistinctFrames(merged, chainFrames);
        appendDistinctFrames(merged, relatedFrames);
        appendDistinctFrames(merged, frames);
        return merged;
    }

    private static void appendDistinctFrames(List<CallChainFrame> target, List<CallChainFrame> source) {
        if (source == null) {
            return;
        }
        for (CallChainFrame candidate : source) {
            if (candidate != null && !containsSameSignature(target, candidate)) {
                target.add(candidate);
            }
        }
    }

    private static boolean containsSameSignature(List<CallChainFrame> frames, CallChainFrame candidate) {
        for (CallChainFrame existing : frames) {
            if (existing == candidate) {
                return true;
            }
            if (existing != null && candidate != null
                    && sameText(existing.getLogicalSignature(), candidate.getLogicalSignature())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isSameOrEnclosingClass(String requestedClassName, CallChainFrame frame) {
        if (frame == null) {
            return false;
        }
        return isSameOrEnclosingClassName(requestedClassName, frame.getClassName())
                || isSameOrEnclosingClassName(requestedClassName,
                ProjectArchiveSession.classFqnFromSignature(frame.getLogicalSignature()));
    }

    private static boolean isSameOrEnclosingClassName(String requestedClassName, String frameClassName) {
        if (requestedClassName == null || frameClassName == null) {
            return false;
        }
        return requestedClassName.equals(frameClassName)
                || requestedClassName.startsWith(frameClassName + "$")
                || frameClassName.startsWith(requestedClassName + "$");
    }

    // AI often omits the package and returns only a simple class name (e.g. "OrderService").
    // Match when the requested name equals the simple (unqualified) part of the frame's class.
    private static boolean simpleClassNameMatches(String requestedClassName, CallChainFrame frame) {
        if (requestedClassName == null || requestedClassName.contains(".") || frame == null) {
            return false;
        }
        String frameClass = frame.getClassName();
        if (frameClass != null && simpleNameOf(frameClass).equals(requestedClassName)) {
            return true;
        }
        String fromSig = ProjectArchiveSession.classFqnFromSignature(frame.getLogicalSignature());
        return fromSig != null && simpleNameOf(fromSig).equals(requestedClassName);
    }

    private static String simpleNameOf(String fqn) {
        int dollar = fqn.indexOf('$');
        String base = dollar > 0 ? fqn.substring(0, dollar) : fqn;
        int dot = base.lastIndexOf('.');
        return dot >= 0 ? base.substring(dot + 1) : base;
    }

    private static String classNameFromMethodHint(String hint) {
        int paren = hint.indexOf('(');
        int boundary = paren >= 0 ? paren : hint.length();
        int lastDot = hint.lastIndexOf('.', boundary - 1);
        return lastDot > 0 ? hint.substring(0, lastDot) : null;
    }

    private static String methodNameFromMethodHint(String hint) {
        int paren = hint.indexOf('(');
        int boundary = paren >= 0 ? paren : hint.length();
        int lastDot = hint.lastIndexOf('.', boundary - 1);
        return lastDot >= 0 && lastDot + 1 < boundary ? hint.substring(lastDot + 1, boundary) : null;
    }

    private static boolean sameText(String left, String right) {
        return left != null && left.equals(right);
    }

    private static boolean matchesSignature(String hint, String signature) {
        return signature != null && signature.equals(hint);
    }

    /** @deprecated 使用 {@link #resolveFrameByMethodHint} */
    @Deprecated
    public CallChainFrame findFrameByMethodHint(String methodHint) {
        return resolveFrameByMethodHint(methodHint);
    }

    /**
     * 补码成功后同步更新链帧与展示帧中的 methodBlock。
     */
    public void applyMethodBlockToFrame(CallChainFrame target, String methodBlock) {
        if (target == null || methodBlock == null || methodBlock.isEmpty()) {
            return;
        }
        String sig = target.getLogicalSignature();
        updateMatchingFrame(chainFrames, sig, methodBlock);
        updateMatchingFrame(relatedFrames, sig, methodBlock);
        updateMatchingFrame(frames, sig, methodBlock);
        if (codeBlocks != null && frames != null) {
            // 由 CallChainCodeExtractor 在 orchestrator 侧重算 codeBlocks
        }
    }

    private static void updateMatchingFrame(List<CallChainFrame> list, String signature, String methodBlock) {
        if (list == null || signature == null) {
            return;
        }
        for (int i = 0; i < list.size(); i++) {
            CallChainFrame f = list.get(i);
            if (signature.equals(f.getLogicalSignature())) {
                list.set(i, CallChainFrame.builder()
                        .logicalSignature(f.getLogicalSignature())
                        .normalizedSignature(f.getNormalizedSignature())
                        .className(f.getClassName())
                        .methodName(f.getMethodName())
                        .file(f.getFile())
                        .line(f.getLine())
                        .role(f.getRole())
                        .codeSource(CallChainFrame.CodeSource.PROJECT)
                        .fullCode(true)
                        .methodBlock(methodBlock)
                        .index(f.getIndex())
                        .build());
                return;
            }
        }
    }
}
