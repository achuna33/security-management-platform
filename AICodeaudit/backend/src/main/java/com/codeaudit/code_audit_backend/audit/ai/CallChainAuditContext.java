package com.codeaudit.code_audit_backend.audit.ai;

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
    /** 漏洞类型 + 描述 */
    private String type;
    /** Sink 点：类.方法 */
    private String slink;
    /** SAST 规则 pattern（原 slink 字段） */
    private String rulePattern;
    /** 可读调用链表 */
    private String stack;
    /** 全量有序链帧（用于 method 消歧与补码） */
    private List<CallChainFrame> chainFrames;
    /** 经代码预算后的展示帧 */
    private List<CallChainFrame> frames;
    private String primaryCode;
    private String codeBlocks;
    private int promptCharCount;

    public boolean hasResolvableFrames() {
        return chainFrames != null && !chainFrames.isEmpty();
    }

    /**
     * 按 AI 返回的 method 字段解析链上帧（禁止默认回落到最后一帧）。
     */
    public CallChainFrame resolveFrameByMethodHint(String methodHint) {
        if (methodHint == null || methodHint.trim().isEmpty()) {
            return null;
        }
        List<CallChainFrame> search = chainFrames != null ? chainFrames : frames;
        if (search == null || search.isEmpty()) {
            return null;
        }
        String hint = methodHint.trim();

        List<CallChainFrame> exact = new ArrayList<>();
        List<CallChainFrame> classMethod = new ArrayList<>();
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
        if (methodOnly.size() == 1) {
            return methodOnly.get(0);
        }
        return null;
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
