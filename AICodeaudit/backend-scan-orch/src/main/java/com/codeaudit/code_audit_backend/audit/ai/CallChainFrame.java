package com.codeaudit.code_audit_backend.audit.ai;

import lombok.Builder;
import lombok.Data;

/**
 * 调用链上一帧的方法与代码（可为签名占位，无 methodBlock）。
 */
@Data
@Builder
public class CallChainFrame {
    /** 链上逻辑 ID，如 com.foo.Bar.baz(I)V */
    private String logicalSignature;
    private String normalizedSignature;
    private String className;
    private String methodName;
    private String file;
    private String line;
    private FrameRole role;
    private CodeSource codeSource;
    /** 是否在当前 prompt 中包含完整 methodBlock */
    private boolean fullCode;
    private String codeExtent;
    private com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle sourceEvidence;
    private String methodBlock;
    private int index;

    public String getCodeExtent() {
        if (sourceEvidence != null) {
            if (methodBlock != null && sourceEvidence.getDeliveredSha256() != null
                    && sourceEvidence.getDeliveredSha256().equals(com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.sha256(
                            methodBlock.getBytes(java.nio.charset.StandardCharsets.UTF_8)))) return sourceEvidence.getExtent();
            return methodBlock == null || methodBlock.isEmpty() ? "UNKNOWN" : "WINDOW";
        }
        if (codeExtent != null) {
            return codeExtent;
        }
        String signature = logicalSignature == null ? "" : logicalSignature;
        String path = file == null ? "" : file.toLowerCase(java.util.Locale.ROOT);
        if (methodBlock != null && !methodBlock.isEmpty()
                && (signature.startsWith("js:") || signature.startsWith("php:")
                || signature.startsWith("python:") || path.endsWith(".php") || path.endsWith(".py")
                || path.endsWith(".js") || path.endsWith(".ts") || path.endsWith(".jsx")
                || path.endsWith(".tsx") || path.endsWith(".mjs") || path.endsWith(".cjs"))) {
            return "WINDOW";
        }
        return "UNKNOWN";
    }

    public boolean isFullCode() {
        return fullCode && sourceEvidence != null && "METHOD_COMPLETE".equals(getCodeExtent())
                && "FOUND".equals(sourceEvidence.getResolution()) && !sourceEvidence.isTruncated()
                && sourceEvidence.getSourceSha256() != null && sourceEvidence.getDeliveryReceiptId() != null
                && sourceEvidence.getResolvedMethodRange() != null
                && sourceEvidence.getResolvedMethodRange().equals(sourceEvidence.getDeliveredRange());
    }

    public enum CodeSource {
        PROJECT,
        MISSING
    }

    public enum FrameRole {
        SOURCE,
        INTERMEDIATE,
        SINK
    }
}
