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
    private String methodBlock;
    private int index;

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
