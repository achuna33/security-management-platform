package com.codeaudit.code_audit_backend.audit.ai;

import lombok.Builder;
import lombok.Data;

/**
 * 调用链有序节点（解析 call_graph 后、应用代码预算前）。
 */
@Data
@Builder
public class CallChainNode {
    private int index;
    private String varKey;
    private String logicalSignature;
    private String normalizedSignature;
    private String className;
    private String methodName;
    private String file;
    private String line;
    private CallChainFrame.FrameRole role;
    private CallChainFrame.CodeSource codeSource;
    private String methodBlock;
}
