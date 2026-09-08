package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;

import java.util.Map;

/**
 * AST 指令式调用图算法。
 */
public class AstInstructionCallGraphAlgorithm implements JavaSourceCallGraphAlgorithm {

    @Override
    public String name() {
        return "AST";
    }

    @Override
    public MethodCallGraphGenerator createGenerator(Map<String, String> sharedGlobalIndex) {
        return new AstInstructionMethodCallGraphGenerator(sharedGlobalIndex);
    }
}
